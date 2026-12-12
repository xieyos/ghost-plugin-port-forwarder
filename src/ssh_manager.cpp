#include "ssh_manager.h"

#include "dialer.h"

#include <thread>
#include <utility>

namespace pf {

namespace {

constexpr DWORD kWaitSliceMs = 10;

struct RemoteState {
    SshForward cfg;
    std::string status = ssh_fwd_status::kWaiting;
    std::string detail;
    int bound = 0;
    int failures = 0;
    uint64_t nextTryTick = 0;
};

}  // namespace

struct SshConnShared {
    SshConnShared(const SshTunnel& t, const SshManagerOptions& o) : cfg(t), opts(o) {
        stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        // A Winsock reference of our own: a straggler thread may outlive every other user.
        WSADATA d;
        wsaOk = WSAStartup(MAKEWORD(2, 2), &d) == 0;
        for (const SshForward& f : t.forwards) {
            if (f.dir != SshForwardDir::Remote) continue;
            RemoteState r;
            r.cfg = f;
            remotes.push_back(std::move(r));
        }
    }
    ~SshConnShared() {
        session.reset();
        if (stopEvent) CloseHandle(stopEvent);
        if (wsaOk) WSACleanup();
    }
    SshConnShared(const SshConnShared&) = delete;
    SshConnShared& operator=(const SshConnShared&) = delete;

    const SshTunnel cfg;
    const SshManagerOptions opts;
    std::atomic<bool> stop{false};
    HANDLE stopEvent = nullptr;
    bool wsaOk = false;
    std::atomic<int> threads{0};  // supervisor, accept threads, -L openers still running

    mutable std::mutex mu;
    std::string status = ssh_status::kConnecting;
    std::string detail;
    std::string offeredFp;
    uint64_t retryAtUnixMs = 0;
    pf_ssh_stats sessionStats = {};
    std::shared_ptr<SshSession> session;  // set while connected
    std::vector<RemoteState> remotes;

    void Log(LogLevel level, const std::string& text) const {
        if (!opts.log) return;
        try {
            opts.log(level, text, {{"tunnel", cfg.id}});
        } catch (...) {
        }
    }
    // True when the stop came (or had come).
    bool Sleep(DWORD ms) const { return WaitForSingleObject(stopEvent, ms) == WAIT_OBJECT_0 || stop.load(); }
    void SignalStop() {
        stop.store(true);
        if (stopEvent) SetEvent(stopEvent);
    }
    // Whether Apply may keep this supervisor for an unchanged tunnel.
    bool StillTrying() const {
        std::lock_guard<std::mutex> l(mu);
        return status == ssh_status::kConnecting || status == ssh_status::kConnected || status == ssh_status::kRetrying;
    }
};

namespace {

struct ThreadCount {
    explicit ThreadCount(std::atomic<int>& c) : n(c) {}
    ~ThreadCount() { --n; }
    std::atomic<int>& n;
};

DWORD Backoff(const SshManagerOptions& o, int failures) { return o.backoff ? o.backoff(failures) : SshBackoffMs(failures); }

// "" and a session; or a code (`offered` gets the server's fingerprint on the two host-key codes).
std::string Connect(SshConnShared& s, std::shared_ptr<SshSession>* out, std::string* offered) {
    const SshTunnel& t = s.cfg;
    if (t.egress == EgressKind::Direct) {
        if (!s.opts.egressPermitted) return tunnel_err::kPermissionMissing;
    } else {
        if (!s.opts.tunnel) return tunnel_err::kNeedsGhost;
        std::string avail;
        try {
            avail = s.opts.tunnel->Availability();
        } catch (...) {
            avail = api_err::kGhostUnavailable;
        }
        if (!avail.empty()) return avail;
    }
    if (!s.opts.secrets) return secret_err::kMissing;
    SshOpenOptions o;
    o.user = t.user;
    o.timeoutMs = s.opts.openTimeoutMs;
    o.keepaliveSec = s.opts.keepaliveSec;
    o.auth.kind = t.authKind == SshAuthKind::Key ? SshAuth::Kind::Key : SshAuth::Kind::Password;
    std::string code = s.opts.secrets->Get(t.secretRef, &o.auth.secret);
    if (code.empty() && !t.passphraseRef.empty()) code = s.opts.secrets->Get(t.passphraseRef, &o.auth.passphrase);
    auto wipe = [&] {
        SecureWipe(&o.auth.secret);
        SecureWipe(&o.auth.passphrase);
    };
    if (!code.empty()) {
        wipe();
        return code;
    }
    o.expectedFingerprint = s.opts.hostKeys ? s.opts.hostKeys->Get(t.serverHost, t.serverPort) : std::string();

    UniqueSocket sock;
    DialCancel cancel;
    cancel.stop = &s.stop;
    cancel.stopEvent = s.stopEvent;
    code = DialTcp(t.egress, t.nodeId, t.serverHost, t.serverPort, s.opts.tunnel.get(), cancel, &sock);
    if (!code.empty()) {
        wipe();
        if (t.egress == EgressKind::Direct && (code == fwd_err::kResolveFailed || code == fwd_err::kConnectFailed)) {
            return ssh_run_err::kUnreachable;
        }
        return code;
    }
    SshOpenResult r;
    std::unique_ptr<SshSession> session = SshSession::Open(std::move(sock), o, &r);
    wipe();
    if (!session) {
        *offered = r.fingerprint;
        return r.code.empty() ? std::string(fwd_err::kInternal) : r.code;
    }
    *out = std::shared_ptr<SshSession>(std::move(session));
    return std::string();
}

// Asks for every -R forward that is not listening and whose retry time has come.
void RequestRemotes(SshConnShared& s, SshSession& session) {
    for (size_t i = 0;; ++i) {
        SshForward cfg;
        {
            std::lock_guard<std::mutex> l(s.mu);
            if (i >= s.remotes.size()) return;
            const RemoteState& r = s.remotes[i];
            if (r.status == rule_status::kListening || GetTickCount64() < r.nextTryTick) continue;
            cfg = r.cfg;
        }
        if (s.stop.load()) return;
        std::string code;
        int bound = 0;
        // Checked again here, not only by validation: this is the last point before the server
        // is asked to send connections toward this address.
        if (!IsLocalTargetIp(cfg.targetHost)) {
            code = ssh_cfg_err::kTargetNotLocal;
        } else {
            code = session.ForwardRemote(cfg.addr, cfg.port, cfg.targetHost, cfg.targetPort, &bound,
                                         s.opts.forwardTimeoutMs);
        }
        bool firstOfRun = false;
        {
            std::lock_guard<std::mutex> l(s.mu);
            RemoteState& r = s.remotes[i];
            if (code.empty()) {
                r.status = rule_status::kListening;
                r.detail.clear();
                r.bound = bound;
                r.failures = 0;
            } else {
                firstOfRun = r.status != code;
                r.status = code;
                r.bound = 0;
                r.nextTryTick = GetTickCount64() + Backoff(s.opts, r.failures++);
            }
        }
        if (firstOfRun) s.Log(LogLevel::Warn, "ssh tunnel " + s.cfg.name + ": a remote forward failed (" + code + ")");
    }
}

void Supervise(std::shared_ptr<SshConnShared> sp) {
    SshConnShared& s = *sp;
    ThreadCount counted(s.threads);
    int failures = 0;
    std::string lastFailure;
    try {
        while (!s.stop.load()) {
            {
                std::lock_guard<std::mutex> l(s.mu);
                s.status = ssh_status::kConnecting;
                s.detail.clear();
                s.retryAtUnixMs = 0;
            }
            std::shared_ptr<SshSession> session;
            std::string offered;
            std::string code = Connect(s, &session, &offered);
            if (s.stop.load()) break;
            if (code.empty()) {
                const uint64_t connectedTick = GetTickCount64();
                lastFailure.clear();
                {
                    std::lock_guard<std::mutex> l(s.mu);
                    s.session = session;
                    s.status = ssh_status::kConnected;
                    s.offeredFp.clear();
                    s.sessionStats = session->Stats();
                }
                s.Log(LogLevel::Info, "ssh tunnel " + s.cfg.name + " connected");
                while (!s.stop.load() && session->Alive()) {
                    RequestRemotes(s, *session);
                    {
                        std::lock_guard<std::mutex> l(s.mu);
                        s.sessionStats = session->Stats();
                    }
                    if (s.Sleep(kPollSliceMs)) break;
                }
                {
                    std::lock_guard<std::mutex> l(s.mu);
                    s.session.reset();
                    for (RemoteState& r : s.remotes) {
                        r.status = ssh_fwd_status::kWaiting;
                        r.detail.clear();
                        r.bound = 0;
                        r.failures = 0;
                        r.nextTryTick = 0;
                    }
                }
                session.reset();  // pf_ssh_close, unless a -L opener still holds the session
                if (s.stop.load()) break;
                if (GetTickCount64() - connectedTick >= s.opts.stableSessionMs) failures = 0;
                code = ssh_err::kClosed;
                s.Log(LogLevel::Warn, "ssh tunnel " + s.cfg.name + " disconnected (" + code + ")");
                lastFailure = code;
            }
            if (IsTerminalSshCode(code)) {
                {
                    std::lock_guard<std::mutex> l(s.mu);
                    s.status = code;
                    s.detail.clear();
                    s.offeredFp = offered;
                }
                s.Log(LogLevel::Warn, "ssh tunnel " + s.cfg.name + " stopped (" + code + ")");
                s.Sleep(INFINITE);
                break;
            }
            const DWORD wait = Backoff(s.opts, failures++);
            {
                std::lock_guard<std::mutex> l(s.mu);
                s.status = ssh_status::kRetrying;
                s.detail = code;
                s.retryAtUnixMs = UnixMsNow() + wait;
            }
            if (code != lastFailure) {
                s.Log(LogLevel::Warn, "ssh tunnel " + s.cfg.name + " failed (" + code + "), retrying");
                lastFailure = code;
            }
            if (s.Sleep(wait)) break;
        }
    } catch (...) {
        // Not "retrying": nothing retries any more, and StillTrying() must say so, or an
        // unchanged Apply would keep this dead supervisor.
        std::shared_ptr<SshSession> session;
        {
            std::lock_guard<std::mutex> l(s.mu);
            session.swap(s.session);
            s.status = fwd_err::kInternal;
            s.detail.clear();
            for (RemoteState& r : s.remotes) {
                r.status = ssh_fwd_status::kWaiting;
                r.bound = 0;
            }
        }
    }
}

bool StartThread(const std::shared_ptr<SshConnShared>& sp, void (*fn)(std::shared_ptr<SshConnShared>)) {
    ++sp->threads;
    try {
        std::thread(fn, sp).detach();
        return true;
    } catch (...) {
        --sp->threads;
        return false;
    }
}

SshTunnelStatus SnapshotOf(const SshConnShared& s) {
    SshTunnelStatus out;
    out.id = s.cfg.id;
    std::lock_guard<std::mutex> l(s.mu);
    out.status = s.status;
    out.detail = s.detail;
    out.offeredFingerprint = s.offeredFp;
    out.retryAtUnixMs = s.status == ssh_status::kRetrying ? s.retryAtUnixMs : 0;
    out.session = s.sessionStats;
    for (const SshForward& f : s.cfg.forwards) {
        SshForwardStatus fs;
        fs.id = f.id;
        for (const RemoteState& r : s.remotes) {
            if (r.cfg.id != f.id) continue;
            fs.status = r.status;
            fs.detail = r.detail;
            fs.boundPort = r.bound;
        }
        out.forwards.push_back(std::move(fs));
    }
    return out;
}

bool WaitThreads(const SshConnShared& s, uint64_t deadlineTick) {
    while (s.threads.load() > 0) {
        if (GetTickCount64() >= deadlineTick) return false;
        Sleep(kWaitSliceMs);
    }
    return true;
}

}  // namespace

DWORD SshBackoffMs(int failures) {
    if (failures < 0) failures = 0;
    if (failures > 6) return 60000;
    const DWORD ms = 1000u << failures;
    return ms > 60000 ? 60000 : ms;
}

bool IsTerminalSshCode(const std::string& code) {
    static const char* const kTerminal[] = {
        ssh_err::kHostkeyUnconfirmed, ssh_err::kHostkeyMismatch, ssh_err::kAuthFailed, ssh_err::kBadKey,
        secret_err::kMissing, secret_err::kUnreadable, secret_err::kBadRef, tunnel_err::kPermissionMissing,
        tunnel_err::kNeedsGhost, api_err::kGhostUnavailable,
    };
    for (const char* t : kTerminal) {
        if (code == t) return true;
    }
    return false;
}

SshManager::SshManager(SshManagerOptions opts) : opts_(std::move(opts)) {}

SshManager::~SshManager() { Stop(); }

void SshManager::PruneRetired() {
    std::vector<std::shared_ptr<SshConnShared>> keep;
    for (auto& c : retired_) {
        if (c->threads.load() > 0) keep.push_back(std::move(c));
    }
    retired_.swap(keep);
}

void SshManager::Apply(const std::vector<SshTunnel>& tunnels) {
    if (stopRequested_.load()) return;
    std::lock_guard<std::mutex> lock(mu_);
    if (stopped_ || stopRequested_.load()) return;

    std::vector<Entry> old;
    old.swap(entries_);
    std::vector<Entry> next;
    std::vector<std::string> seen;
    for (const SshTunnel& t : tunnels) {
        Entry e;
        e.cfg = t;
        bool dup = false;
        for (const auto& id : seen) dup = dup || id == t.id;
        seen.push_back(t.id);
        if (dup) {
            e.status = ssh_status::kInvalid;
            e.detail = rule_err::kDuplicateId;
            next.push_back(std::move(e));
            continue;
        }
        for (Entry& o : old) {
            if (o.conn && o.cfg.id == t.id && o.cfg == t && o.conn->StillTrying()) {
                e.conn = std::move(o.conn);
                break;
            }
        }
        next.push_back(std::move(e));
    }
    for (Entry& o : old) {
        if (!o.conn) continue;
        o.conn->SignalStop();
        retired_.push_back(std::move(o.conn));
    }
    for (Entry& e : next) {
        if (e.conn || !e.status.empty()) continue;
        if (!e.cfg.enabled) {
            e.status = ssh_status::kDisabled;
            continue;
        }
        const std::string bad = ValidateStoredSshTunnel(e.cfg);
        if (!bad.empty()) {
            e.status = ssh_status::kInvalid;
            e.detail = bad;
            continue;
        }
        auto conn = std::make_shared<SshConnShared>(e.cfg, opts_);
        if (!StartThread(conn, Supervise)) {
            e.status = ssh_status::kInvalid;
            e.detail = fwd_err::kInternal;
            continue;
        }
        e.conn = std::move(conn);
    }
    entries_.swap(next);
    PruneRetired();
}

std::vector<SshTunnelStatus> SshManager::Snapshot() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<SshTunnelStatus> out;
    for (const Entry& e : entries_) {
        if (e.conn) {
            out.push_back(SnapshotOf(*e.conn));
            continue;
        }
        SshTunnelStatus s;
        s.id = e.cfg.id;
        s.status = e.status;
        s.detail = e.detail;
        for (const SshForward& f : e.cfg.forwards) {
            SshForwardStatus fs;
            fs.id = f.id;
            fs.status = ssh_status::kStopped;
            s.forwards.push_back(std::move(fs));
        }
        out.push_back(std::move(s));
    }
    return out;
}

void SshManager::SignalStop() {
    uint64_t none = 0;
    stopTick_.compare_exchange_strong(none, GetTickCount64());
    stopRequested_.store(true);
    if (opts_.tunnel) {
        try {
            opts_.tunnel->Shutdown();
        } catch (...) {
        }
    }
    std::lock_guard<std::mutex> lock(mu_);
    for (Entry& e : entries_) {
        if (e.conn) e.conn->SignalStop();
    }
    for (auto& c : retired_) c->SignalStop();
}

void SshManager::Stop() {
    SignalStop();
    const uint64_t deadline = stopTick_.load() + opts_.stopBudgetMs;
    std::vector<std::shared_ptr<SshConnShared>> waiting;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (stopped_) return;
        stopped_ = true;
        for (Entry& e : entries_) {
            if (e.conn) retired_.push_back(std::move(e.conn));
        }
        entries_.clear();
        waiting = retired_;
    }
    // Without the lock: Snapshot() -- the page's poll -- must not wait out the stop budget.
    for (auto& c : waiting) WaitThreads(*c, deadline);
    waiting.clear();
    std::lock_guard<std::mutex> lock(mu_);
    PruneRetired();
}

int SshManager::StragglerThreads() const {
    std::lock_guard<std::mutex> lock(mu_);
    int n = 0;
    for (const auto& c : retired_) n += c->threads.load();
    return n;
}

}  // namespace pf
