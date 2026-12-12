#include "ssh_manager.h"

#include "dialer.h"
#include "tcp_listener.h"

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

struct LocalState {
    SshForward cfg;
    SOCKET listener = INVALID_SOCKET;  // owned by its accept thread once started
    std::string status = rule_status::kStopped;
    std::string detail;
    RuleStats stats;
    std::atomic<int> inflight{0};
    std::atomic<bool> closed{true};  // the listener is not open (never was, or closed)
};

}  // namespace

struct SshConnShared {
    SshConnShared(const SshTunnel& t, const SshManagerOptions& o) : cfg(t), opts(o) {
        stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        // A Winsock reference of our own: a straggler thread may outlive every other user.
        WSADATA d;
        wsaOk = WSAStartup(MAKEWORD(2, 2), &d) == 0;
        for (const SshForward& f : t.forwards) {
            if (f.dir == SshForwardDir::Local) {
                auto l = std::make_shared<LocalState>();
                l->cfg = f;
                locals.push_back(std::move(l));
                continue;
            }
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
    // The vector never changes after construction; each element's status and detail are under mu.
    std::vector<std::shared_ptr<LocalState>> locals;
    std::string downReason;  // why there is no session; "" while connected or before any failure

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
    // Whether Apply may keep this supervisor for an unchanged tunnel: always, unless it ended on
    // an exception. One stopped on a terminal code is kept too, showing it.
    bool Keepable() const {
        std::lock_guard<std::mutex> l(mu);
        return status != fwd_err::kInternal;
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
    // The tunnel may have been changed, disabled or deleted while the dial ran (a node dial has no
    // cancel): then nothing is sent over the connection, least of all a credential.
    if (s.stop.load()) {
        wipe();
        return ssh_err::kClosed;  // not shown: the supervisor sees the stop first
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
                    s.downReason.clear();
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
                    s.downReason = ssh_err::kClosed;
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
                    s.downReason = code;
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
                s.downReason = code;
                s.retryAtUnixMs = UnixMsNow() + wait;
            }
            if (code != lastFailure) {
                s.Log(LogLevel::Warn, "ssh tunnel " + s.cfg.name + " failed (" + code + "), retrying");
                lastFailure = code;
            }
            if (s.Sleep(wait)) break;
        }
    } catch (...) {
        // Not "retrying": nothing retries any more, and Keepable() must say so, or an unchanged
        // Apply would keep this dead supervisor.
        std::shared_ptr<SshSession> session;
        {
            std::lock_guard<std::mutex> l(s.mu);
            session.swap(s.session);
            s.status = fwd_err::kInternal;
            s.downReason = fwd_err::kInternal;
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

// Why a client finds no session: the last failure (it stays while the next attempt is
// "connecting" -- a direct dial to a dead server spends ~2 s there), or ssh_closed.
std::string DownReason(const SshConnShared& s) {
    std::lock_guard<std::mutex> l(s.mu);
    return s.downReason.empty() ? std::string(ssh_err::kClosed) : s.downReason;
}

// Hands one client to the session, on its own thread: pf_ssh answers once the server opened the
// channel (or refused it), up to forwardTimeoutMs later. False when no thread could be started.
bool StartOpener(const std::shared_ptr<SshConnShared>& sp, const std::shared_ptr<LocalState>& lp,
                 std::shared_ptr<SshSession> session, UniqueSocket client) {
    ++lp->inflight;
    ++sp->threads;
    const SOCKET raw = client.Release();
    try {
        std::thread([sp, lp, session = std::move(session), raw]() mutable {
            ThreadCount counted(sp->threads);           // last to go: after the session
            std::shared_ptr<SshSession> own = std::move(session);  // perhaps the last owner: closes it
            ThreadCount inflight(lp->inflight);
            UniqueSocket c(raw);
            try {
                const std::string code =
                    own->ForwardLocal(std::move(c), lp->cfg.targetHost, lp->cfg.targetPort, sp->opts.forwardTimeoutMs);
                if (code.empty()) {
                    lp->stats.NoteSuccess();
                } else if (!sp->stop.load() && lp->stats.RecordError(code)) {
                    sp->Log(LogLevel::Warn, "ssh tunnel " + sp->cfg.name + ": a local forward failed (" + code + ")");
                }
            } catch (...) {
            }
        }).detach();
        return true;
    } catch (...) {
        closesocket(raw);
        --sp->threads;
        --lp->inflight;
        return false;
    }
}

void AcceptClients(const std::shared_ptr<SshConnShared>& sp, const std::shared_ptr<LocalState>& lp, SOCKET listener) {
    SshConnShared& s = *sp;
    LocalState& l = *lp;
    while (!s.stop.load()) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(listener, &rd);
        timeval tv = {0, static_cast<long>(kPollSliceMs) * 1000};
        const int n = select(0, &rd, nullptr, nullptr, &tv);
        if (s.stop.load()) return;
        if (n == SOCKET_ERROR) {
            l.stats.RecordError(fwd_err::kInternal);
            std::lock_guard<std::mutex> g(s.mu);
            l.status = rule_status::kStopped;
            l.detail = fwd_err::kInternal;
            return;
        }
        if (n == 0) continue;
        UniqueSocket client(accept(listener, nullptr, nullptr));
        if (!client) {
            const int e = WSAGetLastError();
            if (e != WSAEWOULDBLOCK && e != WSAECONNRESET) {
                // Out of buffers or handles comes straight back: record it and wait a slice.
                l.stats.RecordError(fwd_err::kInternal);
                s.Sleep(kPollSliceMs);
            }
            continue;
        }
        SetHandleInformation(reinterpret_cast<HANDLE>(client.get()), HANDLE_FLAG_INHERIT, 0);
        std::shared_ptr<SshSession> session;
        {
            std::lock_guard<std::mutex> g(s.mu);
            session = s.session;
        }
        if (!session) {
            ++l.stats.rejectedConnections;
            l.stats.RecordError(DownReason(s));
            continue;  // `client` closes here
        }
        if (l.inflight.load() >= kMaxSshOpensInFlight) {
            ++l.stats.rejectedConnections;
            l.stats.RecordError(fwd_err::kConnectionLimit);
            continue;
        }
        ++l.stats.totalConnections;
        if (!StartOpener(sp, lp, std::move(session), std::move(client))) l.stats.RecordError(fwd_err::kInternal);
    }
}

void AcceptLoop(std::shared_ptr<SshConnShared> sp, std::shared_ptr<LocalState> lp) {
    ThreadCount counted(sp->threads);
    UniqueSocket listener(lp->listener);
    try {
        AcceptClients(sp, lp, listener.get());
    } catch (...) {
        std::lock_guard<std::mutex> g(sp->mu);
        lp->status = rule_status::kStopped;
        lp->detail = fwd_err::kInternal;
    }
    listener.Reset();
    lp->closed.store(true);
}

// Opens every -L listener and starts its accept thread. A failed bind is that forward's status;
// the tunnel itself still connects (its -R forwards may be fine).
void StartLocals(const std::shared_ptr<SshConnShared>& sp) {
    for (const auto& lp : sp->locals) {
        UniqueSocket l;
        const int err = OpenTcpListener(lp->cfg.addr, lp->cfg.port, &l);
        if (err != 0) {
            std::lock_guard<std::mutex> g(sp->mu);
            lp->status = rule_status::kBindFailed;
            lp->detail = BindFailureDetail(err);
            lp->stats.RecordError(fwd_err::kBindFailed);
            sp->Log(LogLevel::Warn, "ssh tunnel " + sp->cfg.name + ": a local forward cannot listen (" + lp->detail + ")");
            continue;
        }
        lp->listener = l.Release();
        lp->closed.store(false);
        {
            std::lock_guard<std::mutex> g(sp->mu);
            lp->status = rule_status::kListening;
        }
        ++sp->threads;
        try {
            std::thread(AcceptLoop, sp, lp).detach();
        } catch (...) {
            --sp->threads;
            closesocket(lp->listener);
            lp->listener = INVALID_SOCKET;
            lp->closed.store(true);
            std::lock_guard<std::mutex> g(sp->mu);
            lp->status = rule_status::kBindFailed;
            lp->detail = fwd_err::kInternal;
        }
    }
}

// True once every listener of `s` is closed, or false at the deadline.
bool WaitListenersClosed(const SshConnShared& s, uint64_t deadlineTick, const std::atomic<bool>& interrupt) {
    for (;;) {
        bool all = true;
        for (const auto& lp : s.locals) all = all && lp->closed.load();
        if (all) return true;
        if (GetTickCount64() >= deadlineTick || interrupt.load()) return false;
        Sleep(kWaitSliceMs);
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
        for (const auto& lp : s.locals) {
            if (lp->cfg.id != f.id) continue;
            fs.status = lp->status;
            fs.detail = lp->detail;
            fs.stats = lp->stats.Snapshot();  // its own lock; nothing takes s.mu while holding it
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

void SshManager::Apply(const std::vector<SshTunnel>& tunnels, const std::set<std::string>& restart) {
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
        const bool anew = restart.count(t.id) != 0;
        for (Entry& o : old) {
            if (!anew && o.conn && o.cfg.id == t.id && o.cfg == t && o.conn->Keepable()) {
                e.conn = std::move(o.conn);
                break;
            }
        }
        next.push_back(std::move(e));
    }
    std::vector<std::shared_ptr<SshConnShared>> stoppingNow;
    for (Entry& o : old) {
        if (!o.conn) continue;
        o.conn->SignalStop();
        stoppingNow.push_back(o.conn);
        retired_.push_back(std::move(o.conn));
    }
    // A -L listener that moves between tunnels, or back to a port it had, must find the port
    // free: the accept loops see the stop within one kPollSliceMs.
    const uint64_t deadline = GetTickCount64() + opts_.stopBudgetMs;
    for (const auto& c : stoppingNow) WaitListenersClosed(*c, deadline, stopRequested_);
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
        StartLocals(conn);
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
