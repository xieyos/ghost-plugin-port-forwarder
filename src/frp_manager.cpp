#include "frp_manager.h"

#include "dialer.h"
#include "frp_relay.h"
#include "frpc_config.h"
#include "frpc_process.h"
#include "json_file_store.h"  // store_err
#include "paths.h"
#include "random_hex.h"
#include "ssh_manager.h"  // ssh_status, SshBackoffMs
#include "util_str.h"

#include <map>
#include <thread>
#include <utility>

namespace pf {

namespace {

constexpr DWORD kWaitSliceMs = 10;
constexpr DWORD kQuietMs = 60000;  // between two "disconnected" lines of one frpc
constexpr DWORD kLogTailBytes = 4096;
const char kWaiting[] = "waiting";

std::vector<std::wstring> OwnEnvironment() {
    std::vector<std::wstring> out;
    wchar_t* block = GetEnvironmentStringsW();
    for (const wchar_t* p = block; p && *p; p += wcslen(p) + 1) out.push_back(p);
    if (block) FreeEnvironmentStringsW(block);
    return out;
}

template <typename Container>
void WipeWide(Container* c) {
    if (!c->empty()) SecureZeroMemory(c->data(), c->size() * sizeof(wchar_t));
    c->clear();
}

// A loopback port that was free a moment ago. 0 on failure. Someone else may take it before
// frpc does: then frpc exits, and the next attempt picks another.
int PickLoopbackPort() {
    UniqueSocket s(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int len = sizeof(a);
    if (!s || bind(s.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 ||
        getsockname(s.get(), reinterpret_cast<sockaddr*>(&a), &len) != 0) {
        return 0;
    }
    return ntohs(a.sin_port);
}

bool WriteWholeFile(const std::wstring& path, const std::string& bytes) {
    const HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD n = 0;
    const bool ok = WriteFile(h, bytes.data(), static_cast<DWORD>(bytes.size()), &n, nullptr) && n == bytes.size();
    CloseHandle(h);
    return ok;
}

// The file from `from` on, at most the last kLogTailBytes of it. *size receives its length.
std::string ReadTail(const std::wstring& path, uint64_t from, uint64_t* size) {
    *size = 0;
    const HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::string();
    std::string out;
    LARGE_INTEGER len = {};
    if (GetFileSizeEx(h, &len)) {
        *size = static_cast<uint64_t>(len.QuadPart);
        if (*size > from + kLogTailBytes) from = *size - kLogTailBytes;
        LARGE_INTEGER at;
        at.QuadPart = static_cast<LONGLONG>(from);
        if (*size > from && SetFilePointerEx(h, at, nullptr, FILE_BEGIN)) {
            out.resize(static_cast<size_t>(*size - from));
            DWORD n = 0;
            if (!ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &n, nullptr)) n = 0;
            out.resize(n);
        }
    }
    CloseHandle(h);
    return out;
}

std::wstring RunRoot(const std::wstring& dataDir) { return dataDir + L"\\frp"; }

// Removes the run directories under <dataDir>\frp\ whose tunnel is not in `keep`: the files
// frpc and we put there (frpc*), then the directory if that left it empty.
void PruneRunDirs(const std::wstring& dataDir, const std::set<std::string>& keep) {
    WIN32_FIND_DATAW d;
    const HANDLE dirs = FindFirstFileW((RunRoot(dataDir) + L"\\p_*").c_str(), &d);
    if (dirs == INVALID_HANDLE_VALUE) return;
    do {
        const std::string id = WideToUtf8(d.cFileName);
        if (!IsFrpTunnelIdShaped(id) || keep.count(id) != 0) continue;
        if (!(d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (d.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            continue;
        }
        const std::wstring dir = RunRoot(dataDir) + L"\\" + d.cFileName;
        WIN32_FIND_DATAW f;
        const HANDLE files = FindFirstFileW((dir + L"\\frpc*").c_str(), &f);
        if (files != INVALID_HANDLE_VALUE) {
            do {
                if (!(f.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) DeleteFileW((dir + L"\\" + f.cFileName).c_str());
            } while (FindNextFileW(files, &f));
            FindClose(files);
        }
        RemoveDirectoryW(dir.c_str());
    } while (FindNextFileW(dirs, &d));
    FindClose(dirs);
}

}  // namespace

struct FrpShared {
    FrpShared(const FrpTunnel& t, const FrpManagerOptions& o) : id(t.id), opts(o), cfg(t) {
        stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        wake = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        WSADATA d;
        wsaOk = WSAStartup(MAKEWORD(2, 2), &d) == 0;
        ResetItems();
    }
    ~FrpShared() {
        if (stopEvent) CloseHandle(stopEvent);
        if (wake) CloseHandle(wake);
        if (wsaOk) WSACleanup();
    }
    FrpShared(const FrpShared&) = delete;
    FrpShared& operator=(const FrpShared&) = delete;

    const std::string id;
    const FrpManagerOptions opts;
    std::atomic<bool> stop{false};
    HANDLE stopEvent = nullptr;
    HANDLE wake = nullptr;  // auto-reset: a reload was asked for
    bool wsaOk = false;
    std::atomic<int> threads{0};

    mutable std::mutex mu;
    FrpTunnel cfg;  // changes only in TakeReload
    bool processUp = false;
    bool reload = false;
    std::set<std::string> refsInEnv;  // of the running process
    std::string status = ssh_status::kConnecting;
    std::string detail, note;
    uint64_t retryAtUnixMs = 0;
    uint64_t doneUp = 0, doneDown = 0;  // of relays that ended
    uint64_t up = 0, down = 0;          // of the current one
    std::vector<FrpItemStatus> proxies, visitors;

    FrpTunnel Config() const {
        std::lock_guard<std::mutex> l(mu);
        return cfg;
    }
    void Log(LogLevel level, const std::string& text) const {
        if (!opts.log) return;
        try {
            opts.log(level, "frp tunnel " + Config().name + " " + text, {{"tunnel", id}});
        } catch (...) {
        }
    }
    bool Sleep(DWORD ms) const { return WaitForSingleObject(stopEvent, ms) == WAIT_OBJECT_0 || stop.load(); }
    void SignalStop() {
        stop.store(true);
        if (stopEvent) SetEvent(stopEvent);
    }
    bool Keepable() const {
        std::lock_guard<std::mutex> l(mu);
        return status != fwd_err::kInternal;
    }
    // True when nothing needs to restart: `next` is what runs, or the running frpc will be told.
    bool TakeReload(const FrpTunnel& next) {
        std::lock_guard<std::mutex> l(mu);
        if (cfg == next) return true;
        if (!processUp || !CanReloadFrpc(cfg, next, refsInEnv)) return false;
        cfg = next;
        reload = true;
        ResetItems();
        SetEvent(wake);
        return true;
    }
    void SetStatus(const std::string& st, const std::string& det = std::string(), const std::string& n = std::string(),
                   uint64_t retryAt = 0) {
        std::lock_guard<std::mutex> l(mu);
        status = st;
        detail = det;
        note = n;
        retryAtUnixMs = retryAt;
    }
    void ResetItems() {  // under mu, or before anyone else sees this
        proxies.clear();
        visitors.clear();
        for (const FrpProxy& p : cfg.proxies) proxies.push_back({p.name, kWaiting, std::string()});
        for (const FrpVisitor& v : cfg.visitors) visitors.push_back({v.name, kWaiting, std::string()});
    }
};

namespace {

// How one attempt ended.
struct Outcome {
    std::string code;         // "" = the stop
    std::string note;
    bool restartNow = false;  // a reload frpc did not take: start it again without a wait
    bool wasStable = false;   // connected for opts.stableMs
    bool wasConnected = false;
};

// The secrets of `t` as environment variables. "" or a secret_err code.
std::string SecretsToEnv(const FrpShared& s, const FrpTunnel& t, std::map<std::wstring, std::wstring>* env) {
    for (const std::string& ref : FrpSecretRefs(t)) {
        if (!s.opts.secrets) return secret_err::kMissing;
        std::string value;
        const std::string code = s.opts.secrets->Get(ref, &value);
        if (!code.empty()) return code;
        (*env)[Utf8ToWide(FrpcSecretEnvName(ref))] = Utf8ToWide(value);
        if (ref == t.tokenRef) (*env)[Utf8ToWide(kFrpcEnvToken)] = Utf8ToWide(value);
        SecureWipe(&value);
    }
    return std::string();
}

void WipeEnv(std::map<std::wstring, std::wstring>* env) {
    for (auto& kv : *env) WipeWide(&kv.second);
    env->clear();
}

// One running frpc, from its start to its end.
class Run {
public:
    explicit Run(FrpShared& s) : s_(s), dir_(RunRoot(s.opts.dataDir) + L"\\" + Utf8ToWide(s.id)) {}
    ~Run() {
        {
            std::lock_guard<std::mutex> l(s_.mu);
            s_.processUp = false;
            s_.reload = false;  // the next attempt reads the configuration anew
            s_.ResetItems();
        }
        process_.Kill();  // before the relay: it must not see the relay's end as a network error
        if (relay_) {
            relay_->SignalStop();
            const FrpRelayState r = relay_->Get();
            std::lock_guard<std::mutex> l(s_.mu);
            s_.doneUp += r.bytesUp;
            s_.doneDown += r.bytesDown;
            s_.up = s_.down = 0;
        }
        SecureWipe(&pass_);
    }
    Run(const Run&) = delete;
    Run& operator=(const Run&) = delete;

    Outcome Go() {
        Outcome o;
        o.code = Start(&o.note);
        if (o.code.empty() && !s_.stop.load()) Watch(&o);
        if (s_.stop.load()) o.code.clear();
        return o;
    }

private:
    std::string Start(std::string* note) {
        cfg_ = s_.Config();
        std::string code = EgressAvailability(cfg_.egress, s_.opts.tunnel.get(), s_.opts.egressPermitted);
        if (!code.empty()) return code;
        std::string why;
        if (!EnsureDirectory(RunRoot(s_.opts.dataDir), &why) || !EnsureDirectory(dir_, &why)) return store_err::kIoError;

        const std::wstring exe = Utf8ToWide(cfg_.frpcPath);
        const std::vector<std::wstring> own = OwnEnvironment();
        int v[3] = {};
        DWORD win32 = 0;
        code = ReadFrpcVersion(exe, dir_, FrpcEnvironment(own, {}), s_.opts.versionTimeoutMs, s_.stopEvent, v, &win32);
        if (!code.empty()) {
            if (code == frp_run_err::kStartFailed) *note = "Win32 error " + std::to_string(win32);
            return code;
        }

        FrpRelayOptions ro;
        ro.egress = cfg_.egress;
        ro.nodeId = cfg_.nodeId;
        ro.host = cfg_.serverHost;
        ro.port = cfg_.serverPort;
        ro.tunnel = s_.opts.tunnel;
        relay_ = std::make_unique<FrpRelay>(std::move(ro));
        adminPort_ = PickLoopbackPort();
        user_ = RandomHex(8);
        pass_ = RandomHex(16);
        if (!relay_->Start() || adminPort_ == 0 || user_.empty() || pass_.empty()) return fwd_err::kInternal;

        // The log is read to learn why frpc ended. One that cannot be deleted is read from here on.
        DeleteFileW(LogPath().c_str());
        ReadTail(LogPath(), 0, &logStart_);
        if (!WriteToml()) return store_err::kIoError;

        std::map<std::wstring, std::wstring> add;
        code = SecretsToEnv(s_, cfg_, &add);
        if (!code.empty()) {
            WipeEnv(&add);
            return code;
        }
        add[Utf8ToWide(kFrpcEnvAdminUser)] = Utf8ToWide(user_);
        add[Utf8ToWide(kFrpcEnvAdminPass)] = Utf8ToWide(pass_);
        std::vector<wchar_t> env = FrpcEnvironment(own, add);
        WipeEnv(&add);
        if (!s_.stop.load()) code = process_.Start(exe, L"-c frpc.toml", dir_, env, nullptr, &win32);
        WipeWide(&env);
        if (!code.empty()) {
            if (code == frp_run_err::kStartFailed) *note = "Win32 error " + std::to_string(win32);
            return code;
        }
        if (s_.stop.load()) return std::string();
        owns_ = process_.Membership();
        relay_->Allow(owns_);
        {
            std::lock_guard<std::mutex> l(s_.mu);
            s_.processUp = true;
            s_.refsInEnv = FrpSecretRefs(cfg_);
        }
        return process_.Resume() ? std::string() : std::string(frp_run_err::kStartFailed);
    }

    void Watch(Outcome* o) {
        uint64_t connectedAt = 0;
        uint64_t nextPoll = 0;
        uint64_t adminSeen = GetTickCount64();
        uint64_t droppedAt = 0;  // the last "disconnected" that was logged
        bool quiet = false;
        while (!s_.stop.load()) {
            const HANDLE events[3] = {s_.stopEvent, s_.wake, process_.process()};
            WaitForMultipleObjects(3, events, FALSE, kPollSliceMs);
            if (s_.stop.load()) return;
            DWORD exitCode = 0;
            if (!process_.Running(&exitCode)) {
                WhyItEnded(exitCode, o);
                return;
            }
            const uint64_t now = GetTickCount64();
            if (AdminIsFrpc()) {
                adminSeen = now;
                if (ReloadAsked()) {
                    if (!Reload()) {
                        o->restartNow = true;
                        return;
                    }
                    nextPoll = 0;
                }
            } else if (now - adminSeen >= s_.opts.adminWaitMs) {
                o->code = frp_run_err::kNoAdmin;
                return;
            }
            const FrpRelayState r = relay_->Get();
            {
                std::lock_guard<std::mutex> l(s_.mu);
                s_.up = r.bytesUp;
                s_.down = r.bytesDown;
            }
            // The connection to frps is the oldest link it answered (frpc multiplexes everything
            // over that one). Its number tells its end also when frpc was back within a slice.
            if (connected_ && link_ == 0) link_ = r.answeredLink;
            if (connected_ && (r.liveLinks == 0 || r.answeredLink != link_)) {
                connected_ = false;
                link_ = 0;
                connectedAt = 0;
                answeredBefore_ = 0;
                nextPoll = 0;
                const std::string why = r.lastDialError.empty() ? frp_run_err::kDisconnected : r.lastDialError;
                s_.SetStatus(ssh_status::kRetrying, why);
                quiet = droppedAt != 0 && now - droppedAt < kQuietMs;
                if (!quiet) {
                    droppedAt = now;
                    s_.Log(LogLevel::Warn, "disconnected (" + why + ")");
                }
            }
            if (connectedAt != 0 && now - connectedAt >= s_.opts.stableMs) o->wasStable = true;
            if (now < nextPoll) continue;
            nextPoll = now + (connected_ ? s_.opts.pollMs : kPollSliceMs);
            if (!Poll(r)) continue;
            if (!connected_) {
                connected_ = everConnected_ = true;
                link_ = relay_->Get().answeredLink;
                o->wasConnected = true;
                connectedAt = now;
                nextPoll = now + s_.opts.pollMs;
                s_.SetStatus(ssh_status::kConnected);
                if (!quiet) s_.Log(LogLevel::Info, "connected");
            }
        }
    }

    // Asks frpc how it is and shows it. True when the tunnel is connected (frp_manager.h).
    bool Poll(const FrpRelayState& r) {
        std::vector<FrpProxyState> states;
        if (!AdminIsFrpc()) return false;
        const AdminAnswer a = FrpcAdminGet(adminPort_, "/api/status", user_, pass_, s_.opts.adminTimeoutMs);
        if (a.status != 200 || !ParseFrpcStatus(a.body, &states)) return connected_;
        bool listed = false;
        std::vector<FrpItemStatus> proxies, visitors;
        for (const FrpProxy& p : cfg_.proxies) {
            FrpItemStatus item{p.name, kWaiting, std::string()};
            for (const FrpProxyState& st : states) {
                if (st.name != p.name) continue;
                item.status = st.status;
                item.detail = st.err;
                listed = true;
            }
            proxies.push_back(std::move(item));
        }
        // The first login of a frpc with proxies shows in its list. The list says nothing about a
        // later one (frpc keeps it across a reconnect), nor with visitors only: there, one link
        // has to stay -- a server that refuses the login ends it at once.
        const bool stayed = r.answeredLink != 0 && r.answeredLink == answeredBefore_;
        answeredBefore_ = r.answeredLink;
        const bool up = connected_ || (r.liveLinks > 0 && (stayed || (listed && !everConnected_)));
        for (const FrpVisitor& v : cfg_.visitors) {
            const bool mine = owns_(ListenerPid(v.listenAddr, v.listenPort));
            const char* st = mine ? rule_status::kListening : (connected_ ? rule_status::kBindFailed : kWaiting);
            visitors.push_back({v.name, st, std::string()});
        }
        std::lock_guard<std::mutex> l(s_.mu);
        if (!s_.reload) {  // else these are the items of the configuration before it
            s_.proxies = std::move(proxies);
            s_.visitors = std::move(visitors);
        }
        return up;
    }

    void WhyItEnded(DWORD exitCode, Outcome* o) {
        uint64_t size = 0;
        o->code = ClassifyFrpcLog(ReadTail(LogPath(), logStart_, &size));
        if (!o->code.empty()) return;
        o->code = relay_->Get().lastDialError;
        if (!o->code.empty()) return;
        o->code = frp_run_err::kExited;
        o->note = "exit code " + std::to_string(exitCode);
    }

    bool ReloadAsked() const {
        std::lock_guard<std::mutex> l(s_.mu);
        return s_.reload;
    }
    bool Reload() {
        {
            std::lock_guard<std::mutex> l(s_.mu);
            cfg_ = s_.cfg;
            s_.reload = false;
        }
        return WriteToml() &&
               FrpcAdminGet(adminPort_, "/api/reload", user_, pass_, s_.opts.reloadTimeoutMs).status == 200;
    }

    // Asked before every request: the password goes only to the frpc we started.
    bool AdminIsFrpc() const { return owns_(ListenerPid(kLoopbackAddr, adminPort_)); }
    bool WriteToml() const {
        return WriteWholeFile(dir_ + L"\\frpc.toml", FrpcToml(cfg_, relay_->port(), adminPort_));
    }
    std::wstring LogPath() const { return dir_ + L"\\frpc.log"; }

    FrpShared& s_;
    const std::wstring dir_;
    FrpTunnel cfg_;  // what frpc was last told
    std::unique_ptr<FrpRelay> relay_;
    JobProcess process_;
    OwnsPid owns_;  // set once process_ is started
    int adminPort_ = 0;
    std::string user_, pass_;
    uint64_t logStart_ = 0;
    bool connected_ = false;
    bool everConnected_ = false;
    uint64_t link_ = 0;  // while connected: the relay's number of the connection to frps
    uint64_t answeredBefore_ = 0;
};

void Supervise(std::shared_ptr<FrpShared> sp) {
    FrpShared& s = *sp;
    int failures = 0;
    std::string lastFailure;
    try {
        while (!s.stop.load()) {
            s.SetStatus(ssh_status::kConnecting);
            const Outcome o = Run(s).Go();
            if (s.stop.load()) break;
            if (o.restartNow) continue;
            if (o.wasStable) failures = 0;
            if (o.wasConnected) lastFailure.clear();
            if (IsTerminalFrpCode(o.code)) {
                s.SetStatus(o.code, std::string(), o.note);
                s.Log(LogLevel::Warn, "stopped (" + o.code + ")");
                s.Sleep(INFINITE);
                break;
            }
            const DWORD wait = s.opts.backoff ? s.opts.backoff(failures) : SshBackoffMs(failures);
            ++failures;
            s.SetStatus(ssh_status::kRetrying, o.code, o.note, UnixMsNow() + wait);
            if (o.code != lastFailure) {
                s.Log(LogLevel::Warn, "failed (" + o.code + "), retrying");
                lastFailure = o.code;
            }
            if (s.Sleep(wait)) break;
        }
    } catch (...) {
        s.SetStatus(fwd_err::kInternal);  // Keepable() is false now: the next Apply starts a new one
    }
    --s.threads;
}

bool WaitThreads(const FrpShared& s, uint64_t deadlineTick, const std::atomic<bool>* interrupt) {
    while (s.threads.load() > 0) {
        if (GetTickCount64() >= deadlineTick || (interrupt && interrupt->load())) return false;
        Sleep(kWaitSliceMs);
    }
    return true;
}

}  // namespace

bool IsTerminalFrpCode(const std::string& code) {
    static const char* const kTerminal[] = {
        frp_run_err::kMissing,  frp_run_err::kTooOld, frp_run_err::kLoginFailed,
        secret_err::kMissing,   secret_err::kUnreadable, secret_err::kBadRef,
        tunnel_err::kPermissionMissing, tunnel_err::kNeedsGhost, api_err::kGhostUnavailable,
    };
    for (const char* t : kTerminal) {
        if (code == t) return true;
    }
    return false;
}

FrpManager::FrpManager(FrpManagerOptions opts) : opts_(std::move(opts)) {}

FrpManager::~FrpManager() { Stop(); }

void FrpManager::PruneRetired() {
    std::vector<std::shared_ptr<FrpShared>> keep;
    for (auto& c : retired_) {
        if (c->threads.load() > 0) keep.push_back(std::move(c));
    }
    retired_.swap(keep);
}

void FrpManager::Apply(const std::vector<FrpTunnel>& tunnels, const std::set<std::string>& restart) {
    if (stopRequested_.load()) return;
    std::lock_guard<std::mutex> lock(mu_);
    if (stopped_ || stopRequested_.load()) return;

    std::vector<Entry> old;
    old.swap(entries_);
    std::vector<Entry> next;
    std::set<std::string> seen;
    for (const FrpTunnel& t : tunnels) {
        Entry e;
        e.cfg = t;
        if (!seen.insert(t.id).second) {
            e.status = ssh_status::kInvalid;
            e.detail = rule_err::kDuplicateId;
        } else if (t.enabled && restart.count(t.id) == 0) {
            for (Entry& o : old) {
                if (o.run && o.cfg.id == t.id && o.run->Keepable() && o.run->TakeReload(t)) e.run = std::move(o.run);
            }
        }
        next.push_back(std::move(e));
    }
    std::vector<std::shared_ptr<FrpShared>> stopping;
    for (Entry& o : old) {
        if (!o.run) continue;
        o.run->SignalStop();
        stopping.push_back(o.run);
        retired_.push_back(std::move(o.run));
    }
    // The next frpc of a tunnel uses the same directory and may listen on the same visitor
    // ports: the one before it must be gone.
    const uint64_t deadline = GetTickCount64() + opts_.stopBudgetMs;
    for (const auto& c : stopping) WaitThreads(*c, deadline, &stopRequested_);
    PruneRunDirs(opts_.dataDir, seen);
    for (Entry& e : next) {
        if (e.run || !e.status.empty()) continue;
        if (!e.cfg.enabled) {
            e.status = ssh_status::kDisabled;
            continue;
        }
        const std::string bad = ValidateStoredFrpTunnel(e.cfg);
        if (!bad.empty()) {
            e.status = ssh_status::kInvalid;
            e.detail = bad;
            continue;
        }
        auto run = std::make_shared<FrpShared>(e.cfg, opts_);
        ++run->threads;
        try {
            std::thread(Supervise, run).detach();
        } catch (...) {
            --run->threads;
            e.status = ssh_status::kInvalid;
            e.detail = fwd_err::kInternal;
            continue;
        }
        e.run = std::move(run);
    }
    entries_.swap(next);
    PruneRetired();
}

std::vector<FrpTunnelStatus> FrpManager::Snapshot() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<FrpTunnelStatus> out;
    for (const Entry& e : entries_) {
        FrpTunnelStatus s;
        s.id = e.cfg.id;
        if (e.run) {
            const FrpShared& r = *e.run;
            std::lock_guard<std::mutex> l(r.mu);
            s.status = r.status;
            s.detail = r.detail;
            s.note = r.note;
            s.retryAtUnixMs = r.retryAtUnixMs;
            s.bytesUp = r.doneUp + r.up;
            s.bytesDown = r.doneDown + r.down;
            s.proxies = r.proxies;
            s.visitors = r.visitors;
        } else {
            s.status = e.status;
            s.detail = e.detail;
            for (const FrpProxy& p : e.cfg.proxies) s.proxies.push_back({p.name, ssh_status::kStopped, std::string()});
            for (const FrpVisitor& v : e.cfg.visitors) {
                s.visitors.push_back({v.name, ssh_status::kStopped, std::string()});
            }
        }
        out.push_back(std::move(s));
    }
    return out;
}

void FrpManager::SignalStop() {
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
        if (e.run) e.run->SignalStop();
    }
    for (auto& c : retired_) c->SignalStop();
}

void FrpManager::Stop() {
    SignalStop();
    const uint64_t deadline = stopTick_.load() + opts_.stopBudgetMs;
    std::vector<std::shared_ptr<FrpShared>> waiting;
    {
        std::lock_guard<std::mutex> lock(mu_);
        if (stopped_) return;
        stopped_ = true;
        for (Entry& e : entries_) {
            if (e.run) retired_.push_back(std::move(e.run));
        }
        entries_.clear();
        waiting = retired_;
    }
    // Without the lock: Snapshot() -- the page's poll -- must not wait out the stop budget.
    for (auto& c : waiting) WaitThreads(*c, deadline, nullptr);
    waiting.clear();
    std::lock_guard<std::mutex> lock(mu_);
    PruneRetired();
}

int FrpManager::StragglerThreads() const {
    std::lock_guard<std::mutex> lock(mu_);
    int n = 0;
    for (const auto& c : retired_) n += c->threads.load();
    return n;
}

}  // namespace pf
