#include "forward_tcp.h"

#include "dialer.h"
#include "tcp_listener.h"
#include "tcp_pump.h"
#include "util_str.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <chrono>
#include <condition_variable>
#include <exception>
#include <memory>
#include <mutex>
#include <utility>
#include <vector>

namespace pf {

struct TcpShared {
    Rule rule;
    ForwardContext ctx;
    RuleStats stats;
    std::atomic<bool> stop{false};
    // Signalled with `stop`: what a thread waits on instead of sleeping (an accept error's
    // pause, a name lookup).
    HANDLE stopEvent = nullptr;
    bool wsaOk = false;

    mutable std::mutex mu;
    std::string status = rule_status::kStopped;
    std::string detail;

    std::mutex aliveMu;
    std::condition_variable aliveCv;
    int alive = 0;  // connection threads

    TcpShared(const Rule& r, ForwardContext c) : rule(r), ctx(std::move(c)) {
        if (!ctx.globalConnections) ctx.globalConnections = std::make_shared<std::atomic<int>>(0);
        stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        // A Winsock reference of our own: a straggler thread may outlive every other user.
        WSADATA d;
        wsaOk = WSAStartup(MAKEWORD(2, 2), &d) == 0;
    }
    ~TcpShared() {
        if (stopEvent) CloseHandle(stopEvent);
        if (wsaOk) WSACleanup();
    }
    TcpShared(const TcpShared&) = delete;
    TcpShared& operator=(const TcpShared&) = delete;

    void SetStatus(const std::string& st, const std::string& det) {
        std::lock_guard<std::mutex> lock(mu);
        status = st;
        detail = det;
    }
    std::string Status() const {
        std::lock_guard<std::mutex> lock(mu);
        return status;
    }

    void Log(LogLevel level, const std::string& text) {
        if (!ctx.log) return;
        try {
            ctx.log(level, text, LogFields{{"rule", rule.id}});
        } catch (...) {
            // A log that cannot be written must not take a forwarding thread down.
        }
    }
    std::string Who() const { return "rule \"" + rule.name + "\""; }

    // Records a failure; logs only the first of a run of the same code.
    void Fail(const std::string& code) {
        if (stats.RecordError(code)) Log(LogLevel::Warn, Who() + ": a connection failed: " + code);
    }

    bool ViaNode() const { return rule.egress != EgressKind::Direct; }
    // "" when this rule may listen.
    std::string NodeAvailability() const {
        if (!ViaNode()) return std::string();
        if (!ctx.tunnel) return rule_status::kNeedsGhost;
        return ctx.tunnel->Availability();
    }
};

namespace {

void SetNoInherit(SOCKET s) { SetHandleInformation(reinterpret_cast<HANDLE>(s), HANDLE_FLAG_INHERIT, 0); }

// Test seam (testing::InjectAcceptErrors): takes one injected fault, if any is left.
bool TakeFault(std::atomic<int>& count, const std::atomic<int>& error, int* out) {
    int cur = count.load();
    while (cur > 0) {
        if (count.compare_exchange_weak(cur, cur - 1)) {
            *out = error.load();
            return true;
        }
    }
    return false;
}

// Takes one slot of the global limit, or fails when it is full.
bool TryTakeGlobal(std::atomic<int>& g, int max) {
    int cur = g.load();
    do {
        if (cur >= max) return false;
    } while (!g.compare_exchange_weak(cur, cur + 1));
    return true;
}

std::atomic<int> g_acceptFaults{0};
std::atomic<int> g_acceptFaultError{0};

struct ConnectionExit {
    TcpShared& s;
    ~ConnectionExit() {
        --s.stats.activeConnections;
        --*s.ctx.globalConnections;
        std::lock_guard<std::mutex> lock(s.aliveMu);
        --s.alive;
        s.aliveCv.notify_all();
    }
};

void ConnectionMain(std::shared_ptr<TcpShared> sp, SOCKET clientSock) {
    TcpShared& s = *sp;
    ConnectionExit exitGuard{s};
    UniqueSocket client(clientSock);
    try {
        UniqueSocket remote;
        const DialCancel cancel{&s.stop, s.stopEvent};
        const std::string code = DialTcp(s.rule.egress, s.rule.nodeId, s.rule.remoteHost, s.rule.remotePort,
                                         s.ctx.tunnel.get(), cancel, &remote);
        if (!code.empty()) {
            // Fail closed: the client connection is closed (by `client` going out of scope)
            // and nothing else is tried. A failure caused by our own stop is not an error.
            if (!s.stop.load()) s.Fail(code);
            return;
        }
        if (s.stop.load()) return;
        s.stats.NoteSuccess();
        if (!PumpSockets(client.get(), remote.get(), s.stop, &s.stats.bytesUp, &s.stats.bytesDown)) {
            s.Fail(fwd_err::kInternal);
        }
    } catch (...) {
        if (!s.stop.load()) s.Fail(fwd_err::kInternal);
    }
}

void AcceptLoop(std::shared_ptr<TcpShared> sp, SOCKET listenSock) {
    TcpShared& s = *sp;
    UniqueSocket listener(listenSock);
    while (!s.stop.load()) {
        const std::string avail = s.NodeAvailability();
        if (!avail.empty()) {
            // Ghost became unusable while we listened (a 401): stop listening, and say why.
            s.SetStatus(avail, std::string());
            s.Log(LogLevel::Warn, s.Who() + " stopped listening: " + avail);
            return;
        }
        fd_set r;
        FD_ZERO(&r);
        FD_SET(listener.get(), &r);
        timeval tv = {0, static_cast<long>(kPollSliceMs) * 1000};
        const int n = select(0, &r, nullptr, nullptr, &tv);
        if (n == SOCKET_ERROR) {
            s.Fail(fwd_err::kInternal);
            s.SetStatus(rule_status::kStopped, fwd_err::kInternal);
            return;
        }
        if (n == 0) continue;
        SOCKET accepted = INVALID_SOCKET;
        int fault = 0;
        if (TakeFault(g_acceptFaults, g_acceptFaultError, &fault)) {
            WSASetLastError(fault);
        } else {
            accepted = accept(listener.get(), nullptr, nullptr);
        }
        UniqueSocket c(accepted);
        if (!c) {
            const int e = WSAGetLastError();
            // Nothing to take after all, or a connection reset before we took it.
            if (e == WSAEWOULDBLOCK || e == WSAECONNRESET) continue;
            // Anything else (out of buffers, out of handles) would come straight back: the
            // listener stays readable. Record it and give the system one slice instead of
            // spinning on it.
            s.Fail(fwd_err::kInternal);
            WaitForSingleObject(s.stopEvent, kPollSliceMs);
            continue;
        }
        SetNoInherit(c.get());
        if (s.stop.load()) break;

        // Only this thread increments activeConnections, so check-then-increment is exact;
        // the global counter is shared by every rule and taken with a compare-exchange.
        if (s.stats.activeConnections.load() >= static_cast<uint64_t>(s.rule.maxConnections) ||
            !TryTakeGlobal(*s.ctx.globalConnections, s.ctx.globalMax)) {
            ++s.stats.rejectedConnections;
            s.Fail(fwd_err::kConnectionLimit);
            continue;  // `c` closes
        }
        ++s.stats.activeConnections;
        ++s.stats.totalConnections;
        {
            std::lock_guard<std::mutex> lock(s.aliveMu);
            ++s.alive;
        }
        const SOCKET raw = c.Release();
        try {
            std::thread([sp, raw] {
                try {
                    ConnectionMain(sp, raw);
                } catch (...) {
                }
            }).detach();
        } catch (...) {
            // No thread: undo what ConnectionMain's exit would have undone.
            closesocket(raw);
            --s.stats.activeConnections;
            --*s.ctx.globalConnections;
            {
                std::lock_guard<std::mutex> lock(s.aliveMu);
                --s.alive;
                s.aliveCv.notify_all();
            }
            s.Fail(fwd_err::kInternal);
        }
    }
}

}  // namespace

namespace testing {

void InjectAcceptErrors(int count, int wsaError) {
    g_acceptFaultError.store(wsaError);
    g_acceptFaults.store(count);
}

}  // namespace testing

std::string BindFailureDetail(int wsaError, Proto proto) {
    std::string d = "WSA error " + std::to_string(wsaError);
    switch (wsaError) {
        case WSAEACCES:
            d += std::string(": access denied. Windows may reserve this port (Hyper-V, WSL, Docker): see "
                             "`netsh interface ipv4 show excludedportrange protocol=") +
                 ProtoName(proto) + "`; or another program holds it exclusively";
            break;
        case WSAEADDRINUSE:
            d += ": the address is already in use by another program";
            break;
        case WSAEADDRNOTAVAIL:
            d += ": the address does not belong to this machine (any more)";
            break;
        default:
            break;
    }
    return d;
}

TcpForwarder::TcpForwarder(const Rule& rule, ForwardContext ctx)
    : s_(std::make_shared<TcpShared>(rule, std::move(ctx))) {}

TcpForwarder::~TcpForwarder() {
    // Connection threads are detached and own what they use; only the accept thread is ours.
    SignalStop();
    if (accept_.joinable()) accept_.join();
}

const Rule& TcpForwarder::rule() const { return s_->rule; }

void TcpForwarder::Start() {
    TcpShared& s = *s_;
    if (s.rule.proto != Proto::Tcp) {
        s.SetStatus(rule_status::kNotSupported, std::string());
        return;
    }
    const std::string avail = s.NodeAvailability();
    if (!avail.empty()) {
        // A via-node rule that cannot get a tunnel does not listen: a client must not be
        // accepted only to be closed every time.
        s.SetStatus(avail, std::string());
        s.Log(LogLevel::Warn, s.Who() + " is not listening: " + avail);
        return;
    }
    if (!s.wsaOk) {
        s.SetStatus(rule_status::kBindFailed, fwd_err::kInternal);
        return;
    }

    UniqueSocket l;
    const int err = OpenTcpListener(s.rule.listenAddr, s.rule.listenPort, &l);
    if (err != 0) {
        const std::string detail = BindFailureDetail(err);
        s.SetStatus(rule_status::kBindFailed, detail);
        s.stats.RecordError(fwd_err::kBindFailed);
        s.Log(LogLevel::Warn, s.Who() + " cannot listen on " + s.rule.listenAddr + ":" +
                                  std::to_string(s.rule.listenPort) + ": " + detail);
        return;
    }

    s.SetStatus(rule_status::kListening, std::string());
    const SOCKET raw = l.Release();
    try {
        accept_ = std::thread([sp = s_, raw] {
            try {
                AcceptLoop(sp, raw);
            } catch (...) {
            }
        });
    } catch (...) {
        closesocket(raw);
        s.SetStatus(rule_status::kStopped, fwd_err::kInternal);
        return;
    }
    s.Log(LogLevel::Info,
          s.Who() + " listening on " + s.rule.listenAddr + ":" + std::to_string(s.rule.listenPort));
}

void TcpForwarder::SignalStop() {
    s_->stop.store(true);
    if (s_->stopEvent) SetEvent(s_->stopEvent);
    std::lock_guard<std::mutex> lock(s_->mu);
    if (s_->status == rule_status::kListening) s_->status = rule_status::kStopped;
}

bool TcpForwarder::WaitStopped(uint64_t deadlineTick) {
    // The accept thread notices the flag within one poll slice.
    if (accept_.joinable()) accept_.join();
    std::unique_lock<std::mutex> lock(s_->aliveMu);
    for (;;) {
        if (s_->alive == 0) return true;
        const uint64_t now = GetTickCount64();
        if (now >= deadlineTick) return false;
        s_->aliveCv.wait_for(lock, std::chrono::milliseconds(deadlineTick - now));
    }
}

RuleStatus TcpForwarder::Snapshot() const {
    RuleStatus r;
    r.id = s_->rule.id;
    {
        std::lock_guard<std::mutex> lock(s_->mu);
        r.status = s_->status;
        r.detail = s_->detail;
    }
    r.stats = s_->stats.Snapshot();
    return r;
}

int TcpForwarder::ThreadsAlive() const {
    std::lock_guard<std::mutex> lock(s_->aliveMu);
    return s_->alive;
}

}  // namespace pf
