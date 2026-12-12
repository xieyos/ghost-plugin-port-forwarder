#include "frp_relay.h"

#include "dialer.h"
#include "forward_common.h"
#include "frpc_config.h"
#include "tcp_pump.h"
#include "unique_socket.h"

#include <atomic>
#include <mutex>
#include <thread>
#include <vector>

namespace pf {

namespace {

struct Link {
    uint64_t number = 0;
    std::atomic<uint64_t> up{0};
    std::atomic<uint64_t> down{0};
};

}  // namespace

struct FrpRelayShared {
    explicit FrpRelayShared(FrpRelayOptions o) : opts(std::move(o)) {
        stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        // A Winsock reference of our own: a straggler thread may outlive every other user.
        WSADATA d;
        wsaOk = WSAStartup(MAKEWORD(2, 2), &d) == 0;
    }
    ~FrpRelayShared() {
        if (stopEvent) CloseHandle(stopEvent);
        if (wsaOk) WSACleanup();
    }
    FrpRelayShared(const FrpRelayShared&) = delete;
    FrpRelayShared& operator=(const FrpRelayShared&) = delete;

    const FrpRelayOptions opts;
    std::atomic<bool> stop{false};
    HANDLE stopEvent = nullptr;
    bool wsaOk = false;
    int port = 0;
    std::atomic<int> threads{0};
    std::atomic<int> connections{0};  // accepted and not finished, dialing ones included

    mutable std::mutex mu;
    OwnsPid owns;  // null = nobody
    uint64_t nextLink = 1;
    std::vector<std::shared_ptr<Link>> live;  // oldest first
    uint64_t doneUp = 0, doneDown = 0;        // of links that ended
    std::string lastDialError;
    int refused = 0;
};

namespace {

struct Counted {
    explicit Counted(std::atomic<int>& c) : n(c) {}
    ~Counted() { --n; }
    std::atomic<int>& n;
};

// The link while it is joined: listed on the way in, its bytes kept on the way out.
class LiveLink {
public:
    explicit LiveLink(FrpRelayShared& s) : s_(s), link(std::make_shared<Link>()) {
        std::lock_guard<std::mutex> lock(s_.mu);
        link->number = s_.nextLink++;
        s_.live.push_back(link);
        s_.lastDialError.clear();
    }
    ~LiveLink() {
        std::lock_guard<std::mutex> lock(s_.mu);
        s_.doneUp += link->up.load();
        s_.doneDown += link->down.load();
        for (size_t i = 0; i < s_.live.size(); ++i) {
            if (s_.live[i] == link) {
                s_.live.erase(s_.live.begin() + static_cast<std::ptrdiff_t>(i));
                break;
            }
        }
    }
    LiveLink(const LiveLink&) = delete;
    LiveLink& operator=(const LiveLink&) = delete;

private:
    FrpRelayShared& s_;

public:
    const std::shared_ptr<Link> link;
};

void ServeClient(FrpRelayShared& s, UniqueSocket client) {
    UniqueSocket remote;
    const DialCancel cancel{&s.stop, s.stopEvent};
    std::string code =
        DialTcp(s.opts.egress, s.opts.nodeId, s.opts.host, s.opts.port, s.opts.tunnel.get(), cancel, &remote);
    if (s.stop.load()) return;
    if (!code.empty()) {
        if (s.opts.egress == EgressKind::Direct &&
            (code == fwd_err::kResolveFailed || code == fwd_err::kConnectFailed)) {
            code = frp_run_err::kUnreachable;
        }
        std::lock_guard<std::mutex> lock(s.mu);
        s.lastDialError = code;
        return;  // `client` closes: frpc sees its server connection end
    }
    LiveLink live(s);
    PumpSockets(client.get(), remote.get(), s.stop, &live.link->up, &live.link->down);
}

int PeerPort(SOCKET c) {
    sockaddr_in a = {};
    int len = sizeof(a);
    return getpeername(c, reinterpret_cast<sockaddr*>(&a), &len) == 0 ? ntohs(a.sin_port) : 0;
}

bool IsAllowed(const FrpRelayShared& s, SOCKET c) {
    OwnsPid owns;
    {
        std::lock_guard<std::mutex> lock(s.mu);
        owns = s.owns;
    }
    const int peer = PeerPort(c);
    return owns && peer != 0 && owns(LoopbackConnectionPid(peer, s.port));
}

void AcceptClients(const std::shared_ptr<FrpRelayShared>& sp, SOCKET listener) {
    FrpRelayShared& s = *sp;
    while (!s.stop.load()) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(listener, &rd);
        timeval tv = {0, static_cast<long>(kPollSliceMs) * 1000};
        const int n = select(0, &rd, nullptr, nullptr, &tv);
        if (s.stop.load() || n == SOCKET_ERROR) return;
        if (n == 0) continue;
        UniqueSocket c(accept(listener, nullptr, nullptr));
        if (!c) {
            const int e = WSAGetLastError();
            // Out of buffers or handles comes straight back: wait a slice instead of spinning.
            if (e != WSAEWOULDBLOCK && e != WSAECONNRESET) WaitForSingleObject(s.stopEvent, kPollSliceMs);
            continue;
        }
        SetHandleInformation(reinterpret_cast<HANDLE>(c.get()), HANDLE_FLAG_INHERIT, 0);
        if (!IsAllowed(s, c.get())) {
            std::lock_guard<std::mutex> lock(s.mu);
            ++s.refused;
            continue;  // `c` closes
        }
        if (s.connections.load() >= kMaxFrpRelayLinks) continue;
        ++s.connections;
        ++s.threads;
        const SOCKET raw = c.Release();
        try {
            std::thread([sp, raw] {
                Counted thread(sp->threads);
                Counted connection(sp->connections);
                UniqueSocket client(raw);
                try {
                    ServeClient(*sp, std::move(client));
                } catch (...) {
                }
            }).detach();
        } catch (...) {
            closesocket(raw);
            --s.threads;
            --s.connections;
        }
    }
}

// 127.0.0.1 on a port the system picks: exclusive, not inheritable, non-blocking.
UniqueSocket ListenAnyPort(int* port) {
    UniqueSocket l(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                              WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    if (!l) return l;
    BOOL one = TRUE;
    u_long nb = 1;
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int len = sizeof(a);
    if (setsockopt(l.get(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&one), sizeof(one)) != 0 ||
        bind(l.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || listen(l.get(), SOMAXCONN) != 0 ||
        ioctlsocket(l.get(), FIONBIO, &nb) != 0 ||
        getsockname(l.get(), reinterpret_cast<sockaddr*>(&a), &len) != 0) {
        return UniqueSocket();
    }
    *port = ntohs(a.sin_port);
    return l;
}

}  // namespace

FrpRelay::FrpRelay(FrpRelayOptions o) : s_(std::make_shared<FrpRelayShared>(std::move(o))) {}

FrpRelay::~FrpRelay() { SignalStop(); }

bool FrpRelay::Start() {
    if (s_->port != 0 || s_->stop.load()) return false;
    UniqueSocket l = ListenAnyPort(&s_->port);
    if (!l) return false;
    const SOCKET raw = l.Release();
    ++s_->threads;
    try {
        std::thread([sp = s_, raw] {
            Counted thread(sp->threads);
            UniqueSocket listener(raw);
            try {
                AcceptClients(sp, listener.get());
            } catch (...) {
            }
        }).detach();
    } catch (...) {
        closesocket(raw);
        --s_->threads;
        return false;
    }
    return true;
}

int FrpRelay::port() const { return s_->port; }

void FrpRelay::Allow(OwnsPid owns) {
    std::lock_guard<std::mutex> lock(s_->mu);
    s_->owns = std::move(owns);
}

FrpRelayState FrpRelay::Get() const {
    FrpRelayState out;
    std::lock_guard<std::mutex> lock(s_->mu);
    out.liveLinks = static_cast<int>(s_->live.size());
    out.bytesUp = s_->doneUp;
    out.bytesDown = s_->doneDown;
    for (const auto& l : s_->live) {
        const uint64_t down = l->down.load();
        out.bytesUp += l->up.load();
        out.bytesDown += down;
        if (down > 0 && out.answeredLink == 0) out.answeredLink = l->number;
    }
    out.lastDialError = s_->lastDialError;
    out.refused = s_->refused;
    return out;
}

void FrpRelay::SignalStop() {
    s_->stop.store(true);
    if (s_->stopEvent) SetEvent(s_->stopEvent);
}

bool FrpRelay::WaitStopped(uint64_t deadlineTick) {
    while (s_->threads.load() > 0) {
        if (GetTickCount64() >= deadlineTick) return false;
        Sleep(10);
    }
    return true;
}

}  // namespace pf
