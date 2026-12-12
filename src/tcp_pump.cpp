#include "tcp_pump.h"

#include "forward_common.h"  // kPollSliceMs

#include <memory>

namespace pf {

namespace {

bool SetNonBlocking(SOCKET s) {
    u_long one = 1;
    return ioctlsocket(s, FIONBIO, &one) == 0;
}

void SetNoDelay(SOCKET s) {
    BOOL one = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
}

// One direction of a connection.
struct Direction {
    SOCKET src = INVALID_SOCKET;
    SOCKET dst = INVALID_SOCKET;
    std::unique_ptr<char[]> buf;
    size_t len = 0;  // bytes in buf
    size_t off = 0;  // bytes of buf already sent
    bool srcEof = false;
    bool shut = false;  // dst got shutdown(SD_SEND): this direction is finished
    std::atomic<uint64_t>* counter = nullptr;
};

// Reads what `d.src` has when the buffer is empty. False on a connection error.
bool PumpRead(Direction& d) {
    if (d.srcEof || d.len != 0) return true;
    const int n = recv(d.src, d.buf.get(), static_cast<int>(kPumpBufferBytes), 0);
    if (n > 0) {
        d.len = static_cast<size_t>(n);
        d.off = 0;
        return true;
    }
    if (n == 0) {
        d.srcEof = true;
        return true;
    }
    return WSAGetLastError() == WSAEWOULDBLOCK;
}

// Sends what is buffered; forwards EOF once everything was sent. False on an error.
bool PumpWrite(Direction& d) {
    while (d.off < d.len) {
        const int n = send(d.dst, d.buf.get() + d.off, static_cast<int>(d.len - d.off), 0);
        if (n > 0) {
            d.off += static_cast<size_t>(n);
            *d.counter += static_cast<uint64_t>(n);
            continue;
        }
        if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) return true;
        return false;
    }
    d.len = d.off = 0;
    if (d.srcEof && !d.shut) {
        // Half-close: the other side learns that no more is coming, and can still answer.
        if (shutdown(d.dst, SD_SEND) != 0) return false;
        d.shut = true;
    }
    return true;
}

// One side of the connection failed. Best effort, within one slice: hand the healthy side
// (d.dst) what is still buffered for it; then make its close abortive, so that it sees a
// reset -- the stream did not end, it broke. (A direction already shut forwarded a real EOF
// and has nothing buffered; the close is made abortive all the same.)
void FlushToHealthy(const std::atomic<bool>& stop, Direction& d) {
    if (!d.shut && d.off < d.len) {
        size_t sent = 0;
        detail::FlushBuffered(d.dst, d.buf.get() + d.off, d.len - d.off, kPollSliceMs, &stop, &sent);
        *d.counter += sent;
        d.off += sent;
    }
    linger abort = {1, 0};
    setsockopt(d.dst, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&abort), sizeof(abort));
}

}  // namespace

namespace detail {

bool FlushBuffered(SOCKET dst, const char* data, size_t len, DWORD budgetMs, const std::atomic<bool>* stop,
                   size_t* sent) {
    *sent = 0;
    const uint64_t deadline = GetTickCount64() + budgetMs;
    while (*sent < len) {
        if (stop && stop->load()) return false;
        const uint64_t now = GetTickCount64();
        if (now >= deadline) return false;
        fd_set w;
        FD_ZERO(&w);
        FD_SET(dst, &w);
        const uint64_t left = deadline - now;
        timeval tv = {static_cast<long>(left / 1000), static_cast<long>(left % 1000) * 1000};
        const int ready = select(0, nullptr, &w, nullptr, &tv);
        if (ready == SOCKET_ERROR) return false;
        if (ready == 0) continue;
        const int n = send(dst, data + *sent, static_cast<int>(len - *sent), 0);
        if (n > 0) {
            *sent += static_cast<size_t>(n);
            continue;
        }
        if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) continue;
        return false;
    }
    return true;
}

}  // namespace detail

bool PumpSockets(SOCKET a, SOCKET b, const std::atomic<bool>& stop, std::atomic<uint64_t>* aToB,
                 std::atomic<uint64_t>* bToA) {
    if (!SetNonBlocking(a) || !SetNonBlocking(b)) return false;
    SetNoDelay(a);
    SetNoDelay(b);
    Direction up;
    up.src = a;
    up.dst = b;
    up.buf.reset(new char[kPumpBufferBytes]);
    up.counter = aToB;
    Direction down;
    down.src = b;
    down.dst = a;
    down.buf.reset(new char[kPumpBufferBytes]);
    down.counter = bToA;
    Direction* dirs[2] = {&up, &down};

    while (!stop.load()) {
        if (up.shut && down.shut) return true;
        fd_set r;
        fd_set w;
        FD_ZERO(&r);
        FD_ZERO(&w);
        for (Direction* d : dirs) {
            if (!d->srcEof && d->len == 0) FD_SET(d->src, &r);
            if (d->off < d->len) FD_SET(d->dst, &w);
        }
        // Not reachable (a direction that neither reads nor writes has finished), but a
        // select() with no socket at all fails rather than waits.
        if (r.fd_count == 0 && w.fd_count == 0) return true;
        timeval tv = {0, static_cast<long>(kPollSliceMs) * 1000};
        const int n = select(0, r.fd_count ? &r : nullptr, w.fd_count ? &w : nullptr, nullptr, &tv);
        if (n == SOCKET_ERROR) return true;
        for (Direction* d : dirs) {
            Direction* other = d == &up ? &down : &up;
            if (FD_ISSET(d->src, &r) && !PumpRead(*d)) {
                FlushToHealthy(stop, *d);  // d->src failed; d->dst is the healthy side
                return true;
            }
            // Written straight after reading (usually possible at once), or when the
            // destination became writable again.
            if (!PumpWrite(*d)) {
                FlushToHealthy(stop, *other);  // d->dst failed; other->dst (== d->src) is healthy
                return true;
            }
        }
    }
    return true;
}

}  // namespace pf
