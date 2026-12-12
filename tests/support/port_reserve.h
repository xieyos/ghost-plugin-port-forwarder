// Ports for the rules of a test, held until the moment they are needed.
//
// "Bind port 0, read the port, close, use it later" leaves a window in which anything else
// on the machine can take the port -- and a TCP pick says nothing about whether UDP is free
// on the same number. ReservePort() holds 127.0.0.1:<port> for BOTH protocols (a listening
// TCP socket and a bound UDP socket) and never hands out the same port twice in a process;
// ReleasePorts(rules) lets go of the listen ports of `rules` just before they are applied;
// ReleaseOne/HoldOne hand over and take back one protocol at a time.
#pragma once

#include "rules.h"
#include "test_support.h"

#include <cstdio>
#include <map>
#include <mutex>
#include <set>
#include <vector>

namespace pf_test {

namespace detail {

struct Held {
    SOCKET tcp = INVALID_SOCKET;
    SOCKET udp = INVALID_SOCKET;
};

inline std::mutex& ReserveMu() {
    static std::mutex mu;
    return mu;
}
inline std::map<int, Held>& HeldPorts() {
    static std::map<int, Held> held;
    return held;
}
inline std::set<int>& HandedPorts() {
    static std::set<int> handed;
    return handed;
}

// A socket of `type` (SOCK_STREAM or SOCK_DGRAM) bound to 127.0.0.1:<port>; 0 lets the system
// choose. INVALID_SOCKET when it cannot be bound (WSAGetLastError() says why).
inline SOCKET BindLoopbackPort(int type, int port) {
    SOCKET s = WSASocketW(AF_INET, type, type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP, nullptr, 0,
                          WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) return s;
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(static_cast<u_short>(port));
    if (bind(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
        const int e = WSAGetLastError();
        closesocket(s);
        WSASetLastError(e);
        return INVALID_SOCKET;
    }
    return s;
}

// The port `s` is bound to, 0 when it cannot be read.
inline int BoundPort(SOCKET s) {
    sockaddr_in a = {};
    int len = sizeof(a);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&a), &len) != 0) return 0;
    return ntohs(a.sin_port);
}

}  // namespace detail

// 0 when no port could be reserved; stderr then says why. The two protocols take turns at
// letting the system choose: it hands out ports one after the other, so a search led by one
// protocol alone can spend every attempt inside a block that is taken for the other.
inline int ReservePort() {
    std::lock_guard<std::mutex> lock(detail::ReserveMu());
    int lastError = 0;
    for (int attempt = 0; attempt < 100; ++attempt) {
        const bool tcpLeads = attempt % 2 == 0;
        const int leadType = tcpLeads ? SOCK_STREAM : SOCK_DGRAM;
        SOCKET lead = detail::BindLoopbackPort(leadType, 0);
        if (lead == INVALID_SOCKET) {
            lastError = WSAGetLastError();
            continue;
        }
        const int port = detail::BoundPort(lead);
        if (port == 0 || detail::HandedPorts().count(port) != 0) {
            closesocket(lead);
            continue;
        }
        SOCKET other = detail::BindLoopbackPort(tcpLeads ? SOCK_DGRAM : SOCK_STREAM, port);
        if (other == INVALID_SOCKET) {  // the number is taken for the other protocol
            lastError = WSAGetLastError();
            closesocket(lead);
            continue;
        }
        detail::Held h;
        h.tcp = tcpLeads ? lead : other;
        h.udp = tcpLeads ? other : lead;
        if (listen(h.tcp, SOMAXCONN) != 0) {
            lastError = WSAGetLastError();
            closesocket(h.tcp);
            closesocket(h.udp);
            continue;
        }
        detail::HeldPorts()[port] = h;
        detail::HandedPorts().insert(port);
        return port;
    }
    std::fprintf(stderr, "ReservePort: no port free for both TCP and UDP (last error %d)\n", lastError);
    return 0;
}

inline void ReleasePort(int port) {
    std::lock_guard<std::mutex> lock(detail::ReserveMu());
    auto it = detail::HeldPorts().find(port);
    if (it == detail::HeldPorts().end()) return;
    if (it->second.tcp != INVALID_SOCKET) closesocket(it->second.tcp);
    if (it->second.udp != INVALID_SOCKET) closesocket(it->second.udp);
    detail::HeldPorts().erase(it);
}

// One protocol of a reserved port, for a test that hands the code under test only the protocol
// it binds and keeps the other, and that takes the port back whenever that code has let go of
// it (a rule disabled, the process stopped) -- so nothing else on the machine can take it in
// between.
enum class Proto { Tcp, Udp };

// Lets go of one protocol of a held port; the other stays held.
inline void ReleaseOne(int port, Proto which) {
    std::lock_guard<std::mutex> lock(detail::ReserveMu());
    auto it = detail::HeldPorts().find(port);
    if (it == detail::HeldPorts().end()) return;
    SOCKET& s = which == Proto::Tcp ? it->second.tcp : it->second.udp;
    if (s != INVALID_SOCKET) closesocket(s);
    s = INVALID_SOCKET;
    if (it->second.tcp == INVALID_SOCKET && it->second.udp == INVALID_SOCKET) detail::HeldPorts().erase(it);
}

// Holds one protocol of a port ReservePort() handed out, again, with SO_EXCLUSIVEADDRUSE (no
// one can share it meanwhile). False, holding nothing new, when that protocol is already held
// by this process or the bind fails -- someone else still holds it. Doubles as the check "the
// code under test does not hold this port".
inline bool HoldOne(int port, Proto which) {
    std::lock_guard<std::mutex> lock(detail::ReserveMu());
    if (detail::HandedPorts().count(port) == 0) return false;
    detail::Held& h = detail::HeldPorts()[port];  // a new entry holds nothing yet
    SOCKET& slot = which == Proto::Tcp ? h.tcp : h.udp;
    auto forgetIfEmpty = [&] {
        if (h.tcp == INVALID_SOCKET && h.udp == INVALID_SOCKET) detail::HeldPorts().erase(port);
    };
    if (slot != INVALID_SOCKET) return false;
    const bool tcp = which == Proto::Tcp;
    SOCKET s = WSASocketW(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, tcp ? IPPROTO_TCP : IPPROTO_UDP, nullptr, 0,
                          WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) {
        forgetIfEmpty();
        return false;
    }
    BOOL one = TRUE;
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(static_cast<u_short>(port));
    if (setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&one), sizeof(one)) != 0 ||
        bind(s, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || (tcp && listen(s, 1) != 0)) {
        closesocket(s);
        forgetIfEmpty();
        return false;
    }
    slot = s;
    return true;
}

inline void ReleasePorts(const std::vector<pf::Rule>& rules) {
    for (const pf::Rule& r : rules) ReleasePort(r.listenPort);
}

}  // namespace pf_test
