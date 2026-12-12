#include "tcp_listener.h"

#include "util_str.h"

#include <ws2tcpip.h>

namespace pf {

int OpenTcpListener(const std::string& addr, int port, UniqueSocket* out) {
    // Overlapped like every other socket here (accepted sockets inherit it): on a
    // non-overlapped socket handle, blocking calls are serialised against each other.
    UniqueSocket l(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0,
                              WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
    if (!l) {
        const int e = WSAGetLastError();
        return e != 0 ? e : WSAEINVAL;
    }
    BOOL one = TRUE;
    u_long nb = 1;
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_port = htons(static_cast<u_short>(port));
    if (setsockopt(l.get(), SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&one), sizeof(one)) != 0 ||
        InetPtonW(AF_INET, Utf8ToWide(addr).c_str(), &a.sin_addr) != 1 ||
        bind(l.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0 || listen(l.get(), SOMAXCONN) != 0 ||
        ioctlsocket(l.get(), FIONBIO, &nb) != 0) {
        const int e = WSAGetLastError();
        return e != 0 ? e : WSAEINVAL;
    }
    *out = std::move(l);
    return 0;
}

}  // namespace pf
