// Functional: support/port_reserve.h itself. Windows hands out ephemeral ports one after the
// other, each protocol from its own position, and whole blocks of a protocol can be taken or
// excluded (Hyper-V and WinNAT reserve them by the hundred). A search that always lets one
// protocol choose then walks through such a block one port at a time and gives up inside it.

#include "port_reserve.h"
#include "test_support.h"

#include <cstdio>
#include <vector>

namespace {

constexpr int kBlock = 400;  // well past the number of ports one ReservePort() call tries
constexpr int kDynamicFirst = 49152;

int ChosenPort(int type) {
    SOCKET s = pf_test::detail::BindLoopbackPort(type, 0);
    if (s == INVALID_SOCKET) return 0;
    const int port = pf_test::detail::BoundPort(s);
    closesocket(s);
    return port;
}

// Takes `type`'s side of the kBlock ports that follow the port the OTHER protocol was just given.
void ReservesPastABlockTakenIn(int type) {
    const int from = ChosenPort(type == SOCK_DGRAM ? SOCK_STREAM : SOCK_DGRAM);
    CHECK(from != 0);
    std::vector<SOCKET> block;
    for (int i = 0; i < kBlock; ++i) {
        int port = from + i;
        if (port > 65535) port = kDynamicFirst + (port - 65536);
        SOCKET s = pf_test::detail::BindLoopbackPort(type, port);
        if (s != INVALID_SOCKET) block.push_back(s);  // else: taken already, which serves as well
    }
    CHECK(block.size() > kBlock / 2);

    const int a = pf_test::ReservePort();
    const int b = pf_test::ReservePort();
    CHECK(a != 0);
    CHECK(b != 0 && b != a);
    // Held for both protocols.
    CHECK(pf_test::detail::BindLoopbackPort(SOCK_STREAM, a) == INVALID_SOCKET);
    CHECK(pf_test::detail::BindLoopbackPort(SOCK_DGRAM, a) == INVALID_SOCKET);
    pf_test::ReleasePort(a);
    pf_test::ReleasePort(b);
    for (SOCKET s : block) closesocket(s);
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    pf_test::WinsockScope wsa;
    CHECK(wsa.ok());
    std::printf("== a block of UDP ports is taken\n");
    ReservesPastABlockTakenIn(SOCK_DGRAM);
    std::printf("== a block of TCP ports is taken\n");
    ReservesPastABlockTakenIn(SOCK_STREAM);
    return pf_test::TestExitCode();
}
