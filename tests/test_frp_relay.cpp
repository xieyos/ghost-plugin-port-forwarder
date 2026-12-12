// Functional: the hidden relay between frpc and frps (src/frp_relay.h) on real loopback sockets.
// This process plays frpc: the relay is told that it is, or that another one is.

#include "echo_servers.h"
#include "fake_ghost.h"
#include "frp_relay.h"
#include "frpc_config.h"
#include "ghost_api.h"
#include "port_reserve.h"
#include "tcp_client.h"
#include "test_support.h"
#include "tunnel_client.h"
#include "tunnel_source.h"

#include <cstdio>
#include <memory>
#include <string>

using namespace pf;

namespace {

FrpRelayOptions To(int port) {
    FrpRelayOptions o;
    o.host = "127.0.0.1";
    o.port = port;
    return o;
}

bool Us(DWORD pid) { return pid == GetCurrentProcessId(); }

void TheAllowedProcessGetsThrough() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    FrpRelay r(To(echo.port()));
    CHECK(r.Start());
    CHECK(r.port() != 0);
    r.Allow(Us);
    {
        UniqueSocket c = pf_test::Connect(r.port());
        CHECK(pf_test::RoundTrip(c.get(), "hello"));
        // Counted just after the send that delivered them: a moment after we read them.
        CHECK_UNTIL(r.Get().bytesUp == 5 && r.Get().bytesDown == 5, 3000, "counted");
        const FrpRelayState s = r.Get();
        CHECK(s.liveLinks == 1 && s.answeredLink == 1 && s.refused == 0 && s.lastDialError.empty());
        UniqueSocket quiet = pf_test::Connect(r.port());
        CHECK_UNTIL(r.Get().liveLinks == 2, 3000, "a second link");
        CHECK_MSG(r.Get().answeredLink == 1, "the oldest that was answered");
        c.Reset();
        CHECK_UNTIL(r.Get().liveLinks == 1, 3000, "the first ended");
        CHECK_MSG(r.Get().answeredLink == 0, "the other has received nothing");
        CHECK(pf_test::RoundTrip(quiet.get(), "now"));
        CHECK_UNTIL(r.Get().answeredLink == 2, 3000, "a number of its own");
    }
    CHECK_UNTIL(r.Get().liveLinks == 0, 3000, "both ended");
    CHECK_MSG(r.Get().bytesUp == 8 && r.Get().bytesDown == 8, "bytes outlive their link");
}

// Anyone else is closed before anything is dialed.
void NobodyElseDoes() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    FrpRelay r(To(echo.port()));
    CHECK(r.Start());
    UniqueSocket early = pf_test::Connect(r.port());
    CHECK_MSG(pf_test::ClosedByPeer(early.get()), "nobody is allowed before Allow");
    r.Allow([](DWORD pid) { return pid == GetCurrentProcessId() + 4; });
    UniqueSocket other = pf_test::Connect(r.port());
    CHECK_MSG(pf_test::ClosedByPeer(other.get()), "another process is allowed, not this one");
    CHECK_EQ(r.Get().refused, 2);
    CHECK_EQ(echo.Connections(), 0);
}

void AnUnreachableServer() {
    const int port = pf_test::ReservePort();
    pf_test::ReleasePort(port);
    FrpRelay r(To(port));
    CHECK(r.Start());
    r.Allow(Us);
    UniqueSocket c = pf_test::Connect(r.port());
    CHECK(pf_test::ClosedByPeer(c.get()));
    CHECK_EQ(r.Get().lastDialError, std::string(frp_run_err::kUnreachable));
    CHECK_EQ(r.Get().liveLinks, 0);
}

void ThroughANode() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::FakeGhost fg;
    CHECK(fg.Start());
    fg.MapHost("frps.example", static_cast<unsigned short>(echo.port()));
    GhostApiOptions ao;
    ao.apiBase = fg.apiBase();
    ao.token = "tok";
    auto api = std::make_shared<GhostApi>(ao);
    TunnelClientOptions to;
    to.api = api.get();
    to.permitted = true;
    auto source = std::make_shared<ClientTunnelSource>(api, std::make_shared<TunnelClient>(to), true);
    FrpRelayOptions o;
    o.egress = EgressKind::Active;
    o.host = "frps.example";
    o.port = 7000;
    o.tunnel = source;
    FrpRelay r(o);
    CHECK(r.Start());
    r.Allow(Us);
    {
        UniqueSocket c = pf_test::Connect(r.port());
        CHECK(pf_test::RoundTrip(c.get(), "through the node"));
    }
    bool byName = false;
    for (const auto& q : fg.Requests()) {
        if (q.path != "/api/upstream/tunnel") continue;
        const json b = ParseJsonNoThrow(q.body);
        byName = b.value("host", "") == "frps.example" && b.value("port", 0) == 7000;
    }
    CHECK_MSG(byName, "the node gets the name, not an address resolved here");
    CHECK_EQ(echo.Connections(), 1);
    // The node fails: the link fails with its code, and nothing goes out directly.
    fg.SetTunnelError("upstream_unreachable");
    UniqueSocket c = pf_test::Connect(r.port());
    CHECK(pf_test::ClosedByPeer(c.get()));
    CHECK_EQ(r.Get().lastDialError, std::string("upstream_unreachable"));
    CHECK_EQ(echo.Connections(), 1);
    fg.SetTunnelError("");
    UniqueSocket again = pf_test::Connect(r.port());
    CHECK(pf_test::RoundTrip(again.get(), "back"));
    CHECK_MSG(r.Get().lastDialError.empty(), "a dial that worked clears it");
}

void StopEndsLinks() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    FrpRelay r(To(echo.port()));
    CHECK(r.Start());
    const int port = r.port();
    r.Allow(Us);
    UniqueSocket c = pf_test::Connect(port);
    CHECK(pf_test::RoundTrip(c.get(), "x"));
    r.SignalStop();
    CHECK(r.WaitStopped(GetTickCount64() + 1500));
    CHECK(pf_test::ClosedByPeer(c.get()));
    CHECK_MSG(pf_test::Refused(port), "the listener is closed");
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    pf_test::WinsockScope ws;
    CHECK(ws.ok());
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        fn();
    };
    run("the allowed process gets through", TheAllowedProcessGetsThrough);
    run("nobody else does", NobodyElseDoes);
    run("an unreachable server", AnUnreachableServer);
    run("through a node", ThroughANode);
    run("stop ends links", StopEndsLinks);
    return pf_test::TestExitCode();
}
