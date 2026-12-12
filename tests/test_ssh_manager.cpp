// Integration: SshManager (src/ssh_manager.h) against pf_ssh_testserver.exe, directly and through
// a fake Ghost. What the server did NOT see matters as much as what it did: no connection
// without ghost.egress, no credential before the key is confirmed, no second attempt after a
// terminal failure.

#include "echo_servers.h"
#include "fake_ghost.h"
#include "ghost_api.h"
#include "port_reserve.h"
#include "ssh_manager.h"
#include "ssh_test_server.h"
#include "tcp_client.h"
#include "test_support.h"
#include "tunnel_client.h"
#include "tunnel_source.h"

#include <shellapi.h>

#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

using namespace pf;

namespace {

std::wstring g_server;

struct Rig {
    pf_test::ScopedTempDir dir;
    std::shared_ptr<SecretStore> secrets = std::make_shared<SecretStore>(dir.path());
    std::shared_ptr<HostKeyStore> keys = std::make_shared<HostKeyStore>(dir.path());
    std::mutex logMu;
    std::vector<std::string> logs;

    Rig() { keys->Load(1); }

    SshManagerOptions Opts(bool egress = true) {
        SshManagerOptions o;
        o.secrets = secrets;
        o.hostKeys = keys;
        o.egressPermitted = egress;
        o.log = [this](LogLevel, const std::string& t, const LogFields&) {
            std::lock_guard<std::mutex> l(logMu);
            logs.push_back(t);
        };
        o.openTimeoutMs = 5000;
        o.keepaliveSec = 0;
        o.forwardTimeoutMs = 5000;
        o.backoff = [](int) { return static_cast<DWORD>(200); };
        return o;
    }

    SshTunnel Tunnel(const std::string& host, int port, const std::string& password) {
        SshTunnel t;
        t.id = "s_0000000000000001";
        t.name = "t1";
        t.serverHost = host;
        t.serverPort = port;
        t.user = "u";
        t.authKind = SshAuthKind::Password;
        std::string code;
        t.secretRef = secrets->Put(password, &code);
        return t;
    }

    // No log line names the server's address or port, or a fingerprint.
    bool LogsAreClean(const std::string& host, int port, const std::string& fingerprint) {
        std::lock_guard<std::mutex> l(logMu);
        for (const auto& line : logs) {
            if (line.find(host) != std::string::npos || line.find(":" + std::to_string(port)) != std::string::npos ||
                line.find(fingerprint) != std::string::npos || line.find("SHA256:") != std::string::npos) {
                std::printf("unclean log line: %s\n", line.c_str());
                return false;
            }
        }
        return true;
    }
};

SshTunnelStatus StatusOf(const SshManager& m, const std::string& id) {
    for (const auto& s : m.Snapshot()) {
        if (s.id == id) return s;
    }
    return SshTunnelStatus();
}

std::string StatusText(const SshManager& m, const std::string& id) { return StatusOf(m, id).status; }

struct GhostRig {
    pf_test::FakeGhost fg;
    std::shared_ptr<GhostApi> api;
    std::shared_ptr<TunnelClient> tc;
    std::shared_ptr<TunnelSource> source;
    GhostRig() {
        CHECK(fg.Start());
        GhostApiOptions o;
        o.apiBase = fg.apiBase();
        o.token = "tok-ssh";
        api = std::make_shared<GhostApi>(o);
        TunnelClientOptions to;
        to.api = api.get();
        to.permitted = true;
        tc = std::make_shared<TunnelClient>(to);
        source = std::make_shared<ClientTunnelSource>(api, tc, true);
    }
};

void TestUnconfirmedStopsAndOffersTheKey() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    Rig rig;
    SshManager m(rig.Opts());
    const SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_err::kHostkeyUnconfirmed, 5000, "unconfirmed");
    CHECK_EQ(StatusOf(m, t.id).offeredFingerprint, srv.fingerprint);
    CHECK_MSG(!pf_test::WaitUntil([&] { return srv.Count("connection") > 1; }, 1000), "a terminal code is not retried");
    CHECK_EQ(srv.Count("auth"), 0);
    CHECK(rig.LogsAreClean("127.0.0.1", srv.port, srv.fingerprint));
}

void TestConfirmThenApplyConnects() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    Rig rig;
    SshManager m(rig.Opts());
    const SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_err::kHostkeyUnconfirmed, 5000, "unconfirmed");
    CHECK_EQ(rig.keys->Put("127.0.0.1", srv.port, StatusOf(m, t.id).offeredFingerprint), std::string());
    m.Apply({t}, {t.id});  // stopped on a terminal code: named, so it starts again
    CHECK_UNTIL(StatusText(m, t.id) == ssh_status::kConnected, 5000, "connected after the key was confirmed");
    CHECK_EQ(srv.Count("auth"), 1);
    CHECK(rig.LogsAreClean("127.0.0.1", srv.port, srv.fingerprint));
}

// A tunnel stopped on a terminal code is not tried again because something else changed: each
// try is a login with credentials the server already refused. Naming it is what retries it.
void TestUnrelatedApplyDoesNotRetryATerminalTunnel() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    Rig rig;
    CHECK_EQ(rig.keys->Put("127.0.0.1", srv.port, srv.fingerprint), std::string());
    SshManager m(rig.Opts());
    const SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "wrong");
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_err::kAuthFailed, 5000, "auth failed");
    SshTunnel other = rig.Tunnel("127.0.0.1", 22, "x");
    other.id = "s_0000000000000002";
    other.enabled = false;
    m.Apply({t, other});
    CHECK_EQ(StatusText(m, t.id), std::string(ssh_err::kAuthFailed));
    CHECK_MSG(!pf_test::WaitUntil([&] { return srv.Count("auth") > 1; }, 1000), "no second login");
    m.Apply({t, other}, {t.id});
    CHECK_UNTIL(srv.Count("auth") == 2, 5000, "named: tried again");
}

// A tunnel disabled while Ghost is still opening its connection: when the socket arrives, no
// credential is sent over it any more.
void TestDisabledDuringTheDialNeverLogsIn() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    GhostRig g;
    g.fg.MapHost("ssh.example", static_cast<unsigned short>(srv.port));
    HANDLE gate = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    g.fg.SetTunnelGate(gate);
    {
        Rig rig;
        CHECK_EQ(rig.keys->Put("ssh.example", 22, srv.fingerprint), std::string());
        SshManagerOptions o = rig.Opts(/*egress=*/false);
        o.tunnel = g.source;
        SshManager m(o);
        SshTunnel t = rig.Tunnel("ssh.example", 22, "pw");
        t.egress = EgressKind::Active;
        m.Apply({t});
        CHECK_UNTIL(g.fg.TunnelsInProgress() == 1, 5000, "Ghost is opening the connection");
        SshTunnel off = t;
        off.enabled = false;
        m.Apply({off});
        SetEvent(gate);
        CHECK_UNTIL(srv.Count("connection") == 1, 5000, "the connection arrives after all");
        CHECK_MSG(!pf_test::WaitUntil([&] { return srv.Count("auth") > 0; }, 1000), "and nobody logs in over it");
        m.Stop();
    }
    g.fg.SetTunnelGate(nullptr);
    CloseHandle(gate);
}

void TestMismatchIsTerminal() {
    pf_test::SshTestServer srv, other;
    CHECK(srv.Start(g_server, L"--password pw"));
    CHECK(other.Start(g_server, L"--password pw"));
    Rig rig;
    CHECK_EQ(rig.keys->Put("127.0.0.1", srv.port, other.fingerprint), std::string());
    SshManager m(rig.Opts());
    const SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_err::kHostkeyMismatch, 5000, "mismatch");
    CHECK_EQ(StatusOf(m, t.id).offeredFingerprint, srv.fingerprint);
    CHECK_MSG(!pf_test::WaitUntil([&] { return srv.Count("connection") > 1; }, 1000), "not retried");
    CHECK_EQ(srv.Count("auth"), 0);
}

void TestWrongPasswordIsTerminal() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    Rig rig;
    CHECK_EQ(rig.keys->Put("127.0.0.1", srv.port, srv.fingerprint), std::string());
    SshManager m(rig.Opts());
    const SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "wrong");
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_err::kAuthFailed, 5000, "auth failed");
    CHECK_MSG(!pf_test::WaitUntil([&] { return srv.Count("auth") > 1; }, 1000), "a refused password is not retried");
}

void TestDirectNeedsEgressPermission() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    Rig rig;
    SshManager m(rig.Opts(/*egress=*/false));
    const SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == tunnel_err::kPermissionMissing, 3000, "permission_missing");
    CHECK_MSG(!pf_test::WaitUntil([&] { return srv.Count("connection") > 0; }, 500), "no connection at all");
}

void TestSecretMissing() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    Rig rig;
    SshManager m(rig.Opts());
    SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
    t.secretRef = "k_00000000000000ff";
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == secret_err::kMissing, 3000, "secret_missing");
    CHECK_MSG(!pf_test::WaitUntil([&] { return srv.Count("connection") > 0; }, 500), "nothing dialed without a secret");
}

void TestUnreachableRetries() {
    const int port = pf_test::ReservePort();
    pf_test::ReleasePort(port);  // nothing listens there
    Rig rig;
    SshManager m(rig.Opts());
    const SshTunnel t = rig.Tunnel("127.0.0.1", port, "pw");
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_status::kRetrying, 6000, "retrying");
    const SshTunnelStatus s = StatusOf(m, t.id);
    CHECK_EQ(s.detail, std::string(ssh_run_err::kUnreachable));
    CHECK(s.retryAtUnixMs > 0);
}

// A -R forward is asked for once connected, and asked for again after the session dropped and
// came back: a forwarded connection reaches the local target both times.
void TestRemoteForwardSurvivesAReconnect() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw --drop-after-ms 1500"));
    Rig rig;
    CHECK_EQ(rig.keys->Put("127.0.0.1", srv.port, srv.fingerprint), std::string());
    const int bindPort = pf_test::ReservePort();
    pf_test::ReleasePort(bindPort);
    SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
    SshForward f;
    f.id = "f_0000000000000001";
    f.dir = SshForwardDir::Remote;
    f.addr = "127.0.0.1";
    f.port = bindPort;
    f.targetHost = "127.0.0.1";
    f.targetPort = echo.port();
    t.forwards = {f};
    SshManager m(rig.Opts());
    m.Apply({t});
    auto listening = [&] {
        const SshTunnelStatus s = StatusOf(m, t.id);
        return s.status == ssh_status::kConnected && s.forwards.size() == 1 &&
               s.forwards[0].status == rule_status::kListening && s.forwards[0].boundPort == bindPort;
    };
    CHECK_UNTIL(listening(), 5000, "-R listening");
    {
        UniqueSocket c = pf_test::Connect(bindPort);
        CHECK(pf_test::RoundTrip(c.get(), "first session"));
    }
    CHECK_UNTIL(srv.Count("dropped") >= 1, 5000, "the server dropped the session");
    CHECK_UNTIL(srv.Count("connection") >= 2 && listening(), 8000, "reconnected and -R asked for again");
    {
        UniqueSocket c = pf_test::Connect(bindPort);
        CHECK(pf_test::RoundTrip(c.get(), "second session"));
    }
    CHECK_EQ(echo.Connections(), 2);
    CHECK(rig.LogsAreClean("127.0.0.1", srv.port, srv.fingerprint));
}

void TestThroughTheActiveNode() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    GhostRig g;
    g.fg.MapHost("ssh.example", static_cast<unsigned short>(srv.port));
    Rig rig;
    CHECK_EQ(rig.keys->Put("ssh.example", 22, srv.fingerprint), std::string());
    SshManagerOptions o = rig.Opts(/*egress=*/false);  // a node needs no ghost.egress
    o.tunnel = g.source;
    SshManager m(o);
    SshTunnel t = rig.Tunnel("ssh.example", 22, "pw");
    t.egress = EgressKind::Active;
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_status::kConnected, 5000, "connected through the node");
    bool asked = false;
    for (const auto& r : g.fg.Requests()) {
        if (r.path != "/api/upstream/tunnel") continue;
        const json b = ParseJsonNoThrow(r.body);
        asked = asked || (b.value("host", "") == "ssh.example" && b.value("port", 0) == 22 && b.value("via", "") == "active");
    }
    CHECK_MSG(asked, "Ghost was asked for ssh.example:22 through the active node");
    m.Stop();
}

// The third egress kind: a named node goes to Ghost as via "node" with its id.
void TestThroughANamedNode() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    GhostRig g;
    pf_test::FakeNode n;
    n.id = "n1";
    n.name = "n1";
    n.type = "socks5";
    g.fg.SetNodes({n});
    g.fg.MapHost("ssh.example", static_cast<unsigned short>(srv.port));
    Rig rig;
    CHECK_EQ(rig.keys->Put("ssh.example", 22, srv.fingerprint), std::string());
    SshManagerOptions o = rig.Opts(/*egress=*/false);
    o.tunnel = g.source;
    SshManager m(o);
    SshTunnel t = rig.Tunnel("ssh.example", 22, "pw");
    t.egress = EgressKind::Node;
    t.nodeId = "n1";
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_status::kConnected, 5000, "connected through the named node");
    bool asked = false;
    for (const auto& r : g.fg.Requests()) {
        if (r.path != "/api/upstream/tunnel") continue;
        const json b = ParseJsonNoThrow(r.body);
        asked = asked || (b.value("via", "") == "node" && b.value("nodeId", "") == "n1");
    }
    CHECK_MSG(asked, "Ghost was asked through node n1");
    m.Stop();
}

void TestNodeFailureNeverGoesDirect() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    GhostRig g;
    g.fg.SetTunnelError("upstream_unreachable");
    Rig rig;
    SshManagerOptions o = rig.Opts();  // ghost.egress granted: a direct path would be allowed
    o.tunnel = g.source;
    SshManager m(o);
    SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
    t.egress = EgressKind::Active;
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_status::kRetrying, 5000, "retrying");
    CHECK_EQ(StatusOf(m, t.id).detail, std::string("upstream_unreachable"));
    CHECK_MSG(!pf_test::WaitUntil([&] { return srv.Count("connection") > 0; }, 800), "never a direct connection");
    m.Stop();
}

// A server that accepts the login and then ends the session: the backoff grows, it does not
// start over at every login. A session that lived stableSessionMs does start it over.
void TestShortSessionsKeepTheBackoffGrowing() {
    for (const bool stable : {false, true}) {
        pf_test::SshTestServer srv;
        CHECK(srv.Start(g_server, L"--password pw --drop-after-ms 100"));
        Rig rig;
        CHECK_EQ(rig.keys->Put("127.0.0.1", srv.port, srv.fingerprint), std::string());
        std::mutex mu;
        std::vector<int> asked;
        SshManagerOptions o = rig.Opts();
        o.stableSessionMs = stable ? 0 : 60000;
        o.backoff = [&](int failures) {
            std::lock_guard<std::mutex> l(mu);
            asked.push_back(failures);
            return static_cast<DWORD>(50);
        };
        SshManager m(o);
        const SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
        m.Apply({t});
        CHECK_UNTIL(([&] { std::lock_guard<std::mutex> l(mu); return asked.size() >= 3; }()), 10000, "three drops");
        m.Stop();
        std::lock_guard<std::mutex> l(mu);
        for (size_t i = 0; i < 3 && i < asked.size(); ++i) {
            const int expected = stable ? 0 : static_cast<int>(i);
            CHECK_EQ(asked[i], expected);
        }
    }
}

void TestStopIsBounded() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    Rig rig;
    CHECK_EQ(rig.keys->Put("127.0.0.1", srv.port, srv.fingerprint), std::string());
    const int bindPort = pf_test::ReservePort();
    pf_test::ReleasePort(bindPort);
    SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
    SshForward f;
    f.id = "f_0000000000000001";
    f.dir = SshForwardDir::Remote;
    f.addr = "127.0.0.1";
    f.port = bindPort;
    f.targetHost = "127.0.0.1";
    f.targetPort = echo.port();
    t.forwards = {f};
    SshManager m(rig.Opts());
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_status::kConnected, 5000, "connected");
    UniqueSocket c = pf_test::Connect(bindPort);
    CHECK(pf_test::RoundTrip(c.get(), "open channel"));
    const uint64_t t0 = GetTickCount64();
    m.Stop();
    CHECK(GetTickCount64() - t0 < kSshStopBudgetMs + 300);
    CHECK(m.Snapshot().empty());
    CHECK_EQ(m.StragglerThreads(), 0);
}

SshForward LocalForward(int listenPort, const std::string& targetHost, int targetPort) {
    SshForward f;
    f.id = "f_00000000000000a1";
    f.dir = SshForwardDir::Local;
    f.addr = "127.0.0.1";
    f.port = listenPort;
    f.targetHost = targetHost;
    f.targetPort = targetPort;
    return f;
}

// -L: a local connection becomes a direct-tcpip channel to the target, resolved by the server;
// the server sees the originator 127.0.0.1:0, never the client's address.
void TestLocalForward() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    Rig rig;
    CHECK_EQ(rig.keys->Put("127.0.0.1", srv.port, srv.fingerprint), std::string());
    const int listenPort = pf_test::ReservePort();
    SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
    t.forwards = {LocalForward(listenPort, "localhost", echo.port())};
    pf_test::ReleasePort(listenPort);
    SshManager m(rig.Opts());
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_status::kConnected, 5000, "connected");
    CHECK_EQ(StatusOf(m, t.id).forwards[0].status, std::string(rule_status::kListening));
    UniqueSocket c = pf_test::Connect(listenPort);
    CHECK(pf_test::RoundTrip(c.get(), "through -L"));
    const auto d = srv.Events("direct");
    CHECK(d.size() == 1 && d[0]["host"] == "localhost" && d[0]["port"] == echo.port());
    if (d.size() == 1) CHECK(d[0]["originHost"] == "127.0.0.1" && d[0]["originPort"] == 0);
    CHECK_UNTIL(StatusOf(m, t.id).forwards[0].stats.totalConnections == 1, 2000, "counted");
}

// While the session is down, the listener stays bound and a client is closed at once, the reason
// recorded; a client after the reconnect goes through.
void TestLocalForwardWhileDown() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    Rig rig;
    const int sshPort = pf_test::ReservePort();
    pf_test::ReleasePort(sshPort);  // no server yet: retrying, ssh_unreachable
    const int listenPort = pf_test::ReservePort();
    SshTunnel t = rig.Tunnel("127.0.0.1", sshPort, "pw");
    t.forwards = {LocalForward(listenPort, "127.0.0.1", echo.port())};
    pf_test::ReleasePort(listenPort);
    SshManager m(rig.Opts());
    m.Apply({t});
    CHECK_UNTIL(StatusOf(m, t.id).forwards.size() == 1 &&
                    StatusOf(m, t.id).forwards[0].status == rule_status::kListening,
                3000, "the -L listener is bound before any session");
    CHECK_UNTIL(StatusText(m, t.id) == ssh_status::kRetrying, 6000, "retrying");
    UniqueSocket c = pf_test::Connect(listenPort);
    CHECK(c.valid());
    CHECK_MSG(pf_test::ClosedByPeer(c.get()), "closed at once while the session is down");
    const SshForwardStatus f = StatusOf(m, t.id).forwards[0];
    CHECK(f.stats.rejectedConnections == 1);
    CHECK_EQ(f.stats.lastError.code, std::string(ssh_run_err::kUnreachable));
    CHECK_EQ(echo.Connections(), 0);
}

// A moved -L listen port: the old listener is closed before the new one binds, so applying a
// tunnel whose forward moved to another port and back does not fail with bind_failed. Each
// step first has the accept thread take (and refuse) a client, so that it is back in its wait when
// the stop comes: a thread that had not started yet would close at once and hide a missing wait in
// Apply.
void TestLocalListenerMovesCleanly() {
    Rig rig;
    const int a = pf_test::ReservePort();
    const int b = pf_test::ReservePort();
    SshTunnel t = rig.Tunnel("127.0.0.1", 1, "pw");
    t.forwards = {LocalForward(a, "127.0.0.1", 9)};
    pf_test::ReleasePort(a);
    pf_test::ReleasePort(b);
    SshManager m(rig.Opts());
    m.Apply({t});
    auto refuseOne = [&](int port) {
        UniqueSocket c = pf_test::Connect(port);
        CHECK(pf_test::ClosedByPeer(c.get()));
        CHECK_UNTIL(StatusOf(m, t.id).forwards[0].stats.rejectedConnections == 1, 2000, "a client was refused");
        Sleep(20);  // from the refusal back into select(); a late return only weakens the check
    };
    CHECK_MSG(StatusOf(m, t.id).forwards[0].status == rule_status::kListening, "on a");
    refuseOne(a);
    SshTunnel moved = t;
    moved.forwards[0].port = b;
    m.Apply({moved});
    CHECK_MSG(StatusOf(m, t.id).forwards[0].status == rule_status::kListening, "on b");
    m.Apply({t});  // at once: the thread on a still has most of its slice to wait
    CHECK_MSG(StatusOf(m, t.id).forwards[0].status == rule_status::kListening, "back on a");
}

// A target the server cannot reach: the client is closed, the code is that forward's lastError,
// the tunnel stays connected, and no log line names the target.
void TestLocalForwardRefusedByTheServer() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    Rig rig;
    CHECK_EQ(rig.keys->Put("127.0.0.1", srv.port, srv.fingerprint), std::string());
    const int closedPort = pf_test::ReservePort();
    pf_test::ReleasePort(closedPort);  // nothing listens there
    const int listenPort = pf_test::ReservePort();
    SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
    t.forwards = {LocalForward(listenPort, "127.0.0.1", closedPort)};
    pf_test::ReleasePort(listenPort);
    SshManager m(rig.Opts());
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_status::kConnected, 5000, "connected");
    UniqueSocket c = pf_test::Connect(listenPort);
    CHECK(pf_test::ClosedByPeer(c.get()));
    CHECK_UNTIL(StatusOf(m, t.id).forwards[0].stats.lastError.code == ssh_err::kChannelRefused, 5000, "the code is kept");
    CHECK_EQ(StatusText(m, t.id), std::string(ssh_status::kConnected));
    CHECK(rig.LogsAreClean("127.0.0.1", closedPort, srv.fingerprint));
}

// At most kMaxSshOpensInFlight clients wait for a channel; one more is closed at once, while the
// waiting ones still get theirs.
void TestLocalOpensAreBounded() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw --delay-direct-ms 3000"));
    Rig rig;
    CHECK_EQ(rig.keys->Put("127.0.0.1", srv.port, srv.fingerprint), std::string());
    const int listenPort = pf_test::ReservePort();
    SshTunnel t = rig.Tunnel("127.0.0.1", srv.port, "pw");
    t.forwards = {LocalForward(listenPort, "127.0.0.1", echo.port())};
    pf_test::ReleasePort(listenPort);
    SshManagerOptions o = rig.Opts();
    o.forwardTimeoutMs = 15000;
    SshManager m(o);
    m.Apply({t});
    CHECK_UNTIL(StatusText(m, t.id) == ssh_status::kConnected, 5000, "connected");
    std::vector<UniqueSocket> waiting;
    for (int i = 0; i < kMaxSshOpensInFlight; ++i) waiting.push_back(pf_test::Connect(listenPort));
    CHECK_UNTIL(StatusOf(m, t.id).forwards[0].stats.totalConnections == static_cast<uint64_t>(kMaxSshOpensInFlight), 2500,
                "every slot taken before the first answer");
    UniqueSocket extra = pf_test::Connect(listenPort);
    CHECK(pf_test::ClosedByPeer(extra.get()));
    const SshForwardStatus f = StatusOf(m, t.id).forwards[0];
    CHECK_EQ(f.stats.rejectedConnections, static_cast<uint64_t>(1));
    CHECK_EQ(f.stats.lastError.code, std::string(fwd_err::kConnectionLimit));
    CHECK(pf_test::RoundTrip(waiting.front().get(), "a waiting client still gets its channel"));
}

void TestDisabledAndInvalid() {
    Rig rig;
    SshManager m(rig.Opts());
    SshTunnel off = rig.Tunnel("127.0.0.1", 22, "pw");
    off.enabled = false;
    SshTunnel bad = rig.Tunnel("127.0.0.1", 22, "pw");
    bad.id = "s_0000000000000002";
    bad.serverPort = 0;
    m.Apply({off, bad});
    CHECK_EQ(StatusText(m, off.id), std::string(ssh_status::kDisabled));
    CHECK_EQ(StatusText(m, bad.id), std::string(ssh_status::kInvalid));
    CHECK_EQ(StatusOf(m, bad.id).detail, std::string(ssh_cfg_err::kBadServerPort));
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    CHECK_MSG(argc == 2, "usage: test_ssh_manager <pf_ssh_testserver.exe>");
    if (argc != 2) return pf_test::TestExitCode();
    g_server = argv[1];
    LocalFree(argv);
    pf_test::WinsockScope ws;
    CHECK(ws.ok());
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        fn();
    };
    run("unconfirmed stops and offers the key", TestUnconfirmedStopsAndOffersTheKey);
    run("confirm then apply connects", TestConfirmThenApplyConnects);
    run("unrelated apply does not retry a terminal tunnel", TestUnrelatedApplyDoesNotRetryATerminalTunnel);
    run("disabled during the dial never logs in", TestDisabledDuringTheDialNeverLogsIn);
    run("mismatch is terminal", TestMismatchIsTerminal);
    run("wrong password is terminal", TestWrongPasswordIsTerminal);
    run("direct needs ghost.egress", TestDirectNeedsEgressPermission);
    run("secret missing", TestSecretMissing);
    run("unreachable retries", TestUnreachableRetries);
    run("remote forward survives a reconnect", TestRemoteForwardSurvivesAReconnect);
    run("through the active node", TestThroughTheActiveNode);
    run("through a named node", TestThroughANamedNode);
    run("node failure never goes direct", TestNodeFailureNeverGoesDirect);
    run("short sessions keep the backoff growing", TestShortSessionsKeepTheBackoffGrowing);
    run("stop is bounded", TestStopIsBounded);
    run("disabled and invalid", TestDisabledAndInvalid);
    run("local forward", TestLocalForward);
    run("local forward while down", TestLocalForwardWhileDown);
    run("local forward refused by the server", TestLocalForwardRefusedByTheServer);
    run("local opens are bounded", TestLocalOpensAreBounded);
    run("local listener moves cleanly", TestLocalListenerMovesCleanly);
    return pf_test::TestExitCode();
}
