// Integration: pf::SshSession (src/ssh_client.h) over pf_ssh (Rust, russh) against
// pf_ssh_testserver.exe, which reports every authentication attempt and channel request.
//
// The rows that matter most are about what the server did NOT see: with the host key not yet
// confirmed, or confirmed as another key, or a key that cannot be read, no credential is sent
// -- the server reports zero authentication attempts.

#include "echo_servers.h"
#include "forward_common.h"
#include "ssh_client.h"
#include "ssh_test_server.h"
#include "tcp_client.h"
#include "test_support.h"

#include <shellapi.h>

#include <atomic>
#include <memory>
#include <string>
#include <thread>

using pf::SshAuth;
using pf::SshOpenOptions;
using pf::SshOpenResult;
using pf::SshSession;
using pf::UniqueSocket;
namespace ssh_err = pf::ssh_err;

namespace {

std::wstring g_server;

SshOpenOptions Password(const std::string& pw, const std::string& fingerprint) {
    SshOpenOptions o;
    o.user = "u";
    o.auth.kind = SshAuth::Kind::Password;
    o.auth.secret = pw;
    o.expectedFingerprint = fingerprint;
    o.timeoutMs = 5000;
    o.keepaliveSec = 0;
    return o;
}

SshOpenOptions Key(const std::string& text, const std::string& passphrase, const std::string& fingerprint) {
    SshOpenOptions o = Password("", fingerprint);
    o.auth.kind = SshAuth::Kind::Key;
    o.auth.secret = text;
    o.auth.passphrase = passphrase;
    return o;
}

// No authentication attempt arrives within `ms` (the server reports each one as it happens).
bool NoAuthWithin(pf_test::SshTestServer& srv, DWORD ms) {
    return !pf_test::WaitUntil([&] { return srv.Count("auth") > 0; }, ms);
}

void TestUnconfirmedHostKeySendsNothing() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password right"));
    SshOpenResult r;
    auto s = SshSession::Open(pf_test::Connect(srv.port), Password("right", ""), &r);
    CHECK(!s);
    CHECK_EQ(r.code, std::string(ssh_err::kHostkeyUnconfirmed));
    CHECK_EQ(r.fingerprint, srv.fingerprint);
    CHECK_MSG(NoAuthWithin(srv, 500), "an unconfirmed host key: the password never reaches the server");
}

void TestMismatchedHostKeySendsNothing() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password right"));
    SshOpenResult r;
    const std::string other = "SHA256:" + std::string(43, 'A');
    auto s = SshSession::Open(pf_test::Connect(srv.port), Password("right", other), &r);
    CHECK(!s);
    CHECK_EQ(r.code, std::string(ssh_err::kHostkeyMismatch));
    CHECK_MSG(r.fingerprint == srv.fingerprint, "the key the server actually showed is reported");
    CHECK_MSG(NoAuthWithin(srv, 500), "a changed host key: the password never reaches the server");
}

void TestPassword() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password right"));
    SshOpenResult r;
    auto s = SshSession::Open(pf_test::Connect(srv.port), Password("right", srv.fingerprint), &r);
    CHECK(s != nullptr);
    CHECK_EQ(r.code, std::string());
    CHECK_EQ(r.fingerprint, srv.fingerprint);
    CHECK(s && s->Alive());
    CHECK_EQ(srv.Count("auth"), 1);

    SshOpenResult bad;
    auto s2 = SshSession::Open(pf_test::Connect(srv.port), Password("wrong", srv.fingerprint), &bad);
    CHECK(!s2);
    CHECK_EQ(bad.code, std::string(ssh_err::kAuthFailed));
}

void TestKeys() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L""));
    SshOpenResult r;
    auto plain = SshSession::Open(pf_test::Connect(srv.port), Key(srv.clientKey, "", srv.fingerprint), &r);
    CHECK_MSG(plain != nullptr && r.code.empty(), "an unencrypted OpenSSH key");

    auto enc = SshSession::Open(pf_test::Connect(srv.port),
                                Key(srv.clientKeyEncrypted, srv.passphrase, srv.fingerprint), &r);
    CHECK_MSG(enc != nullptr && r.code.empty(), "an encrypted key with its passphrase");

    const int authBefore = srv.Count("auth");
    auto wrong = SshSession::Open(pf_test::Connect(srv.port),
                                  Key(srv.clientKeyEncrypted, "not-the-passphrase", srv.fingerprint), &r);
    CHECK(!wrong);
    CHECK_EQ(r.code, std::string(ssh_err::kBadKey));
    auto garbage = SshSession::Open(pf_test::Connect(srv.port), Key("not a key", "", srv.fingerprint), &r);
    CHECK(!garbage);
    CHECK_EQ(r.code, std::string(ssh_err::kBadKey));
    CHECK_MSG(!pf_test::WaitUntil([&] { return srv.Count("auth") > authBefore; }, 500),
              "a key that cannot be read is found out before anything is sent");
}

// A listener that accepts one connection and runs `then` on it.
template <typename F>
void WithOneAccept(F then, int* portOut, std::thread* t, pf_test::LoopbackListener* l) {
    CHECK(pf_test::ListenLoopback(l));
    *portOut = l->port;
    *t = std::thread([l, then] {
        SOCKET a = accept(l->sock, nullptr, nullptr);
        if (a != INVALID_SOCKET) {
            then(a);
            closesocket(a);
        }
    });
}

void TestNotAnSshServer() {
    pf_test::LoopbackListener l;
    std::thread t;
    int port = 0;
    WithOneAccept(
        [](SOCKET a) {
            const char reply[] = "HTTP/1.1 400 Bad Request\r\n\r\n";
            send(a, reply, sizeof(reply) - 1, 0);
        },
        &port, &t, &l);
    SshOpenResult r;
    auto s = SshSession::Open(pf_test::Connect(port), Password("x", "SHA256:x"), &r);
    t.join();
    CHECK(!s);
    CHECK_EQ(r.code, std::string(ssh_err::kProtocol));
    CHECK_EQ(r.fingerprint, std::string());
}

void TestSilentServerTimesOut() {
    pf_test::LoopbackListener l;
    std::thread t;
    int port = 0;
    std::atomic<bool> done{false};
    WithOneAccept([&done](SOCKET) { pf_test::WaitUntil([&] { return done.load(); }, 10000); }, &port, &t, &l);
    SshOpenOptions o = Password("x", "SHA256:x");
    o.timeoutMs = 500;
    SshOpenResult r;
    const ULONGLONG t0 = GetTickCount64();
    auto s = SshSession::Open(pf_test::Connect(port), o, &r);
    const ULONGLONG took = GetTickCount64() - t0;
    done = true;
    t.join();
    CHECK(!s);
    CHECK_EQ(r.code, std::string(ssh_err::kTimeout));
    CHECK_MSG(took < 2000, "bounded by timeoutMs");
}

void TestBadArgumentsStillCloseTheSocket() {
    pf_test::LoopbackListener l;
    CHECK(pf_test::ListenLoopback(&l));
    UniqueSocket nearEnd = pf_test::Connect(l.port);
    UniqueSocket farEnd(accept(l.sock, nullptr, nullptr));
    CHECK(nearEnd.valid() && farEnd.valid());
    SshOpenOptions o = Password("x", "SHA256:x");
    o.user.clear();  // refused: empty user
    SshOpenResult r;
    auto s = SshSession::Open(std::move(farEnd), o, &r);
    CHECK(!s);
    CHECK_EQ(r.code, std::string(pf::fwd_err::kInternal));
    CHECK_MSG(pf_test::ClosedByPeer(nearEnd.get()), "pf_ssh closed the socket it was handed, even on a refusal");
}

void TestCloseIsBounded() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    SshOpenResult r;
    auto s = SshSession::Open(pf_test::Connect(srv.port), Password("pw", srv.fingerprint), &r);
    CHECK(s != nullptr);
    const ULONGLONG t0 = GetTickCount64();
    s.reset();
    CHECK_MSG(GetTickCount64() - t0 < 1500, "closing a session is bounded");
}

void TestServerGoneIsNotAlive() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    SshOpenResult r;
    auto s = SshSession::Open(pf_test::Connect(srv.port), Password("pw", srv.fingerprint), &r);
    CHECK(s != nullptr);
    if (!s) return;
    srv.Kill();
    CHECK_UNTIL(!s->Alive(), 5000, "a session whose server vanished reports so");
}

// A connected loopback pair: `nearEnd` stays with the test (the "local client"), `farEnd`
// is what the forwarder would have accepted and hands to ForwardLocal.
bool LoopbackPair(UniqueSocket* nearEnd, UniqueSocket* farEnd) {
    pf_test::LoopbackListener l;
    if (!pf_test::ListenLoopback(&l)) return false;
    *nearEnd = pf_test::Connect(l.port);
    farEnd->Reset(accept(l.sock, nullptr, nullptr));
    return nearEnd->valid() && farEnd->valid();
}

std::unique_ptr<SshSession> OpenPw(pf_test::SshTestServer& srv) {
    SshOpenResult r;
    return SshSession::Open(pf_test::Connect(srv.port), Password("pw", srv.fingerprint), &r);
}

void TestForwardLocal() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;

    UniqueSocket c1, f1;
    CHECK(LoopbackPair(&c1, &f1));
    CHECK_EQ(s->ForwardLocal(std::move(f1), "127.0.0.1", echo.port(), 5000), std::string());
    CHECK(pf_test::RoundTrip(c1.get(), "through the ssh channel"));
    const auto direct = srv.Events("direct");
    CHECK_EQ(direct.size(), size_t{1});
    if (direct.size() == 1) {
        CHECK_EQ(direct[0]["host"].get<std::string>(), std::string("127.0.0.1"));
        CHECK_EQ(direct[0]["port"].get<int>(), static_cast<int>(echo.port()));
        CHECK_MSG(direct[0]["originHost"] == "127.0.0.1" && direct[0]["originPort"] == 0,
                  "the server is not told who connected to the local listener");
    }

    // A name goes to the server as written; the server resolves it.
    UniqueSocket c2, f2;
    CHECK(LoopbackPair(&c2, &f2));
    CHECK_EQ(s->ForwardLocal(std::move(f2), "localhost", echo.port(), 5000), std::string());
    CHECK(pf_test::RoundTrip(c2.get(), "by name"));
    const auto byName = srv.Events("direct");
    CHECK(byName.size() == 2 && byName[1]["host"] == "localhost");

    // Refused by the server: the code, and the local client is closed.
    UniqueSocket c3, f3;
    CHECK(LoopbackPair(&c3, &f3));
    CHECK_EQ(s->ForwardLocal(std::move(f3), "no-such-host.invalid", 9, 5000), std::string(ssh_err::kChannelRefused));
    CHECK(pf_test::ClosedByPeer(c3.get()));
}

void TestForwardLocalHalfClose() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;
    UniqueSocket c, f;
    CHECK(LoopbackPair(&c, &f));
    CHECK_EQ(s->ForwardLocal(std::move(f), "127.0.0.1", echo.port(), 5000), std::string());
    CHECK(pf_test::SendAll(c.get(), "abc"));
    CHECK(shutdown(c.get(), SD_SEND) == 0);
    std::string got;
    CHECK_MSG(pf_test::RecvUntilEof(c.get(), &got) && got == "abc",
              "the client's EOF reaches the target, and the answer still comes back");
}

void TestStatsCountEndedChannels() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;
    UniqueSocket c, f;
    CHECK(LoopbackPair(&c, &f));
    CHECK_EQ(s->ForwardLocal(std::move(f), "127.0.0.1", echo.port(), 5000), std::string());
    const std::string msg(10000, 'x');
    CHECK(pf_test::RoundTrip(c.get(), msg));
    CHECK_EQ(s->Stats().channels_open, 1u);
    c.Reset();
    CHECK_UNTIL(s->Stats().channels_open == 0, 5000, "the channel ended");
    const pf_ssh_stats st = s->Stats();
    CHECK_EQ(st.channels_total, uint64_t{1});
    CHECK_EQ(st.bytes_up, uint64_t{10000});
    CHECK_EQ(st.bytes_down, uint64_t{10000});
}

void TestClosedSessionRefusesChannels() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;
    srv.Kill();
    CHECK_UNTIL(!s->Alive(), 5000, "the session saw the server go");
    UniqueSocket c, f;
    CHECK(LoopbackPair(&c, &f));
    CHECK_EQ(s->ForwardLocal(std::move(f), "127.0.0.1", 9, 2000), std::string(ssh_err::kClosed));
    CHECK(pf_test::ClosedByPeer(c.get()));
}

void TestTimedOutChannelIsClosedWhenItOpensLate() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw --delay-direct-ms 1500"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;
    UniqueSocket c, f;
    CHECK(LoopbackPair(&c, &f));
    CHECK_EQ(s->ForwardLocal(std::move(f), "127.0.0.1", echo.port(), 300), std::string(ssh_err::kTimeout));
    CHECK(pf_test::ClosedByPeer(c.get()));
    // The server opens the channel after the caller gave up; the client closes it rather than
    // leaving it (and the server's connection to the target) open for the session's lifetime.
    CHECK_UNTIL(srv.Count("direct_closed") == 1, 5000, "a channel that opened after the timeout was closed");
    CHECK(s->Alive());
}

void TestCloseEndsOpenChannels() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;
    UniqueSocket c, f;
    CHECK(LoopbackPair(&c, &f));
    CHECK_EQ(s->ForwardLocal(std::move(f), "127.0.0.1", echo.port(), 5000), std::string());
    CHECK(pf_test::RoundTrip(c.get(), "open"));
    const ULONGLONG t0 = GetTickCount64();
    s.reset();
    CHECK(GetTickCount64() - t0 < 1500);
    CHECK_MSG(pf_test::ClosedByPeer(c.get()), "closing the session ends its channels");
}

void TestForwardRemote() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;
    int bound = 0;
    CHECK_EQ(s->ForwardRemote("127.0.0.1", 0, "127.0.0.1", echo.port(), &bound, 5000), std::string());
    CHECK(bound > 0);
    UniqueSocket c = pf_test::Connect(bound);  // a connection to the SERVER's listener...
    CHECK(c.valid());
    CHECK_MSG(pf_test::RoundTrip(c.get(), "from the server side"), "...arrives at the local target");
    CHECK_EQ(echo.Connections(), 1);
    const auto fw = srv.Events("forward");
    CHECK(fw.size() == 1 && fw[0]["bound"] == bound);

    // A target must be an IP literal: the plugin checks "loopback or private" on an address.
    int unused = -1;
    CHECK_EQ(s->ForwardRemote("127.0.0.1", 0, "localhost", echo.port(), &unused, 5000),
             std::string(pf::fwd_err::kInternal));
    CHECK_EQ(unused, 0);
    CHECK_MSG(srv.Count("forward") == 1, "refused before anything was asked of the server");
}

void TestForwardRemoteRefused() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw --refuse-forward"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;
    int bound = -1;
    CHECK_EQ(s->ForwardRemote("127.0.0.1", 0, "127.0.0.1", 9, &bound, 5000), std::string(ssh_err::kForwardRefused));
    CHECK_EQ(bound, 0);
}

// Each forwarded connection goes to the target registered for the port it arrived on.
void TestTwoRemotesEachToItsOwnTarget() {
    pf_test::TcpEchoServer echoA, echoB;
    CHECK(echoA.Start());
    CHECK(echoB.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;
    int boundA = 0, boundB = 0;
    CHECK_EQ(s->ForwardRemote("127.0.0.1", 0, "127.0.0.1", echoA.port(), &boundA, 5000), std::string());
    CHECK_EQ(s->ForwardRemote("127.0.0.1", 0, "127.0.0.1", echoB.port(), &boundB, 5000), std::string());
    CHECK(boundA > 0 && boundB > 0 && boundA != boundB);
    UniqueSocket a = pf_test::Connect(boundA);
    CHECK(pf_test::RoundTrip(a.get(), "to A"));
    UniqueSocket b1 = pf_test::Connect(boundB);
    CHECK(pf_test::RoundTrip(b1.get(), "to B"));
    UniqueSocket b2 = pf_test::Connect(boundB);
    CHECK(pf_test::RoundTrip(b2.get(), "to B again"));
    CHECK_EQ(echoA.Connections(), 1);
    CHECK_EQ(echoB.Connections(), 2);
}

// A second -R on an (address, port) the session already forwards is refused before anything is
// asked of the server: a server that granted it would overwrite the first forward's target.
void TestDuplicateFixedForwardIsRefusedLocally() {
    pf_test::TcpEchoServer echoA, echoB;
    CHECK(echoA.Start());
    CHECK(echoB.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;
    int bound = 0;
    CHECK_EQ(s->ForwardRemote("127.0.0.1", 0, "127.0.0.1", echoA.port(), &bound, 5000), std::string());
    CHECK(bound > 0);
    int again = -1;
    CHECK_EQ(s->ForwardRemote("127.0.0.1", bound, "127.0.0.1", echoB.port(), &again, 5000),
             std::string(ssh_err::kForwardRefused));
    CHECK_EQ(again, 0);
    CHECK_UNTIL(srv.Count("forward_request") == 1, 2000, "the first request is reported");
    CHECK_MSG(!pf_test::WaitUntil([&] { return srv.Count("forward_request") > 1; }, 500),
              "the duplicate never reached the server");
    UniqueSocket c = pf_test::Connect(bound);
    CHECK(pf_test::RoundTrip(c.get(), "still to A"));
    CHECK_EQ(echoA.Connections(), 1);
    CHECK_EQ(echoB.Connections(), 0);
    CHECK(s->Alive());
}

// A forwarded connection naming an (address, port) the client never registered is refused:
// it reaches no target, not even the one registered for another port.
void TestUnknownForwardedPortIsRefused() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw --misreport-forwarded-port"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;
    int bound = 0;
    CHECK_EQ(s->ForwardRemote("127.0.0.1", 0, "127.0.0.1", echo.port(), &bound, 5000), std::string());
    UniqueSocket c = pf_test::Connect(bound);
    CHECK(c.valid());
    const bool reached = pf_test::WaitUntil([&] { return echo.Connections() > 0; }, 1000);
    CHECK_MSG(!reached, "the connection reached no target");
    // (Only when it reached none: a forwarded connection that did would stay open.)
    if (!reached) CHECK_MSG(pf_test::ClosedByPeer(c.get()), "the server closes the connection whose channel was refused");
    CHECK(s->Alive());
}

void TestLateForwardIsCancelled() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password pw --delay-forward-ms 1500"));
    auto s = OpenPw(srv);
    CHECK(s != nullptr);
    if (!s) return;
    int bound = -1;
    CHECK_EQ(s->ForwardRemote("127.0.0.1", 0, "127.0.0.1", 9, &bound, 300), std::string(ssh_err::kTimeout));
    CHECK_EQ(bound, 0);
    // The server grants the forward after the caller gave up; the client cancels it rather than
    // leaving the server listening for the session's lifetime.
    CHECK_UNTIL(srv.Count("forward_cancelled") == 1, 5000, "a forward granted after the timeout was cancelled");
    const auto fw = srv.Events("forward");
    const auto cancelled = srv.Events("forward_cancelled");
    if (fw.size() == 1 && cancelled.size() == 1) {
        CHECK_MSG(cancelled[0]["address"] == "127.0.0.1" && cancelled[0]["port"] == fw[0]["bound"],
                  "the cancel names the address and port the server bound");
    }
    CHECK(s->Alive());
}

// A server may open channels toward the client that the client never asked for. Each one is
// refused (an open failure), not confirmed and left open until the session ends; the only kind
// the client accepts is a forwarded-tcpip for a port it asked the server to listen on.
void TestServerOpenedChannelsAreRefused() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password right --open-server-channels"));
    SshOpenResult r;
    auto s = SshSession::Open(pf_test::Connect(srv.port), Password("right", srv.fingerprint), &r);
    CHECK(s != nullptr);
    CHECK_UNTIL(srv.Count("server_channel") == 6, 5000, "the server tried all six kinds");
    for (const char* kind :
         {"session", "x11", "agent_forward", "direct_tcpip", "direct_streamlocal", "forwarded_streamlocal"}) {
        int seen = 0;
        for (const auto& e : srv.Events("server_channel")) {
            if (e["kind"] != kind) continue;
            ++seen;
            CHECK_MSG(e["accepted"] == false, (std::string("refused: ") + kind).c_str());
        }
        CHECK_MSG(seen == 1, (std::string("attempted once: ") + kind).c_str());
    }
    CHECK_MSG(s && s->Alive(), "refusing them does not end the session");
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    CHECK_MSG(argc == 2, "usage: test_ssh_client <pf_ssh_testserver.exe>");
    if (argc != 2) return pf_test::TestExitCode();
    g_server = argv[1];
    LocalFree(argv);
    pf_test::WinsockScope ws;
    CHECK(ws.ok());
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        fn();
    };
    run("unconfirmed host key sends nothing", TestUnconfirmedHostKeySendsNothing);
    run("mismatched host key sends nothing", TestMismatchedHostKeySendsNothing);
    run("password", TestPassword);
    run("keys", TestKeys);
    run("not an SSH server", TestNotAnSshServer);
    run("silent server times out", TestSilentServerTimesOut);
    run("bad arguments still close the socket", TestBadArgumentsStillCloseTheSocket);
    run("close is bounded", TestCloseIsBounded);
    run("server gone is not alive", TestServerGoneIsNotAlive);
    run("forward local", TestForwardLocal);
    run("forward local: half-close", TestForwardLocalHalfClose);
    run("stats count ended channels", TestStatsCountEndedChannels);
    run("a closed session refuses channels", TestClosedSessionRefusesChannels);
    run("close ends open channels", TestCloseEndsOpenChannels);
    run("a timed-out channel is closed when it opens late", TestTimedOutChannelIsClosedWhenItOpensLate);
    run("forward remote", TestForwardRemote);
    run("forward remote refused", TestForwardRemoteRefused);
    run("two remotes, each to its own target", TestTwoRemotesEachToItsOwnTarget);
    run("duplicate fixed forward refused locally", TestDuplicateFixedForwardIsRefusedLocally);
    run("an unknown forwarded port is refused", TestUnknownForwardedPortIsRefused);
    run("a forward granted after the timeout is cancelled", TestLateForwardIsCancelled);
    run("channels the server opens unasked are refused", TestServerOpenedChannelsAreRefused);
    return pf_test::TestExitCode();
}
