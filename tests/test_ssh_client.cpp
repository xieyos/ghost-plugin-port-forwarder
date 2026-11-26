// Integration: pf::SshSession (src/ssh_client.h) over pf_ssh (Rust, russh) against
// pf_ssh_testserver.exe, which reports every authentication attempt and channel request.
//
// The rows that matter most are about what the server did NOT see: with the host key not yet
// confirmed, or confirmed as another key, or a key that cannot be read, no credential is sent
// -- the server reports zero authentication attempts.

#include "forward_common.h"
#include "ssh_client.h"
#include "ssh_test_server.h"
#include "tcp_client.h"
#include "test_support.h"

#include <shellapi.h>

#include <atomic>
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
    return pf_test::TestExitCode();
}
