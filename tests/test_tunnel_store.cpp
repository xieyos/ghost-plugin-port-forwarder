// Functional: TunnelStore and HostKeyStore on a real directory.

#include "host_key_store.h"
#include "test_support.h"
#include "tunnel_store.h"

#include <windows.h>

#include <cstdio>
#include <fstream>
#include <string>

using namespace pf;

namespace {

const char kFp[] = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const char kFp2[] = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

SshTunnel OneTunnel() {
    SshTunnel t;
    t.id = "s_0123456789abcdef";
    t.name = "office";
    t.serverHost = "ssh.example.com";
    t.user = "me";
    t.secretRef = "k_0123456789abcdef";
    return t;
}

bool Exists(const std::wstring& p) { return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES; }

void TunnelsRoundTrip() {
    pf_test::ScopedTempDir dir;
    {
        TunnelStore s(dir.path());
        CHECK(s.Load(1).status == LoadStatus::Missing);
        std::string code;
        CHECK(s.Save({{OneTunnel()}, {}}, &code));
    }
    TunnelStore again(dir.path());
    TunnelLoadResult r = again.Load(2);
    CHECK(r.status == LoadStatus::Ok);
    CHECK(r.set.ssh.size() == 1 && r.set.ssh[0] == OneTunnel());
}

void CorruptTunnelsRenamedAside() {
    pf_test::ScopedTempDir dir;
    { std::ofstream(dir.path() + L"\\tunnels.json") << "{\"v\":1,\"ssh\":[{\"name\":1}]}"; }
    TunnelStore s(dir.path());
    TunnelLoadResult r = s.Load(77);
    CHECK(r.status == LoadStatus::Corrupt);
    CHECK(Exists(dir.path() + L"\\tunnels.json.corrupt-77"));
    CHECK(r.mayOverwrite);
    std::string code;
    SshTunnel bad = OneTunnel();
    bad.forwards.push_back({"f_0000000000000001", SshForwardDir::Remote, "127.0.0.1", 9000, "8.8.8.8", 53, false});
    CHECK(!s.Save({{bad}, {}}, &code));
    CHECK_EQ(code, std::string(ssh_cfg_err::kTargetNotLocal));
    CHECK_MSG(!Exists(dir.path() + L"\\tunnels.json"), "a refused save writes nothing");
}

void HostKeysPersistAndIgnoreCase() {
    pf_test::ScopedTempDir dir;
    {
        HostKeyStore k(dir.path());
        CHECK(k.Load(1) == LoadStatus::Missing);
        CHECK_EQ(k.Get("ssh.example.com", 22), std::string());
        CHECK_EQ(k.Put("SSH.Example.com", 22, kFp), std::string());
        CHECK_EQ(k.Get("ssh.example.com", 22), std::string(kFp));
        CHECK_MSG(k.Get("ssh.example.com", 2222).empty(), "another port is another server");
    }
    HostKeyStore again(dir.path());
    CHECK(again.Load(2) == LoadStatus::Ok);
    CHECK_EQ(again.Get("ssh.EXAMPLE.com", 22), std::string(kFp));
    CHECK_EQ(again.Put("ssh.example.com", 22, kFp2), std::string());
    CHECK_EQ(again.Get("ssh.example.com", 22), std::string(kFp2));
    CHECK_EQ(again.Forget("ssh.example.com", 22), std::string());
    CHECK_EQ(again.Get("ssh.example.com", 22), std::string());
    HostKeyStore third(dir.path());
    third.Load(3);
    CHECK_MSG(third.Get("ssh.example.com", 22).empty(), "forget is on disk");
}

void BadFingerprintRefused() {
    pf_test::ScopedTempDir dir;
    HostKeyStore k(dir.path());
    k.Load(1);
    for (const char* bad : {"", "SHA256:", "MD5:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "SHA256:AAAA\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}) {
        CHECK_MSG(k.Put("h.example", 22, bad) == hostkey_err::kBadFingerprint, bad);
    }
    CHECK_MSG(!Exists(dir.path() + L"\\known_hosts.json"), "nothing written");
}

// Unknown means unconfirmed: a corrupt file confirms nothing and is moved aside.
void CorruptKnownHostsConfirmsNothing() {
    pf_test::ScopedTempDir dir;
    { std::ofstream(dir.path() + L"\\known_hosts.json") << "{\"v\":1,\"hosts\":{\"h.example:22\":7}}"; }
    HostKeyStore k(dir.path());
    CHECK(k.Load(9) == LoadStatus::Corrupt);
    CHECK_EQ(k.Get("h.example", 22), std::string());
    CHECK(Exists(dir.path() + L"\\known_hosts.json.corrupt-9"));
    CHECK_EQ(k.Put("h.example", 22, kFp), std::string());
}

// The map changes only when the file was written. A store that cannot read its file refuses
// every Put (store_locked) and confirms nothing; a Put or Forget whose write fails leaves the
// confirmation as it was.
void FailedWriteLeavesTheMap() {
    {
        pf_test::ScopedTempDir dir;
        CHECK(CreateDirectoryW((dir.path() + L"\\known_hosts.json").c_str(), nullptr));
        HostKeyStore k(dir.path());
        CHECK(k.Load(1) == LoadStatus::Unreadable);
        CHECK_EQ(k.Put("h.example", 22, kFp), std::string(store_err::kStoreLocked));
        CHECK_MSG(k.Get("h.example", 22).empty(), "a locked Put confirms nothing");
    }
    {
        pf_test::ScopedTempDir dir;
        HostKeyStore k(dir.path());
        k.Load(1);
        CHECK_EQ(k.Put("h.example", 22, kFp), std::string());
        pf::testing::SetBeforeReplaceHookForTest([](const std::wstring&) { return false; });
        CHECK_MSG(!k.Put("h.example", 22, kFp2).empty(), "the write fails");
        CHECK_MSG(k.Get("h.example", 22) == kFp, "a failed Put leaves the old fingerprint");
        CHECK_MSG(!k.Forget("h.example", 22).empty(), "the write fails");
        CHECK_MSG(k.Get("h.example", 22) == kFp, "a failed Forget leaves the confirmation");
        pf::testing::SetBeforeReplaceHookForTest(nullptr);
    }
}

// At most kMaxKnownHosts confirmations; one more is refused with nothing written, and
// re-confirming a host already in a full store still works.
void TooManyHostsRefused() {
    pf_test::ScopedTempDir dir;
    // The full file is written here, not through 256 Puts: each Put replaces the file, and a
    // scanner that holds it past the store's short retry fails that one save (io_error).
    json hosts = json::object();
    for (size_t i = 0; i < kMaxKnownHosts; ++i) hosts["h" + std::to_string(i) + ".example:22"] = kFp;
    { std::ofstream(dir.path() + L"\\known_hosts.json") << json{{"v", 1}, {"hosts", hosts}}.dump(); }
    HostKeyStore k(dir.path());
    CHECK(k.Load(1) == LoadStatus::Ok);
    CHECK_EQ(k.Get("h255.example", 22), std::string(kFp));
    CHECK_EQ(k.Put("one-more.example", 22, kFp), std::string(hostkey_err::kTooManyHosts));
    CHECK_MSG(k.Get("one-more.example", 22).empty(), "the refused host is not confirmed");
    CHECK_EQ(k.Put("h0.example", 22, kFp2), std::string());
    HostKeyStore again(dir.path());
    CHECK(again.Load(2) == LoadStatus::Ok);
    CHECK_MSG(again.Get("one-more.example", 22).empty(), "nor on disk");
    CHECK_EQ(again.Get("h0.example", 22), std::string(kFp2));
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        fn();
    };
    run("tunnels round trip", TunnelsRoundTrip);
    run("corrupt tunnels renamed aside", CorruptTunnelsRenamedAside);
    run("host keys persist and ignore case", HostKeysPersistAndIgnoreCase);
    run("bad fingerprint refused", BadFingerprintRefused);
    run("corrupt known_hosts confirms nothing", CorruptKnownHostsConfirmsNothing);
    run("failed write leaves the map", FailedWriteLeavesTheMap);
    run("too many hosts refused", TooManyHostsRefused);
    return pf_test::TestExitCode();
}
