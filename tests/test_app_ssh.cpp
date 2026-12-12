// Integration: the SSH part of the page's API through App::Handle (src/app.h, src/ssh_api.h).
// The secret rows read the bytes on disk: a secret that is "not echoed" by the API but sits in
// tunnels.json in plain text would pass every API-level check.

#include "app.h"
#include "port_reserve.h"
#include "ssh_api.h"
#include "ssh_test_server.h"
#include "test_support.h"

#include <shellapi.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>

using namespace pf;

namespace {

std::wstring g_server;
const char kSecret[] = "s3cret-7c1d-not-on-disk";

std::string ReadFileText(const std::wstring& path) {
    std::ifstream f(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

int CountSecretFiles(const std::wstring& dataDir) {
    std::error_code ec;
    int n = 0;
    for (const auto& e : std::filesystem::directory_iterator(dataDir + L"\\secrets", ec)) {
        if (e.path().extension() == L".bin") ++n;
    }
    return n;
}

struct AppRig {
    pf_test::ScopedTempDir dir;
    std::shared_ptr<App> app;
    explicit AppRig(bool load = true) {
        AppOptions o;
        o.hosted = false;
        o.dataDir = dir.path();
        o.localAddrs = [] { return std::vector<std::string>{"192.168.1.10"}; };
        o.sshManager.backoff = [](int) { return static_cast<DWORD>(200); };
        o.sshManager.openTimeoutMs = 5000;
        o.sshManager.keepaliveSec = 0;
        app = std::make_shared<App>(o);
        if (load) {
            app->LoadRules();
            app->StartEngine();
        }
    }
    UiResponse Post(const std::string& path, const json& body) {
        UiRequest r;
        r.method = "POST";
        r.path = path;
        r.body = body.is_null() ? std::string() : body.dump();
        return app->Handle(r);
    }
    json State() {
        UiRequest r;
        r.method = "GET";
        r.path = "api/state";
        return ParseJsonNoThrow(app->Handle(r).body);
    }
    json Tunnel(const std::string& id) {
        const json state = State();  // named: a range-for over a member of a temporary dangles
        for (const auto& t : state["ssh"]["tunnels"]) {
            if (t.value("id", "") == id) return t;
        }
        return json();
    }
};

json NewTunnelBody(int port, const std::string& secret = kSecret) {
    json auth = {{"kind", "password"}};
    if (!secret.empty()) auth["secret"] = secret;
    return json{{"name", "office"}, {"server", {{"host", "127.0.0.1"}, {"port", port}}}, {"user", "u"}, {"auth", auth},
                {"forwards", json::array()}};
}

std::string Code(const UiResponse& r) { return ParseJsonNoThrow(r.body).value("error", ""); }

void TestCreateKeepsTheSecretOffDiskAndOutOfAnswers() {
    AppRig rig;
    const UiResponse r = rig.Post("api/ssh", NewTunnelBody(22));
    CHECK_EQ(r.status, 200);
    const std::string id = ParseJsonNoThrow(r.body).value("id", "");
    CHECK(IsSshTunnelIdShaped(id));
    const std::string onDisk = ReadFileText(rig.dir.path() + L"\\tunnels.json");
    CHECK_MSG(onDisk.find("secretRef") != std::string::npos, "tunnels.json holds a ref");
    CHECK_MSG(onDisk.find(kSecret) == std::string::npos, "tunnels.json never holds the secret");
    CHECK_EQ(CountSecretFiles(rig.dir.path()), 1);
    UiRequest g;
    g.method = "GET";
    g.path = "api/state";
    const std::string state = rig.app->Handle(g).body;
    CHECK_MSG(state.find(kSecret) == std::string::npos, "api/state never carries the secret");
    CHECK_MSG(state.find("secretRef") == std::string::npos, "nor the ref");
    CHECK(rig.Tunnel(id)["auth"].value("secretSet", false));
}

void TestRefusedWritesLeaveNoSecretBehind() {
    AppRig rig;
    CHECK_EQ(Code(rig.Post("api/ssh", NewTunnelBody(22, ""))), std::string(ssh_api_err::kSecretRequired));
    json bad = NewTunnelBody(0);  // server.port 0: bad_server_port
    const UiResponse r = rig.Post("api/ssh", bad);
    CHECK_EQ(r.status, 400);
    CHECK_EQ(Code(r), std::string(ssh_cfg_err::kBadServerPort));
    CHECK_EQ(CountSecretFiles(rig.dir.path()), 0);
    CHECK_MSG(ReadFileText(rig.dir.path() + L"\\tunnels.json").empty(), "no tunnels.json either");
}

void TestReplaceKeepsOrSwapsTheSecret() {
    AppRig rig;
    const std::string id = ParseJsonNoThrow(rig.Post("api/ssh", NewTunnelBody(22)).body).value("id", "");
    const std::string before = ReadFileText(rig.dir.path() + L"\\tunnels.json");
    json noSecret = NewTunnelBody(2222, "");
    CHECK_EQ(rig.Post("api/ssh/" + id, noSecret).status, 200);
    TunnelSet t1;
    ParseTunnelDocument(ParseJsonNoThrow(ReadFileText(rig.dir.path() + L"\\tunnels.json")), &t1);
    TunnelSet t0;
    ParseTunnelDocument(ParseJsonNoThrow(before), &t0);
    CHECK(t1.ssh.size() == 1 && t0.ssh.size() == 1 && t1.ssh[0].secretRef == t0.ssh[0].secretRef && t1.ssh[0].serverPort == 2222);
    CHECK_EQ(rig.Post("api/ssh/" + id, NewTunnelBody(2222, "another")).status, 200);
    TunnelSet t2;
    ParseTunnelDocument(ParseJsonNoThrow(ReadFileText(rig.dir.path() + L"\\tunnels.json")), &t2);
    CHECK(t2.ssh.size() == 1 && t2.ssh[0].secretRef != t0.ssh[0].secretRef);
    CHECK_MSG(CountSecretFiles(rig.dir.path()) == 1, "the replaced secret is deleted");
    json toKey = NewTunnelBody(2222, "");
    toKey["auth"]["kind"] = "key";
    CHECK_EQ(Code(rig.Post("api/ssh/" + id, toKey)), std::string(ssh_api_err::kSecretRequired));
}

// A save that fails takes back the secret it wrote, keeps the old one, and changes nothing that
// runs or is shown.
void TestFailedSaveTakesTheSecretBack() {
    AppRig rig;
    const std::string id = ParseJsonNoThrow(rig.Post("api/ssh", NewTunnelBody(22)).body).value("id", "");
    const std::string before = ReadFileText(rig.dir.path() + L"\\tunnels.json");
    pf::testing::SetBeforeReplaceHookForTest([](const std::wstring&) { return false; });
    const UiResponse changed = rig.Post("api/ssh/" + id, NewTunnelBody(2222, "another"));
    const UiResponse added = rig.Post("api/ssh", NewTunnelBody(23));
    const UiResponse removed = rig.Post("api/ssh/" + id + "/delete", json());
    pf::testing::SetBeforeReplaceHookForTest(nullptr);
    CHECK_EQ(changed.status, 500);
    CHECK_EQ(Code(changed), std::string(store_err::kIoError));
    CHECK_EQ(added.status, 500);
    CHECK_EQ(removed.status, 500);
    CHECK_EQ(CountSecretFiles(rig.dir.path()), 1);
    CHECK(ReadFileText(rig.dir.path() + L"\\tunnels.json") == before);
    CHECK_EQ(rig.State()["ssh"]["tunnels"].size(), static_cast<size_t>(1));
    CHECK_EQ(rig.Tunnel(id)["server"].value("port", 0), 22);
}

// auth.passphrase: absent keeps, "" clears, a value replaces; only a key has one.
void TestPassphrase() {
    AppRig rig;
    json b = NewTunnelBody(22);
    b["auth"]["passphrase"] = "pp";
    CHECK_EQ(Code(rig.Post("api/ssh", b)), std::string(ssh_cfg_err::kBadAuth));
    CHECK_EQ(CountSecretFiles(rig.dir.path()), 0);
    b["auth"]["kind"] = "key";
    const std::string id = ParseJsonNoThrow(rig.Post("api/ssh", b).body).value("id", "");
    CHECK_EQ(CountSecretFiles(rig.dir.path()), 2);
    CHECK(rig.Tunnel(id)["auth"].value("passphraseSet", false));
    json keep = NewTunnelBody(22, "");
    keep["auth"]["kind"] = "key";
    CHECK_EQ(rig.Post("api/ssh/" + id, keep).status, 200);
    CHECK_MSG(rig.Tunnel(id)["auth"].value("passphraseSet", false), "absent keeps it");
    json clear = keep;
    clear["auth"]["passphrase"] = "";
    CHECK_EQ(rig.Post("api/ssh/" + id, clear).status, 200);
    CHECK_MSG(!rig.Tunnel(id)["auth"].value("passphraseSet", true), "an empty one clears it");
    CHECK_EQ(CountSecretFiles(rig.dir.path()), 1);
    clear["auth"]["passphrase"] = "pp2";
    CHECK_EQ(rig.Post("api/ssh/" + id, clear).status, 200);
    CHECK_EQ(CountSecretFiles(rig.dir.path()), 2);
    CHECK_EQ(rig.Post("api/ssh/" + id, NewTunnelBody(22, "pw")).status, 200);
    CHECK_MSG(CountSecretFiles(rig.dir.path()) == 1, "a password has no passphrase: the key and it are gone");
}

void TestDeleteRemovesSecrets() {
    AppRig rig;
    const std::string id = ParseJsonNoThrow(rig.Post("api/ssh", NewTunnelBody(22)).body).value("id", "");
    CHECK_EQ(rig.Post("api/ssh/" + id + "/delete", json()).status, 200);
    CHECK_EQ(CountSecretFiles(rig.dir.path()), 0);
    CHECK_EQ(rig.Post("api/ssh/" + id + "/delete", json()).status, 404);
}

// One port, one listener: a TCP rule and an SSH -L forward cannot both take it, in either order.
void TestListenConflictAcrossFiles() {
    AppRig rig;
    const int port = pf_test::ReservePort();
    json rule = {{"name", "web"}, {"proto", "tcp"}, {"listen", {{"addr", "127.0.0.1"}, {"port", port}}},
                 {"remote", {{"host", "example.com"}, {"port", 80}}}};
    CHECK_EQ(rig.Post("api/rules", rule).status, 200);
    json t = NewTunnelBody(22);
    t["forwards"] = json::array({json{{"dir", "local"},
                                      {"listen", {{"addr", "127.0.0.1"}, {"port", port}}},
                                      {"target", {{"host", "intranet.example"}, {"port", 80}}}}});
    CHECK_EQ(Code(rig.Post("api/ssh", t)), std::string(rule_err::kListenConflict));
    // The other order: a tunnel first, then the rule.
    AppRig rig2;
    const UiResponse created = rig2.Post("api/ssh", t);
    CHECK_EQ(created.status, 200);
    const UiResponse r = rig2.Post("api/rules", rule);
    CHECK_EQ(Code(r), std::string(rule_err::kListenConflict));
    CHECK_EQ(ParseJsonNoThrow(r.body).value("tunnelId", ""), ParseJsonNoThrow(created.body).value("id", ""));
    pf_test::ReleasePort(port);
}

void TestConfirmAndForgetTheHostKey() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password s3cret-7c1d-not-on-disk"));
    AppRig rig;
    const std::string id = ParseJsonNoThrow(rig.Post("api/ssh", NewTunnelBody(srv.port)).body).value("id", "");
    CHECK_UNTIL(rig.Tunnel(id).value("status", "") == ssh_err::kHostkeyUnconfirmed, 5000, "asks for the key");
    CHECK_EQ(rig.Tunnel(id).value("offeredFingerprint", ""), srv.fingerprint);
    const UiResponse wrong =
        rig.Post("api/ssh/" + id + "/hostkey/confirm", json{{"fingerprint", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}});
    CHECK_EQ(wrong.status, 409);
    CHECK_EQ(Code(wrong), std::string(ssh_api_err::kFingerprintChanged));
    CHECK_EQ(rig.Post("api/ssh/" + id + "/hostkey/confirm", json{{"fingerprint", srv.fingerprint}}).status, 200);
    CHECK_UNTIL(rig.Tunnel(id).value("status", "") == ssh_status::kConnected, 5000, "connected once confirmed");
    CHECK(ReadFileText(rig.dir.path() + L"\\known_hosts.json").find(srv.fingerprint) != std::string::npos);
    const UiResponse again = rig.Post("api/ssh/" + id + "/hostkey/confirm", json{{"fingerprint", srv.fingerprint}});
    CHECK_EQ(Code(again), std::string(ssh_api_err::kNothingToConfirm));
    CHECK_EQ(rig.Post("api/ssh/" + id + "/hostkey/forget", json()).status, 200);
    CHECK_UNTIL(rig.Tunnel(id).value("status", "") == ssh_err::kHostkeyUnconfirmed, 5000, "asks again after forget");
}

void TestRoutingAndMethods() {
    AppRig rig;
    UiRequest g;
    g.method = "GET";
    g.path = "api/ssh";
    CHECK_EQ(rig.app->Handle(g).status, 405);
    CHECK_EQ(rig.Post("api/ssh/s_0123456789abcdef", NewTunnelBody(22)).status, 404);
    CHECK_EQ(Code(rig.Post("api/ssh/s_0123456789abcdef", NewTunnelBody(22))), std::string(ssh_api_err::kTunnelNotFound));
    CHECK_EQ(rig.Post("api/ssh/not-an-id", NewTunnelBody(22)).status, 404);
    const std::string id = ParseJsonNoThrow(rig.Post("api/ssh", NewTunnelBody(22)).body).value("id", "");
    CHECK_EQ(rig.Post("api/ssh/" + id + "/nonsense", json()).status, 404);
    CHECK_EQ(rig.Post("api/ssh/" + id + "/disable", json()).status, 200);
    CHECK_EQ(rig.Tunnel(id).value("status", ""), std::string(ssh_status::kDisabled));
    CHECK_EQ(rig.Post("api/ssh", json::array()).status, 400);
}

void TestCorruptTunnelsFileAtStart() {
    pf_test::ScopedTempDir dir;
    { std::ofstream(dir.path() + L"\\tunnels.json") << "not json"; }
    AppOptions o;
    o.dataDir = dir.path();
    o.localAddrs = [] { return std::vector<std::string>{}; };
    App app(o);
    app.LoadRules();
    app.StartEngine();
    UiRequest g;
    g.method = "GET";
    g.path = "api/state";
    const json state = ParseJsonNoThrow(app.Handle(g).body);
    CHECK(state["ssh"]["store"].value("corrupt", false));
    bool aside = false;
    for (const auto& e : std::filesystem::directory_iterator(dir.path())) {
        aside = aside || e.path().filename().wstring().rfind(L"tunnels.json.corrupt-", 0) == 0;
    }
    CHECK(aside);
}

// tunnels.json renamed aside can be put back by the user: while a renamed copy is there, the
// secrets it refers to are kept, however often the plugin starts. Without one, they are pruned.
void TestSecretsOutliveACorruptFile() {
    pf_test::ScopedTempDir dir;
    auto start = [&] {
        AppOptions o;
        o.dataDir = dir.path();
        o.localAddrs = [] { return std::vector<std::string>{}; };
        auto app = std::make_unique<App>(o);
        app->LoadRules();
        app->StartEngine();
        return app;
    };
    UiRequest add;
    add.method = "POST";
    add.path = "api/ssh";
    json body = NewTunnelBody(22);
    body["enabled"] = false;
    add.body = body.dump();
    CHECK_EQ(start()->Handle(add).status, 200);
    CHECK_EQ(CountSecretFiles(dir.path()), 1);
    { std::ofstream(dir.path() + L"\\tunnels.json") << "not json"; }
    start();  // renamed aside
    start();  // no tunnels.json any more: "missing", not "corrupt"
    CHECK_EQ(CountSecretFiles(dir.path()), 1);
    body["auth"]["secret"] = "other";
    add.body = body.dump();
    CHECK_EQ(start()->Handle(add).status, 200);
    start();  // a new tunnels.json that knows nothing of the old secret
    CHECK_EQ(CountSecretFiles(dir.path()), 2);
    for (const auto& e : std::filesystem::directory_iterator(dir.path())) {
        if (e.path().filename().wstring().rfind(L"tunnels.json.corrupt-", 0) == 0) std::filesystem::remove(e.path());
    }
    start();
    CHECK_MSG(CountSecretFiles(dir.path()) == 1, "the copy is gone: what nothing refers to is pruned");
}

// One file, two owners: an SSH save keeps the FRP section and the secrets only it refers to.
void TestSshSaveKeepsTheFrpSection() {
    pf_test::ScopedTempDir dir;
    auto start = [&] {
        AppOptions o;
        o.dataDir = dir.path();
        o.localAddrs = [] { return std::vector<std::string>{}; };
        auto app = std::make_unique<App>(o);
        app->LoadRules();
        app->StartEngine();
        return app;
    };
    std::string code;
    FrpTunnel f;
    f.id = "p_0123456789abcdef";
    f.name = "home";
    f.enabled = false;
    f.frpcPath = "C:\\frpc.exe";
    f.serverHost = "frps.example.com";
    f.tokenRef = SecretStore(dir.path()).Put("a token", &code);
    {
        TunnelStore s(dir.path());
        s.Load();
        CHECK(s.Save({{}, {f}}, &code));
    }
    UiRequest add;
    add.method = "POST";
    add.path = "api/ssh";
    json body = NewTunnelBody(22);
    body["enabled"] = false;
    add.body = body.dump();
    CHECK_EQ(start()->Handle(add).status, 200);
    start();  // prunes what nothing refers to
    TunnelStore s(dir.path());
    const TunnelLoadResult r = s.Load();
    CHECK(r.set.ssh.size() == 1 && r.set.frp.size() == 1 && r.set.frp[0] == f);
    std::string token;
    CHECK_EQ(SecretStore(dir.path()).Get(f.tokenRef, &token), std::string());
    CHECK_EQ(token, std::string("a token"));
}

// Saving a tunnel the server refused is the user's "try again", even when nothing in it changed;
// saving another tunnel is not.
void TestSavingARefusedTunnelRetriesIt() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password something-else"));
    AppRig rig;
    const std::string id = ParseJsonNoThrow(rig.Post("api/ssh", NewTunnelBody(srv.port)).body).value("id", "");
    CHECK_UNTIL(rig.Tunnel(id).value("status", "") == ssh_err::kHostkeyUnconfirmed, 5000, "unconfirmed");
    rig.Post("api/ssh/" + id + "/hostkey/confirm", json{{"fingerprint", srv.fingerprint}});
    CHECK_UNTIL(rig.Tunnel(id).value("status", "") == ssh_err::kAuthFailed, 5000, "refused");
    json other = NewTunnelBody(srv.port);
    other["enabled"] = false;
    CHECK_EQ(rig.Post("api/ssh", other).status, 200);
    CHECK_MSG(!pf_test::WaitUntil([&] { return srv.Count("auth") > 1; }, 1000), "another tunnel's save is no retry");
    CHECK_EQ(rig.Post("api/ssh/" + id, NewTunnelBody(srv.port, "")).status, 200);
    CHECK_UNTIL(srv.Count("auth") == 2, 5000, "its own save is");
}

void TestAppStopIsBounded() {
    pf_test::SshTestServer srv;
    CHECK(srv.Start(g_server, L"--password s3cret-7c1d-not-on-disk"));
    AppRig rig;
    const std::string id = ParseJsonNoThrow(rig.Post("api/ssh", NewTunnelBody(srv.port)).body).value("id", "");
    CHECK_UNTIL(rig.Tunnel(id).value("status", "") == ssh_err::kHostkeyUnconfirmed, 5000, "unconfirmed");
    rig.Post("api/ssh/" + id + "/hostkey/confirm", json{{"fingerprint", srv.fingerprint}});
    CHECK_UNTIL(rig.Tunnel(id).value("status", "") == ssh_status::kConnected, 5000, "connected");
    const uint64_t t0 = GetTickCount64();
    rig.app->Stop();
    CHECK(GetTickCount64() - t0 < kEngineStopBudgetMs + 300);
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    CHECK_MSG(argc == 2, "usage: test_app_ssh <pf_ssh_testserver.exe>");
    if (argc != 2) return pf_test::TestExitCode();
    g_server = argv[1];
    LocalFree(argv);
    pf_test::WinsockScope ws;
    CHECK(ws.ok());
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        fn();
    };
    run("create keeps the secret off disk and out of answers", TestCreateKeepsTheSecretOffDiskAndOutOfAnswers);
    run("refused writes leave no secret behind", TestRefusedWritesLeaveNoSecretBehind);
    run("replace keeps or swaps the secret", TestReplaceKeepsOrSwapsTheSecret);
    run("failed save takes the secret back", TestFailedSaveTakesTheSecretBack);
    run("passphrase", TestPassphrase);
    run("delete removes secrets", TestDeleteRemovesSecrets);
    run("listen conflict across files", TestListenConflictAcrossFiles);
    run("confirm and forget the host key", TestConfirmAndForgetTheHostKey);
    run("routing and methods", TestRoutingAndMethods);
    run("corrupt tunnels file at start", TestCorruptTunnelsFileAtStart);
    run("secrets outlive a corrupt file", TestSecretsOutliveACorruptFile);
    run("ssh save keeps the frp section", TestSshSaveKeepsTheFrpSection);
    run("saving a refused tunnel retries it", TestSavingARefusedTunnelRetriesIt);
    run("app stop is bounded", TestAppStopIsBounded);
    return pf_test::TestExitCode();
}
