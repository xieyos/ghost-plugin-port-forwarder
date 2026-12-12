// Integration: the FRP part of the page's API through App::Handle (src/app.h, src/frp_api.h),
// with pf_fake_frpc.exe as the user's frpc.

#include "app.h"
#include "fake_frps.h"
#include "frp_api.h"
#include "port_reserve.h"
#include "ssh_api.h"
#include "test_support.h"
#include "util_str.h"

#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>

using namespace pf;

namespace {

std::string g_frpc;
const char kToken[] = "tok-77aa-not-on-disk";
const char kKey[] = "key-88bb-not-on-disk";

std::string ReadFileText(const std::wstring& path) {
    std::ifstream f(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

struct AppRig {
    pf_test::ScopedTempDir dir;
    std::shared_ptr<App> app;
    explicit AppRig(bool load = true) {
        AppOptions o;
        o.dataDir = dir.path();
        o.localAddrs = [] { return std::vector<std::string>{"192.168.1.10"}; };
        o.frpManager.backoff = [](int) { return static_cast<DWORD>(300); };
        o.frpManager.pollMs = 200;
        app = std::make_shared<App>(o);
        if (load) {
            app->LoadRules();
            app->StartEngine();
        }
    }
    UiResponse Post(const std::string& path, const json& body = json()) {
        UiRequest r;
        r.method = "POST";
        r.path = path;
        r.body = body.is_null() ? std::string() : body.dump();
        return app->Handle(r);
    }
    std::string StateText() {
        UiRequest r;
        r.method = "GET";
        r.path = "api/state";
        return app->Handle(r).body;
    }
    json Tunnel(const std::string& id) {
        const json state = ParseJsonNoThrow(StateText());
        for (const auto& t : state["frp"]["tunnels"]) {
            if (t.value("id", "") == id) return t;
        }
        return json::object();
    }
    int SecretFiles() const {
        std::error_code ec;
        int n = 0;
        for (const auto& e : std::filesystem::directory_iterator(dir.path() + L"\\secrets", ec)) {
            if (e.path().extension() == L".bin") ++n;
        }
        return n;
    }
    std::string OnDisk() const { return ReadFileText(dir.path() + L"\\tunnels.json"); }
    TunnelSet Stored() const {
        TunnelSet s;
        CHECK_EQ(ParseTunnelDocument(ParseJsonNoThrow(OnDisk()), &s), std::string());
        return s;
    }
};

// Disabled unless a test wants it to run.
json Body(int port = 7000, bool enabled = false) {
    return json{{"name", "home"},
                {"enabled", enabled},
                {"frpcPath", g_frpc},
                {"server", {{"host", "127.0.0.1"}, {"port", port}}},
                {"token", kToken},
                {"proxies", json::array({json{{"name", "ssh"},
                                              {"type", "tcp"},
                                              {"local", {{"host", "127.0.0.1"}, {"port", 22}}},
                                              {"remotePort", 6000}},
                                         json{{"name", "db"},
                                              {"type", "stcp"},
                                              {"local", {{"host", "127.0.0.1"}, {"port", 5432}}},
                                              {"secret", kKey}}})}};
}
json Visitor(int port) {
    return json{{"name", "v"},
                {"type", "stcp"},
                {"serverName", "other"},
                {"secret", "visitor key"},
                {"listen", {{"addr", "127.0.0.1"}, {"port", port}}}};
}
std::string Code(const UiResponse& r) { return ParseJsonNoThrow(r.body).value("error", ""); }
std::string Id(const UiResponse& r) { return ParseJsonNoThrow(r.body).value("id", ""); }

void CreateKeepsSecretsOutOfEverything() {
    AppRig rig;
    json b = Body();
    b["tokenRef"] = "k_00000000000000ee";  // a ref from outside is not taken
    b["id"] = "p_00000000000000ee";
    const UiResponse r = rig.Post("api/frp", b);
    CHECK_EQ(r.status, 200);
    const std::string id = Id(r);
    CHECK(IsFrpTunnelIdShaped(id) && id != "p_00000000000000ee");
    CHECK_EQ(rig.SecretFiles(), 2);
    const TunnelSet s = rig.Stored();
    CHECK(s.frp.size() == 1 && IsSecretRefShaped(s.frp.at(0).tokenRef) && s.frp.at(0).tokenRef != "k_00000000000000ee");
    const std::string state = rig.StateText();
    for (const std::string& text : {rig.OnDisk(), state}) {
        CHECK(text.find(kToken) == std::string::npos && text.find(kKey) == std::string::npos);
    }
    CHECK_MSG(state.find("k_") == std::string::npos && state.find("secretRef") == std::string::npos &&
                  state.find("tokenRef") == std::string::npos,
              "no ref either");
    const json t = rig.Tunnel(id);
    CHECK(t.value("tokenSet", false) && t["proxies"][1].value("secretSet", false));
    CHECK_MSG(!t["proxies"][0].contains("secretSet"), "a tcp proxy has no secret to set");
    CHECK_EQ(t.value("status", ""), std::string(ssh_status::kDisabled));
}

void RefusedWritesLeaveNothing() {
    AppRig rig;
    const auto refused = [&](const std::function<void(json&)>& change, const std::string& code) {
        json b = Body();
        change(b);
        const UiResponse r = rig.Post("api/frp", b);
        CHECK_MSG(r.status == 400 && Code(r) == code, (code + " <- " + r.body).c_str());
    };
    refused([](json& b) { b["proxies"][1].erase("secret"); }, ssh_api_err::kSecretRequired);
    refused([](json& b) { b["proxies"][1]["secret"] = ""; }, frp_cfg_err::kBadSecret);
    refused([](json& b) { b["token"] = "a\nb"; }, frp_cfg_err::kBadSecret);
    refused([](json& b) { b["token"] = 5; }, frp_cfg_err::kBadSecret);
    refused([](json& b) { b["frpcPath"] = "\\\\host\\share\\frpc.exe"; }, frp_cfg_err::kBadFrpcPath);
    refused([](json& b) { b["proxies"][1]["type"] = "xtcp"; b["egress"] = json{{"kind", "active"}}; },
            frp_cfg_err::kXtcpNeedsDirect);
    refused([](json& b) { b["visitors"] = json::array({Visitor(9001)}); b["visitors"][0]["listen"]["addr"] = "10.1.1.1";
                          b["visitors"][0]["lanAck"] = true; },
            rule_err::kListenAddrNotLocal);
    CHECK_EQ(rig.Post("api/frp", json::array()).status, 400);
    CHECK_EQ(rig.SecretFiles(), 0);
    CHECK(rig.OnDisk().empty());
}

void ReplaceKeepsSwapsAndClears() {
    AppRig rig;
    const std::string id = Id(rig.Post("api/frp", Body()));
    const FrpTunnel first = rig.Stored().frp.at(0);
    json b = Body(7001);
    b.erase("token");
    b["proxies"][1].erase("secret");
    CHECK_EQ(rig.Post("api/frp/" + id, b).status, 200);
    FrpTunnel t = rig.Stored().frp.at(0);
    CHECK(t.serverPort == 7001 && t.tokenRef == first.tokenRef && t.proxies.at(1).secretRef == first.proxies.at(1).secretRef);
    b["proxies"][1]["secret"] = "another key";
    CHECK_EQ(rig.Post("api/frp/" + id, b).status, 200);
    t = rig.Stored().frp.at(0);
    CHECK(t.tokenRef == first.tokenRef && t.proxies.at(1).secretRef != first.proxies.at(1).secretRef);
    CHECK_MSG(rig.SecretFiles() == 2, "the replaced key is gone");
    b["token"] = "";
    b["proxies"].erase(1);
    CHECK_EQ(rig.Post("api/frp/" + id, b).status, 200);
    CHECK_EQ(rig.SecretFiles(), 0);
    CHECK(!rig.Tunnel(id).value("tokenSet", true));
    // The name is what finds a stored secret: a new one has none.
    b["proxies"].push_back(json{{"name", "db2"}, {"type", "stcp"}, {"local", {{"host", "127.0.0.1"}, {"port", 1}}}});
    CHECK_EQ(Code(rig.Post("api/frp/" + id, b)), std::string(ssh_api_err::kSecretRequired));
}

void AFailedSaveTakesTheSecretsBack() {
    AppRig rig;
    const std::string id = Id(rig.Post("api/frp", Body()));
    const std::string before = rig.OnDisk();
    json b = Body(7001);
    b["token"] = "another token";
    pf::testing::SetBeforeReplaceHookForTest([](const std::wstring&) { return false; });
    const UiResponse changed = rig.Post("api/frp/" + id, b);
    const UiResponse added = rig.Post("api/frp", b);
    const UiResponse removed = rig.Post("api/frp/" + id + "/delete");
    pf::testing::SetBeforeReplaceHookForTest(nullptr);
    CHECK(changed.status == 500 && added.status == 500 && removed.status == 500);
    CHECK_EQ(rig.SecretFiles(), 2);
    CHECK(rig.OnDisk() == before);
    CHECK_EQ(rig.Tunnel(id)["server"].value("port", 0), 7000);
}

void ListenConflicts() {
    AppRig rig;
    const int port = pf_test::ReservePort();
    const json rule = {{"name", "web"}, {"proto", "tcp"}, {"listen", {{"addr", "127.0.0.1"}, {"port", port}}},
                       {"remote", {{"host", "example.com"}, {"port", 80}}}};
    json b = Body(7000, true);
    b["frpcPath"] = "C:\\no such directory\\frpc.exe";  // enabled, but nothing to run
    b["visitors"] = json::array({Visitor(port)});
    const UiResponse created = rig.Post("api/frp", b);
    CHECK_EQ(created.status, 200);
    const UiResponse r = rig.Post("api/rules", rule);
    CHECK_EQ(Code(r), std::string(rule_err::kListenConflict));
    CHECK_EQ(ParseJsonNoThrow(r.body).value("tunnelId", ""), Id(created));
    AppRig other;
    CHECK_EQ(other.Post("api/rules", rule).status, 200);
    CHECK_EQ(Code(other.Post("api/frp", b)), std::string(rule_err::kListenConflict));
    CHECK_EQ(other.SecretFiles(), 0);
    pf_test::ReleasePort(port);
}

void RunsEditsAndDeletes() {
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    pf_test::ScopedTempDir elsewhere;
    pf_test::FrpcEvents events(elsewhere.path());
    AppRig rig;
    const std::string id = Id(rig.Post("api/frp", Body(frps.port(), true)));
    CHECK_UNTIL(rig.Tunnel(id).value("status", "") == ssh_status::kConnected, 8000, "connected");
    const json t = rig.Tunnel(id);
    CHECK(t["proxies"][0].value("status", "") == "running" && t.value("bytesDown", 0) >= 0);
    const DWORD pid = events.Of("start").at(0).value("pid", static_cast<DWORD>(0));
    // Another section's save does not touch it; neither does one of its own proxies.
    const json ssh = {{"name", "s"}, {"enabled", false}, {"server", {{"host", "127.0.0.1"}}}, {"user", "u"},
                      {"auth", {{"kind", "password"}, {"secret", "x"}}}};
    CHECK_EQ(rig.Post("api/ssh", ssh).status, 200);
    json b = Body(frps.port(), true);
    b.erase("token");
    b["proxies"][1].erase("secret");
    b["proxies"][0]["remotePort"] = 6001;
    CHECK_EQ(rig.Post("api/frp/" + id, b).status, 200);
    CHECK_UNTIL(events.Count("reload") == 1, 5000, "reloaded");
    CHECK_EQ(events.Count("start"), 1);
    CHECK_EQ(rig.Post("api/frp/" + id + "/disable").status, 200);
    CHECK_MSG(pf_test::ProcessGone(pid), "disabled: ended when the answer is there");
    CHECK_EQ(rig.Tunnel(id).value("status", ""), std::string(ssh_status::kDisabled));
    CHECK_EQ(rig.Post("api/frp/" + id + "/enable").status, 200);
    CHECK_UNTIL(events.Count("login") == 2, 8000, "enabled: started");
    const std::wstring run = rig.dir.path() + L"\\frp\\" + Utf8ToWide(id);
    CHECK(std::filesystem::exists(run));
    CHECK_EQ(rig.Post("api/frp/" + id + "/delete").status, 200);
    CHECK(!std::filesystem::exists(run));
    CHECK_MSG(rig.SecretFiles() == 1, "only the SSH tunnel's is left");
    CHECK_EQ(rig.Post("api/frp/" + id + "/delete").status, 404);
}

void SavingARefusedTunnelRetriesIt() {
    pf_test::FakeFrps frps("the right token");
    CHECK(frps.Start());
    AppRig rig;
    const std::string id = Id(rig.Post("api/frp", Body(frps.port(), true)));
    CHECK_UNTIL(rig.Tunnel(id).value("status", "") == frp_run_err::kLoginFailed, 8000, "refused");
    json b = Body(frps.port(), true);
    b["token"] = "the right token";
    CHECK_EQ(rig.Post("api/frp/" + id, b).status, 200);
    CHECK_UNTIL(rig.Tunnel(id).value("status", "") == ssh_status::kConnected, 8000, "connected with the right one");
    CHECK_EQ(frps.Tokens().size(), static_cast<size_t>(2));
}

void RoutingAndMethods() {
    AppRig rig;
    UiRequest g;
    g.method = "GET";
    g.path = "api/frp";
    CHECK_EQ(rig.app->Handle(g).status, 405);
    CHECK_EQ(Code(rig.Post("api/frp/p_0123456789abcdef", Body())), std::string(ssh_api_err::kTunnelNotFound));
    CHECK_EQ(rig.Post("api/frp/not-an-id/enable").status, 404);
    const std::string id = Id(rig.Post("api/frp", Body()));
    CHECK_EQ(rig.Post("api/frp/" + id + "/nonsense").status, 404);
    CHECK_EQ(rig.Post("api/frp/" + id + "/").status, 404);
    AppRig starting(false);
    CHECK_EQ(starting.Post("api/frp", Body()).status, 503);
}

void StopIsBounded() {
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    pf_test::ScopedTempDir elsewhere;
    pf_test::FrpcEvents events(elsewhere.path());
    AppRig rig;
    const std::string id = Id(rig.Post("api/frp", Body(frps.port(), true)));
    CHECK_UNTIL(rig.Tunnel(id).value("status", "") == ssh_status::kConnected, 8000, "connected");
    const DWORD pid = events.Of("start").at(0).value("pid", static_cast<DWORD>(0));
    const uint64_t t0 = GetTickCount64();
    rig.app->Stop();
    CHECK(GetTickCount64() - t0 < kEngineStopBudgetMs + 300);
    CHECK(pf_test::ProcessGone(pid));
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    CHECK_MSG(argc == 2, "usage: test_app_frp <pf_fake_frpc.exe>");
    if (argc != 2) return pf_test::TestExitCode();
    pf_test::WinsockScope ws;
    CHECK(ws.ok());
    pf_test::ScopedTempDir home;
    const std::wstring copy = home.path() + L"\\frpc.exe";
    std::filesystem::copy_file(argv[1], copy);
    g_frpc = WideToUtf8(copy);
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        try {
            fn();
        } catch (const std::exception& e) {
            CHECK_MSG(false, e.what());
        }
    };
    run("create keeps secrets out of everything", CreateKeepsSecretsOutOfEverything);
    run("refused writes leave nothing", RefusedWritesLeaveNothing);
    run("replace keeps, swaps and clears", ReplaceKeepsSwapsAndClears);
    run("a failed save takes the secrets back", AFailedSaveTakesTheSecretsBack);
    run("listen conflicts", ListenConflicts);
    run("runs, edits and deletes", RunsEditsAndDeletes);
    run("saving a refused tunnel retries it", SavingARefusedTunnelRetriesIt);
    run("routing and methods", RoutingAndMethods);
    run("stop is bounded", StopIsBounded);
    return pf_test::TestExitCode();
}
