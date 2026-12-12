// Integration: FrpManager (src/frp_manager.h) with pf_fake_frpc.exe as the user's frpc and a fake
// frps. What did NOT happen matters as much: no process without the permission, no second login
// after a refusal, no secret in any file, no password to a port that is not frpc's.

#include "fake_frps.h"
#include "fake_ghost.h"
#include "frp_manager.h"
#include "frpc_config.h"
#include "ghost_api.h"
#include "port_reserve.h"
#include "ssh_manager.h"
#include "tcp_client.h"
#include "test_support.h"
#include "tunnel_client.h"
#include "tunnel_source.h"
#include "util_str.h"

#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

using namespace pf;

namespace {

std::string g_frpc;
const char kId[] = "p_0000000000000001";
const char kToken[] = "tok-5f1c-not-on-disk";
const char kKey[] = "key-90ab-not-on-disk";

struct Rig {
    pf_test::ScopedTempDir dir;        // the plugin's data directory
    pf_test::ScopedTempDir elsewhere;  // the fake's events: not part of it
    pf_test::FrpcEvents events{elsewhere.path()};
    std::shared_ptr<SecretStore> secrets = std::make_shared<SecretStore>(dir.path());
    std::mutex logMu;
    std::vector<std::string> logs;

    FrpManagerOptions Opts() {
        FrpManagerOptions o;
        o.dataDir = dir.path();
        o.secrets = secrets;
        o.log = [this](LogLevel, const std::string& t, const LogFields&) {
            std::lock_guard<std::mutex> l(logMu);
            logs.push_back(t);
        };
        o.pollMs = 200;
        o.backoff = [](int) { return static_cast<DWORD>(300); };
        return o;
    }
    std::string Secret(const std::string& value) {
        std::string code;
        const std::string ref = secrets->Put(value, &code);
        CHECK_EQ(code, std::string());
        return ref;
    }
    FrpTunnel Tunnel(int port, const std::string& token = kToken) {
        FrpTunnel t;
        t.id = kId;
        t.name = "home";
        t.frpcPath = g_frpc;
        t.serverHost = "127.0.0.1";
        t.serverPort = port;
        if (!token.empty()) t.tokenRef = Secret(token);
        t.proxies = {Proxy("ssh")};
        return t;
    }
    static FrpProxy Proxy(const std::string& name) {
        FrpProxy p;
        p.name = name;
        p.localHost = "127.0.0.1";
        p.localPort = 22;
        p.remotePort = 6000;
        return p;
    }
    FrpVisitor Visitor(const std::string& name, int port) {
        FrpVisitor v;
        v.name = name;
        v.serverName = "db";
        v.secretRef = Secret(kKey);
        v.listenAddr = "127.0.0.1";
        v.listenPort = port;
        return v;
    }
    int LogCount(const std::string& part) {
        std::lock_guard<std::mutex> l(logMu);
        int n = 0;
        for (const auto& line : logs) n += line.find(part) != std::string::npos ? 1 : 0;
        return n;
    }
    DWORD Pid(size_t start) {
        const std::vector<json> s = events.Of("start");
        return start < s.size() ? s[start].value("pid", static_cast<DWORD>(0)) : 0;
    }
};

FrpTunnelStatus Status(const FrpManager& m, const std::string& id = kId) {
    for (const auto& s : m.Snapshot()) {
        if (s.id == id) return s;
    }
    return FrpTunnelStatus();
}
bool Is(const FrpManager& m, const std::string& status, const std::string& detail = std::string()) {
    const FrpTunnelStatus s = Status(m);
    return s.status == status && s.detail == detail;
}
std::string Describe(const FrpManager& m) {
    const FrpTunnelStatus s = Status(m);
    return "status " + s.status + ", detail " + s.detail + ", note " + s.note;
}
#define CHECK_STATUS(m, ms, ...) \
    CHECK_MSG(pf_test::WaitUntil([&] { return Is(m, __VA_ARGS__); }, ms), Describe(m).c_str())

// Every file under `dir` whose bytes contain `needle`.
std::string FilesWith(const std::wstring& dir, const std::string& needle) {
    std::string found;
    for (const auto& e : std::filesystem::recursive_directory_iterator(dir)) {
        if (!e.is_regular_file()) continue;
        std::ifstream f(e.path(), std::ios::binary);
        const std::string bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        if (bytes.find(needle) != std::string::npos) found += WideToUtf8(e.path().filename().wstring()) + " ";
    }
    return found;
}

void ConnectsAndKeepsSecretsOffDisk() {
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    FrpManager m(rig.Opts());
    FrpTunnel t = rig.Tunnel(frps.port());
    t.proxies.push_back(Rig::Proxy("bad1"));
    FrpProxy stcp = Rig::Proxy("db");
    stcp.type = FrpProxyType::Stcp;
    stcp.remotePort = 0;
    stcp.secretRef = rig.Secret(kKey);
    t.proxies.push_back(stcp);
    CHECK_EQ(ValidateStoredFrpTunnel(t), std::string());
    m.Apply({t});
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
    const FrpTunnelStatus s = Status(m);
    CHECK(s.proxies.size() == 3 && s.proxies[0].status == "running" && s.proxies[1].status == "start error" &&
          s.proxies[1].detail == "port already used" && s.proxies[2].status == "running");
    CHECK_UNTIL(Status(m).bytesUp > 0 && Status(m).bytesDown > 0, 3000, "counted");
    CHECK(frps.Tokens() == std::vector<std::string>{kToken});
    const json start = rig.events.Of("start").at(0);
    CHECK_MSG(start["config"]["proxies"][2].value("secretKey", "") == kKey, "the stcp key reached frpc");
    const std::string admin = start["config"].value("webServer.password", "");
    CHECK(admin.size() == 32);
    CHECK_EQ(FilesWith(rig.dir.path(), kToken), std::string());
    CHECK_EQ(FilesWith(rig.dir.path(), kKey), std::string());
    CHECK_EQ(FilesWith(rig.dir.path(), admin), std::string());
    CHECK_MSG(!FilesWith(rig.dir.path(), "PF_FRP_TOKEN").empty(), "the search finds what is there");
    // frpc is told the relay, never the server.
    CHECK(start["config"].value("serverPort", 0) != frps.port());
    // What the log says, and what it must not.
    CHECK_EQ(rig.LogCount("frp tunnel home connected"), 1);
    for (const std::string& secret : {std::string(kToken), std::string(kKey), admin, g_frpc, std::string("127.0.0.1"),
                                      std::to_string(frps.port()), std::string("port already used")}) {
        CHECK_MSG(rig.LogCount(secret) == 0, secret.c_str());
    }
    const DWORD pid = rig.Pid(0);
    CHECK(!pf_test::ProcessGone(pid));
    const uint64_t t0 = GetTickCount64();
    m.Stop();
    CHECK(GetTickCount64() - t0 < 2300);
    CHECK_EQ(m.StragglerThreads(), 0);
    CHECK_MSG(pf_test::ProcessGone(pid), "no frpc left behind");
    CHECK(m.Snapshot().empty());
}

// A token with every character that means something in TOML, in a template or in a path.
void AnAwkwardTokenArrivesAsItIs() {
    const std::string token = "a\"b\\c%d{{ .Envs.PATH }}'\xE5\xAF\x86\xE9\x92\xA5 ]#=";
    CHECK(IsValidFrpSecret(token));
    pf_test::FakeFrps frps(token);
    CHECK(frps.Start());
    Rig rig;
    FrpManager m(rig.Opts());
    m.Apply({rig.Tunnel(frps.port(), token)});
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
    CHECK(frps.Tokens() == std::vector<std::string>{token});
}

void ARefusedTokenIsNotTriedAgain() {
    pf_test::FakeFrps frps("the right one");
    CHECK(frps.Start());
    Rig rig;
    FrpManager m(rig.Opts());
    const FrpTunnel t = rig.Tunnel(frps.port());
    m.Apply({t});
    CHECK_STATUS(m, 8000, frp_run_err::kLoginFailed);
    CHECK_MSG(!pf_test::WaitUntil([&] { return frps.Tokens().size() > 1; }, 1000), "one login");
    FrpTunnel other = rig.Tunnel(frps.port());
    other.id = "p_0000000000000002";
    other.enabled = false;
    m.Apply({t, other});
    CHECK_MSG(!pf_test::WaitUntil([&] { return frps.Tokens().size() > 1; }, 700), "nor because another was edited");
    CHECK_EQ(Status(m, other.id).status, std::string(ssh_status::kDisabled));
    m.Apply({t, other}, {t.id});
    CHECK_UNTIL(frps.Tokens().size() == 2, 8000, "named: tried again");
}

// What frpc can take while it runs does not cost the other proxies their connections.
void AProxyEditIsAReload() {
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    FrpManager m(rig.Opts());
    FrpTunnel t = rig.Tunnel(frps.port());
    m.Apply({t});
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
    const DWORD pid = rig.Pid(0);
    t.proxies.push_back(Rig::Proxy("web"));
    t.name = "renamed";
    m.Apply({t});
    CHECK_UNTIL(rig.events.Count("reload") == 1, 5000, "reloaded");
    CHECK(rig.events.Of("reload").at(0)["config"]["proxies"].size() == 2);
    CHECK_UNTIL(Status(m).proxies.size() == 2 && Status(m).proxies[1].status == "running", 5000, "the new one runs");
    CHECK_MSG(rig.events.Count("start") == 1 && !pf_test::ProcessGone(pid), "the same process");
    CHECK_EQ(frps.Connections(), 1);
    // A secret the process never got needs a new one.
    FrpProxy stcp = Rig::Proxy("db");
    stcp.type = FrpProxyType::Stcp;
    stcp.remotePort = 0;
    stcp.secretRef = rig.Secret(kKey);
    t.proxies.push_back(stcp);
    m.Apply({t});
    CHECK_UNTIL(rig.events.Count("start") == 2, 8000, "a new process");
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
    CHECK(pf_test::ProcessGone(pid));
    CHECK_EQ(rig.events.Of("start").at(1)["config"]["proxies"][2].value("secretKey", ""), std::string(kKey));
}

void ARefusedReloadIsARestart() {
    pf_test::ScopedEnv fails(L"PF_FAKE_FRPC_RELOAD_FAILS", L"1");
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    FrpManager m(rig.Opts());
    FrpTunnel t = rig.Tunnel(frps.port());
    m.Apply({t});
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
    t.proxies[0].remotePort = 6001;
    m.Apply({t});
    CHECK_UNTIL(rig.events.Count("start") == 2, 8000, "started again");
    CHECK_EQ(rig.events.Of("start").at(1)["config"]["proxies"][0].value("remotePort", 0), 6001);
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
}

void AnExitIsStartedAgain() {
    pf_test::ScopedEnv exits(L"PF_FAKE_FRPC_EXIT_AFTER_MS", L"700");
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    FrpManagerOptions o = rig.Opts();
    o.backoff = [](int) { return static_cast<DWORD>(1500); };
    FrpManager m(o);
    m.Apply({rig.Tunnel(frps.port())});
    CHECK_STATUS(m, 8000, ssh_status::kRetrying, frp_run_err::kExited);
    const FrpTunnelStatus s = Status(m);
    CHECK_EQ(s.note, std::string("exit code 3"));
    CHECK(s.retryAtUnixMs > 0);
    CHECK_MSG(s.proxies.size() == 1 && s.proxies[0].status == "waiting", "nothing is shown as running");
    CHECK_UNTIL(rig.events.Count("login") == 2, 8000, "and again");
}

void AnUnreachableServerIsRetried() {
    const int port = pf_test::ReservePort();
    pf_test::ReleasePort(port);
    Rig rig;
    FrpManager m(rig.Opts());
    m.Apply({rig.Tunnel(port)});
    CHECK_STATUS(m, 8000, ssh_status::kRetrying, frp_run_err::kUnreachable);
    CHECK_UNTIL(rig.events.Count("start") >= 2, 8000, "tried again");
    CHECK_EQ(rig.LogCount("failed (frp_unreachable), retrying"), 1);
}

// frpc reconnects on its own; a server that then refuses it is not shown as connected.
void ALostConnection() {
    Rig rig;
    auto frps = std::make_unique<pf_test::FakeFrps>(kToken);
    CHECK(frps->Start());
    FrpManager m(rig.Opts());
    m.Apply({rig.Tunnel(frps->port())});
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
    frps->DropAll();
    CHECK_UNTIL(rig.LogCount("disconnected (frp_disconnected)") == 1, 5000, "noticed");
    CHECK_UNTIL(Is(m, ssh_status::kConnected) && rig.LogCount("home connected") == 2, 5000, "and back");
    CHECK_EQ(rig.events.Count("start"), 1);
}

void PermissionsComeBeforeEverything() {
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    FrpManagerOptions o = rig.Opts();
    o.egressPermitted = false;
    {
        FrpManager m(o);
        FrpTunnel t = rig.Tunnel(frps.port());
        m.Apply({t});
        CHECK_STATUS(m, 5000, tunnel_err::kPermissionMissing);
        t.egress = EgressKind::Active;
        m.Apply({t});
        CHECK_STATUS(m, 5000, tunnel_err::kNeedsGhost);
    }
    CHECK_EQ(rig.events.Count("start"), 0);
    CHECK_EQ(frps.Connections(), 0);
}

void ThroughANode() {
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    pf_test::FakeGhost fg;
    CHECK(fg.Start());
    fg.MapHost("frps.example", static_cast<unsigned short>(frps.port()));
    GhostApiOptions ao;
    ao.apiBase = fg.apiBase();
    ao.token = "tok";
    auto api = std::make_shared<GhostApi>(ao);
    TunnelClientOptions to;
    to.api = api.get();
    to.permitted = true;
    Rig rig;
    FrpManagerOptions o = rig.Opts();
    o.egressPermitted = false;  // a node does not need it
    o.tunnel = std::make_shared<ClientTunnelSource>(api, std::make_shared<TunnelClient>(to), true);
    FrpManager m(o);
    FrpTunnel t = rig.Tunnel(7000);
    t.serverHost = "frps.example";
    t.egress = EgressKind::Active;
    fg.SetTunnelError("upstream_unreachable");
    m.Apply({t});
    CHECK_STATUS(m, 8000, ssh_status::kRetrying, "upstream_unreachable");
    CHECK_MSG(frps.Connections() == 0, "the node failed: nothing goes out directly");
    fg.SetTunnelError("");
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
    CHECK(frps.Tokens() == std::vector<std::string>{kToken});
}

void AFrpcThatWillNotDo() {
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    FrpManager m(rig.Opts());
    FrpTunnel t = rig.Tunnel(frps.port());
    {
        pf_test::ScopedEnv old(L"PF_FAKE_FRPC_VERSION", L"0.61.0");
        m.Apply({t});
        CHECK_STATUS(m, 8000, frp_run_err::kTooOld);
    }
    t.frpcPath = "C:\\no such directory\\frpc.exe";
    m.Apply({t});
    CHECK_STATUS(m, 8000, frp_run_err::kMissing);
    t.frpcPath = WideToUtf8(rig.elsewhere.path()) + "\\frpc.exe";
    { std::ofstream(std::filesystem::path(Utf8ToWide(t.frpcPath))) << "not a program"; }
    m.Apply({t});
    CHECK_STATUS(m, 8000, ssh_status::kRetrying, frp_run_err::kStartFailed);
    CHECK(Status(m).note.rfind("Win32 error ", 0) == 0);
    t.frpcPath = g_frpc;
    t.tokenRef = "k_00000000000000ff";
    m.Apply({t});
    CHECK_STATUS(m, 8000, secret_err::kMissing);
    CHECK_EQ(frps.Connections(), 0);
    CHECK_EQ(rig.events.Count("start"), 0);
}

void TheEnvironmentHasNoProxy() {
    pf_test::ScopedEnv a(L"HTTP_PROXY", L"http://127.0.0.1:1");
    pf_test::ScopedEnv b(L"all_proxy", L"socks5://127.0.0.1:1");
    pf_test::ScopedEnv c(L"GHOST_PLUGIN_ID", L"x");
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    FrpManager m(rig.Opts());
    m.Apply({rig.Tunnel(frps.port())});
    CHECK_UNTIL(rig.events.Count("start") == 1, 8000, "started");
    for (const json& name : rig.events.Of("start").at(0)["env"]) {
        CHECK_MSG(name.get<std::string>().rfind("PF_FRP_", 0) == 0, name.get<std::string>().c_str());
    }
}

void VisitorsOnly() {
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    const int port = pf_test::ReservePort();
    const int taken = pf_test::ReservePort();
    pf_test::ReleasePort(port);
    FrpManager m(rig.Opts());
    FrpTunnel t = rig.Tunnel(frps.port());
    t.proxies.clear();
    t.visitors = {rig.Visitor("v", port), rig.Visitor("w", taken)};
    m.Apply({t});
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
    CHECK_UNTIL(Status(m).visitors[0].status == rule_status::kListening &&
                    Status(m).visitors[1].status == rule_status::kBindFailed,
                5000, "one listens, the other's port is someone else's");
    // Given up, the port is free again for whoever comes next.
    t.enabled = false;
    m.Apply({t});
    CHECK_MSG(pf_test::CanBindTcp(port), "the visitor's port is free when Apply returns");
    pf_test::ReleasePort(taken);
}

// Between our choice of the admin port and frpc's bind, another process can take it. It must not
// be sent the password. Played by this process, which takes the port while the fake leaves it
// free.
void ThePasswordGoesToFrpcOnly() {
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    pf_test::ScopedEnv squat(L"PF_FAKE_FRPC_NO_ADMIN", L"1");
    FrpManager m(rig.Opts());
    m.Apply({rig.Tunnel(frps.port())});
    CHECK_UNTIL(rig.events.Count("start") == 1, 8000, "started, without an admin interface");
    const int port = rig.events.Of("start").at(0)["config"].value("webServer.port", 0);
    UniqueSocket l(WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT));
    sockaddr_in a = {};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(static_cast<u_short>(port));
    CHECK(bind(l.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0 && listen(l.get(), 5) == 0);
    WSAPOLLFD p = {};
    p.fd = l.get();
    p.events = POLLRDNORM;
    CHECK_MSG(WSAPoll(&p, 1, 1500) == 0, "nobody connected to the port we took");
    CHECK(!Is(m, ssh_status::kConnected));
}

// frpc.exe as a package manager installs it: a small launcher that runs the real one as its
// child. The child is in the same job: the relay and the admin interface are its, and it ends
// with the launcher.
void ALauncherInFrontOfFrpc() {
    pf_test::ScopedEnv launcher(L"PF_FAKE_FRPC_LAUNCHER", L"1");
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    const int port = pf_test::ReservePort();
    pf_test::ReleasePort(port);
    FrpManager m(rig.Opts());
    FrpTunnel t = rig.Tunnel(frps.port());
    t.visitors = {rig.Visitor("v", port)};
    m.Apply({t});
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
    CHECK_UNTIL(Status(m).visitors.at(0).status == rule_status::kListening, 5000, "its visitor, too");
    const DWORD pid = rig.Pid(0);
    CHECK(pid != 0 && !pf_test::ProcessGone(pid));
    m.Stop();
    CHECK_MSG(pf_test::ProcessGone(pid), "the child ends with the launcher");
}

// frpc runs but its admin interface is not there (someone else has the port): not shown as
// "connecting" for good -- another attempt picks another port.
void NoAdminInterface() {
    pf_test::ScopedEnv none(L"PF_FAKE_FRPC_NO_ADMIN", L"1");
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    FrpManagerOptions o = rig.Opts();
    o.adminWaitMs = 1000;
    FrpManager m(o);
    m.Apply({rig.Tunnel(frps.port())});
    CHECK_UNTIL(rig.LogCount("failed (frpc_no_admin), retrying") == 1, 8000, "said");
    CHECK_UNTIL(rig.events.Count("start") >= 2, 8000, "tried again");
    const std::vector<json> starts = rig.events.Of("start");
    CHECK(starts.at(0)["config"].value("webServer.port", 0) != starts.at(1)["config"].value("webServer.port", 0));
}

// A server that takes the login and drops the connection, again and again: one pair of lines a
// minute, not one per round.
void FlappingIsNotASpamSource() {
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    FrpManager m(rig.Opts());
    m.Apply({rig.Tunnel(frps.port())});
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
    for (int i = 0; i < 3; ++i) {
        const int before = frps.Connections();
        frps.DropAll();
        CHECK_UNTIL(frps.Connections() > before, 5000, "back");
        CHECK_MSG(pf_test::WaitUntil([&] { return Is(m, ssh_status::kRetrying, frp_run_err::kDisconnected); }, 3000),
                  Describe(m).c_str());
        CHECK_STATUS(m, 5000, ssh_status::kConnected);
    }
    CHECK_EQ(rig.LogCount("disconnected"), 1);
    CHECK_EQ(rig.LogCount("home connected"), 2);
}

void RunDirectoriesGoWithTheirTunnel() {
    pf_test::FakeFrps frps(kToken);
    CHECK(frps.Start());
    Rig rig;
    const std::wstring dir = rig.dir.path() + L"\\frp\\" + Utf8ToWide(kId);
    const std::wstring stale = rig.dir.path() + L"\\frp\\p_00000000000000aa";
    std::filesystem::create_directories(stale);
    { std::ofstream(std::filesystem::path(stale + L"\\frpc.toml")) << "x"; }
    FrpManager m(rig.Opts());
    const FrpTunnel t = rig.Tunnel(frps.port());
    m.Apply({t});
    CHECK_MSG(!std::filesystem::exists(stale), "one left by a tunnel that is gone");
    CHECK_STATUS(m, 8000, ssh_status::kConnected);
    CHECK(std::filesystem::exists(dir + L"\\frpc.toml"));
    m.Apply({});
    CHECK(!std::filesystem::exists(dir));
    CHECK(m.Snapshot().empty());
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    CHECK_MSG(argc == 2, "usage: test_frp_manager <pf_fake_frpc.exe>");
    if (argc != 2) return pf_test::TestExitCode();
    pf_test::WinsockScope ws;
    CHECK(ws.ok());
    pf_test::ScopedTempDir home;
    const std::wstring copy = home.path() + L"\\frpc 0.72.exe";
    std::filesystem::copy_file(argv[1], copy);
    g_frpc = WideToUtf8(copy);
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        try {
            fn();
        } catch (const std::exception& e) {
            CHECK_MSG(false, e.what());  // an event that never came: the next rows still run
        }
    };
    run("connects and keeps secrets off disk", ConnectsAndKeepsSecretsOffDisk);
    run("an awkward token arrives as it is", AnAwkwardTokenArrivesAsItIs);
    run("a refused token is not tried again", ARefusedTokenIsNotTriedAgain);
    run("a proxy edit is a reload", AProxyEditIsAReload);
    run("a refused reload is a restart", ARefusedReloadIsARestart);
    run("an exit is started again", AnExitIsStartedAgain);
    run("an unreachable server is retried", AnUnreachableServerIsRetried);
    run("a lost connection", ALostConnection);
    run("permissions come before everything", PermissionsComeBeforeEverything);
    run("through a node", ThroughANode);
    run("a frpc that will not do", AFrpcThatWillNotDo);
    run("the environment has no proxy", TheEnvironmentHasNoProxy);
    run("visitors only", VisitorsOnly);
    run("the password goes to frpc only", ThePasswordGoesToFrpcOnly);
    run("a launcher in front of frpc", ALauncherInFrontOfFrpc);
    run("no admin interface", NoAdminInterface);
    run("flapping is not a spam source", FlappingIsNotASpamSource);
    run("run directories go with their tunnel", RunDirectoriesGoWithTheirTunnel);
    return pf_test::TestExitCode();
}
