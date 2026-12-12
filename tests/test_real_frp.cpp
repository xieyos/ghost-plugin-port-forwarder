// Integration, by hand: FrpManager with a real frpc.exe and a real frps.exe on loopback. The
// other FRP tests use a stand-in (fake_frpc_main.cpp); this one says that what it imitates is
// true: the template in frpc.toml, the admin interface's answers, the log line of a refused
// login, reload, frpc's own reconnect.
//
// Never downloads anything and never runs in CI. Unpack frp_<version>_windows_amd64.zip from
// https://github.com/fatedier/frp/releases, configure with -DPF_REAL_FRP_DIR=<that directory>.
//
// argv[1] = the directory with frpc.exe and frps.exe.

#include "echo_servers.h"
#include "frp_manager.h"
#include "frpc_config.h"
#include "frpc_process.h"
#include "port_reserve.h"
#include "ssh_manager.h"
#include "tcp_client.h"
#include "test_support.h"
#include "util_str.h"

#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

using namespace pf;

namespace {

std::wstring g_dir;
const char kToken[] = "tok\"en\\with%d\xE5\xAF\x86-5c1e";
const char kKey[] = "key'\"\\-9d2f";
const char kA[] = "p_0000000000000001";
const char kB[] = "p_0000000000000002";

int FreePort() {
    const int port = pf_test::ReservePort();
    pf_test::ReleasePort(port);
    return port;
}

std::string TomlString(const std::string& s) {
    std::string out = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') out += '\\';
        out += c;
    }
    return out + "\"";
}

std::vector<wchar_t> Environment() {
    std::vector<std::wstring> own;
    wchar_t* block = GetEnvironmentStringsW();
    for (const wchar_t* p = block; p && *p; p += wcslen(p) + 1) own.push_back(p);
    FreeEnvironmentStringsW(block);
    return FrpcEnvironment(own, {});
}

struct Frps {
    pf_test::ScopedTempDir dir;
    int port = FreePort();
    JobProcess p;
    bool Start() {
        {
            std::ofstream f(std::filesystem::path(dir.path() + L"\\frps.toml"), std::ios::binary);
            f << "bindAddr = \"127.0.0.1\"\nproxyBindAddr = \"127.0.0.1\"\nbindPort = " << port
              << "\nauth.token = " << TomlString(kToken) << "\n";
        }
        DWORD e = 0;
        if (!p.Start(g_dir + L"\\frps.exe", L"-c frps.toml", dir.path(), Environment(), nullptr, &e).empty()) return false;
        return p.Resume() && pf_test::WaitUntil([&] { return ListenerPid("127.0.0.1", port) == p.pid(); }, 10000);
    }
};

struct Rig {
    pf_test::ScopedTempDir dir;
    std::shared_ptr<SecretStore> secrets = std::make_shared<SecretStore>(dir.path());
    std::unique_ptr<FrpManager> m;
    Rig() {
        FrpManagerOptions o;
        o.dataDir = dir.path();
        o.secrets = secrets;
        o.pollMs = 500;
        o.log = [](LogLevel, const std::string& t, const LogFields&) { std::printf("   log: %s\n", t.c_str()); };
        m = std::make_unique<FrpManager>(o);
    }
    std::string Secret(const std::string& v) {
        std::string code;
        return secrets->Put(v, &code);
    }
    FrpTunnel Tunnel(const char* id, int serverPort, const std::string& token = kToken) {
        FrpTunnel t;
        t.id = id;
        t.name = id;
        t.frpcPath = WideToUtf8(g_dir) + "\\frpc.exe";
        t.serverHost = "127.0.0.1";
        t.serverPort = serverPort;
        t.tokenRef = Secret(token);
        return t;
    }
    FrpTunnelStatus Status(const char* id) {
        for (const auto& s : m->Snapshot()) {
            if (s.id == id) return s;
        }
        return FrpTunnelStatus();
    }
    bool Connected(const char* id) { return Status(id).status == ssh_status::kConnected; }
    std::string Describe(const char* id) {
        const FrpTunnelStatus s = Status(id);
        std::string d = s.status + " / " + s.detail + " / " + s.note;
        for (const auto& p : s.proxies) d += "; " + p.name + ": " + p.status + " " + p.detail;
        for (const auto& v : s.visitors) d += "; " + v.name + ": " + v.status;
        return d;
    }
    std::string FilesWith(const std::string& needle) {
        std::string found;
        for (const auto& e : std::filesystem::recursive_directory_iterator(dir.path())) {
            if (!e.is_regular_file()) continue;
            std::ifstream f(e.path(), std::ios::binary);
            const std::string bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
            if (bytes.find(needle) != std::string::npos) found += WideToUtf8(e.path().filename().wstring()) + " ";
        }
        return found;
    }
};

FrpProxy Tcp(const char* name, int localPort, int remotePort) {
    FrpProxy p;
    p.name = name;
    p.localHost = "127.0.0.1";
    p.localPort = localPort;
    p.remotePort = remotePort;
    return p;
}

bool Trip(int port) {
    UniqueSocket c = pf_test::Connect(port);
    return c && pf_test::RoundTrip(c.get(), "through frp");
}

void ProxiesReloadAndReconnect() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    auto frps = std::make_unique<Frps>();
    const int serverPort = frps->port;
    CHECK(frps->Start());
    Rig rig;
    FrpTunnel t = rig.Tunnel(kA, serverPort);
    const int r1 = FreePort(), r2 = FreePort();
    t.proxies = {Tcp("one", echo.port(), r1)};
    rig.m->Apply({t});
    CHECK_UNTIL(rig.Connected(kA) && rig.Status(kA).proxies.at(0).status == "running", 15000, rig.Describe(kA).c_str());
    CHECK(Trip(r1));
    CHECK_MSG(rig.FilesWith(kToken).empty(), "the token is in no file");
    UniqueSocket held = pf_test::Connect(r1);
    CHECK(pf_test::RoundTrip(held.get(), "before"));
    t.proxies.push_back(Tcp("two", echo.port(), r2));
    t.proxies.push_back(Tcp("taken", echo.port(), serverPort));
    rig.m->Apply({t});
    CHECK_UNTIL(rig.Status(kA).proxies.at(1).status == "running", 15000, rig.Describe(kA).c_str());
    CHECK(Trip(r2));
    CHECK_UNTIL(!rig.Status(kA).proxies.at(2).detail.empty(), 15000, "the port that is taken says so");
    std::printf("   %s\n", rig.Describe(kA).c_str());
    CHECK_MSG(pf_test::RoundTrip(held.get(), "after"), "the reload left the first proxy's connection alone");
    // frps goes and comes back on its port: frpc reconnects on its own.
    frps->p.Kill();
    CHECK_UNTIL(!rig.Connected(kA), 15000, rig.Describe(kA).c_str());
    CHECK(frps->Start());
    CHECK_UNTIL(rig.Connected(kA) && Trip(r1), 60000, rig.Describe(kA).c_str());
}

void StcpAndItsVisitor() {
    pf_test::TcpEchoServer echo;
    CHECK(echo.Start());
    Frps frps;
    CHECK(frps.Start());
    Rig rig;
    FrpTunnel a = rig.Tunnel(kA, frps.port);
    FrpProxy p = Tcp("secret", echo.port(), 0);
    p.type = FrpProxyType::Stcp;
    p.secretRef = rig.Secret(kKey);
    a.proxies = {p};
    FrpTunnel b = rig.Tunnel(kB, frps.port);
    FrpVisitor v;
    v.name = "visitor";
    v.serverName = "secret";
    v.secretRef = rig.Secret(kKey);
    v.listenAddr = "127.0.0.1";
    v.listenPort = FreePort();
    b.visitors = {v};
    rig.m->Apply({a, b});
    CHECK_UNTIL(rig.Connected(kA), 15000, rig.Describe(kA).c_str());
    CHECK_UNTIL(rig.Connected(kB) && rig.Status(kB).visitors.at(0).status == rule_status::kListening, 15000,
                rig.Describe(kB).c_str());
    CHECK_UNTIL(Trip(v.listenPort), 10000, "through both frpc");
    CHECK_MSG(rig.FilesWith(kKey).empty(), "the key is in no file");
}

void AWrongToken() {
    Frps frps;
    CHECK(frps.Start());
    Rig rig;
    FrpTunnel t = rig.Tunnel(kA, frps.port, "wrong");
    t.proxies = {Tcp("one", 1, FreePort())};
    rig.m->Apply({t});
    CHECK_UNTIL(rig.Status(kA).status == frp_run_err::kLoginFailed, 20000, rig.Describe(kA).c_str());
}

void NoServer() {
    Rig rig;
    FrpTunnel t = rig.Tunnel(kA, FreePort());
    t.proxies = {Tcp("one", 1, FreePort())};
    rig.m->Apply({t});
    CHECK_UNTIL(rig.Status(kA).detail == frp_run_err::kUnreachable, 30000, rig.Describe(kA).c_str());
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    setvbuf(stdout, nullptr, _IONBF, 0);
    CHECK_MSG(argc == 2, "usage: test_real_frp <directory of frpc.exe and frps.exe>");
    if (argc != 2) return pf_test::TestExitCode();
    g_dir = std::filesystem::path(argv[1]).make_preferred().wstring();
    pf_test::WinsockScope ws;
    CHECK(ws.ok());
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        try {
            fn();
        } catch (const std::exception& e) {
            CHECK_MSG(false, e.what());
        }
    };
    run("proxies, reload and reconnect", ProxiesReloadAndReconnect);
    run("stcp and its visitor", StcpAndItsVisitor);
    run("a wrong token", AWrongToken);
    run("no server", NoServer);
    return pf_test::TestExitCode();
}
