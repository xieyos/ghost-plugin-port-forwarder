// Unit: frpc's configuration, environment and answers (src/frpc_config.h).

#include "frpc_config.h"
#include "test_support.h"

#include <cstdio>
#include <functional>
#include <string>
#include <vector>

using namespace pf;

namespace {

const char kTokenRef[] = "k_0000000000000001";
const char kKeyRef[] = "k_0000000000000002";
const char kVisitorRef[] = "k_0000000000000003";

FrpProxy Proxy(const char* name, FrpProxyType type, int localPort) {
    FrpProxy p;
    p.name = name;
    p.type = type;
    p.localHost = "127.0.0.1";
    p.localPort = localPort;
    return p;
}

FrpTunnel Full() {
    FrpTunnel t;
    t.id = "p_0123456789abcdef";
    t.name = "home";
    t.frpcPath = "C:\\frpc.exe";
    t.serverHost = "frps.example.com";
    t.serverPort = 7000;
    t.tokenRef = kTokenRef;
    FrpProxy tcp = Proxy("ssh", FrpProxyType::Tcp, 22);
    tcp.remotePort = 6000;
    FrpProxy udp = Proxy("dns", FrpProxyType::Udp, 53);
    udp.remotePort = 6001;
    udp.localHost = "::1";
    FrpProxy http = Proxy("web", FrpProxyType::Http, 80);
    http.customDomains = {"a.example.com", "*.b.example.com"};
    http.subdomain = "www";
    FrpProxy https = Proxy("webs", FrpProxyType::Https, 443);
    https.subdomain = "sec";
    FrpProxy stcp = Proxy("db", FrpProxyType::Stcp, 5432);
    stcp.secretRef = kKeyRef;
    FrpProxy xtcp = Proxy("p2p", FrpProxyType::Xtcp, 3389);
    xtcp.secretRef = kKeyRef;
    t.proxies = {tcp, udp, http, https, stcp, xtcp};
    FrpVisitor v;
    v.name = "db_v";
    v.serverName = "other.db";
    v.secretRef = kVisitorRef;
    v.listenAddr = "127.0.0.1";
    v.listenPort = 9001;
    t.visitors = {v};
    return t;
}

void TheExactFile() {
    CHECK_EQ(ValidateStoredFrpTunnel(Full()), std::string());
    const std::string want =
        "serverAddr = \"127.0.0.1\"\n"
        "serverPort = 50001\n"
        "loginFailExit = true\n"
        "auth.token = {{ printf \"%q\" .Envs.PF_FRP_TOKEN }}\n"
        "transport.tls.enable = true\n"
        "webServer.addr = \"127.0.0.1\"\n"
        "webServer.port = 50002\n"
        "webServer.user = {{ printf \"%q\" .Envs.PF_FRP_ADMIN_USER }}\n"
        "webServer.password = {{ printf \"%q\" .Envs.PF_FRP_ADMIN_PASS }}\n"
        "log.to = \"./frpc.log\"\n"
        "log.level = \"warn\"\n"
        "log.maxDays = 1\n"
        "\n[[proxies]]\nname = \"ssh\"\ntype = \"tcp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = 22\nremotePort = 6000\n"
        "\n[[proxies]]\nname = \"dns\"\ntype = \"udp\"\nlocalIP = \"::1\"\nlocalPort = 53\nremotePort = 6001\n"
        "\n[[proxies]]\nname = \"web\"\ntype = \"http\"\nlocalIP = \"127.0.0.1\"\nlocalPort = 80\n"
        "customDomains = [\"a.example.com\", \"*.b.example.com\"]\nsubdomain = \"www\"\n"
        "\n[[proxies]]\nname = \"webs\"\ntype = \"https\"\nlocalIP = \"127.0.0.1\"\nlocalPort = 443\nsubdomain = \"sec\"\n"
        "\n[[proxies]]\nname = \"db\"\ntype = \"stcp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = 5432\n"
        "secretKey = {{ printf \"%q\" .Envs.PF_FRP_S_0000000000000002 }}\n"
        "\n[[proxies]]\nname = \"p2p\"\ntype = \"xtcp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = 3389\n"
        "secretKey = {{ printf \"%q\" .Envs.PF_FRP_S_0000000000000002 }}\n"
        "\n[[visitors]]\nname = \"db_v\"\ntype = \"stcp\"\nserverName = \"other.db\"\n"
        "secretKey = {{ printf \"%q\" .Envs.PF_FRP_S_0000000000000003 }}\n"
        "bindAddr = \"127.0.0.1\"\nbindPort = 9001\n";
    const std::string got = FrpcToml(Full(), 50001, 50002);
    CHECK_EQ(got, want);
    CHECK_MSG(got.find("example.com:") == std::string::npos && got.find("frps.") == std::string::npos,
              "the real server is nowhere in it");
    FrpTunnel plain = Full();
    plain.tokenRef.clear();
    plain.tls = false;
    const std::string p = FrpcToml(plain, 1, 2);
    CHECK_MSG(p.find("auth.token") == std::string::npos, "no token, no auth.token");
    CHECK(p.find("transport.tls.enable = false\n") != std::string::npos);
}

void EnvNames() {
    CHECK_EQ(FrpcSecretEnvName(kKeyRef), std::string("PF_FRP_S_0000000000000002"));
    CHECK_EQ(FrpcSecretEnvName("k_x"), std::string());
}

std::vector<std::wstring> Entries(const std::vector<wchar_t>& block) {
    std::vector<std::wstring> out;
    size_t i = 0;
    while (i < block.size() && block[i] != L'\0') {
        out.push_back(std::wstring(&block[i]));
        i += out.back().size() + 1;
    }
    CHECK_MSG(i + 1 == block.size() && block[i] == L'\0', "the block ends in an empty string");
    return out;
}

void Environment() {
    const std::vector<std::wstring> base = {
        L"=C:=C:\\work",      L"Path=C:\\Windows",   L"HTTP_PROXY=http://1.2.3.4:1", L"http_proxy=x", L"Https_Proxy=x",
        L"ALL_PROXY=x",       L"no_proxy=x",         L"GHOST_PLUGIN_ID=x",           L"ghost_lang=x", L"PF_FRP_TOKEN=stale",
        L"HTTP_PROXY_X=kept", L"APPDATA=C:\\\x6570"};
    const std::vector<std::wstring> got =
        Entries(FrpcEnvironment(base, {{L"PF_FRP_TOKEN", L"a=b"}, {L"PF_FRP_ADMIN_USER", L"u"}}));
    const std::vector<std::wstring> want = {L"=C:=C:\\work",         L"APPDATA=C:\\\x6570", L"HTTP_PROXY_X=kept",
                                            L"Path=C:\\Windows",     L"PF_FRP_ADMIN_USER=u", L"PF_FRP_TOKEN=a=b"};
    CHECK(got == want);
    const std::vector<wchar_t> none = FrpcEnvironment({}, {});
    CHECK_MSG(none.size() == 2 && none[0] == 0 && none[1] == 0, "an empty block is two NULs");
}

void Versions() {
    struct Row {
        const char* text;
        bool parses, ok;
    };
    for (const Row& r : {Row{"0.72.0\n", true, true}, Row{"v0.72.1", true, true}, Row{"0.73.0-rc1", true, true},
                         Row{"1.0.0", true, true}, Row{"0.71.9", true, false}, Row{"0.9.0", true, false},
                         Row{"0.72", false, false}, Row{"", false, false}, Row{"frpc version 0.72.0", false, false},
                         Row{"0..0", false, false}, Row{"9999999.0.0", false, false}}) {
        int v[3] = {0, 0, 0};
        const bool parsed = ParseFrpcVersion(r.text, v);
        CHECK_MSG(parsed == r.parses, r.text);
        if (parsed) CHECK_MSG(FrpcVersionOk(v) == r.ok, r.text);
    }
}

void Status() {
    std::vector<FrpProxyState> s;
    CHECK(ParseFrpcStatus("{}", &s) && s.empty());
    CHECK(ParseFrpcStatus("null", &s) && s.empty());
    CHECK(!ParseFrpcStatus("", &s));
    CHECK(!ParseFrpcStatus("[]", &s));
    CHECK(ParseFrpcStatus(
        "{\"tcp\":[{\"name\":\"a\",\"type\":\"tcp\",\"status\":\"running\",\"err\":\"\",\"local_addr\":\"127.0.0.1:22\"},"
        "{\"name\":\"b\",\"status\":\"start error\",\"err\":\"port already used\"},{\"name\":7,\"status\":\"x\"},1],"
        "\"udp\":[{\"name\":\"c\",\"status\":\"new\",\"err\":3}],\"odd\":5}",
        &s));
    CHECK(s.size() == 3);
    if (s.size() == 3) {
        CHECK(s[0].name == "a" && s[0].status == "running" && s[0].err.empty());
        CHECK(s[1].name == "b" && s[1].status == "start error" && s[1].err == "port already used");
        CHECK(s[2].name == "c" && s[2].status == "new" && s[2].err.empty());
    }
}

// The lines a real frpc 0.72.0 wrote when frps refused its token.
void LogTail() {
    CHECK_EQ(ClassifyFrpcLog("2026-11-26 07:44:35.895 [I] [client/service.go:369] try to connect to server...\n"
                             "2026-11-26 07:44:35.919 [W] [client/service.go:380] connect to server error: token in "
                             "login doesn't match token from configuration\n"),
             std::string(frp_run_err::kLoginFailed));
    CHECK_EQ(ClassifyFrpcLog("2026-11-26 07:44:35.919 [W] [client/service.go:380] connect to server error: EOF\n"),
             std::string());
    CHECK_EQ(ClassifyFrpcLog(""), std::string());
}

void Reload() {
    const FrpTunnel run = Full();
    const std::set<std::string> env = FrpSecretRefs(run);
    CHECK_EQ(env.size(), static_cast<size_t>(3));
    const auto can = [&](const std::function<void(FrpTunnel&)>& change) {
        FrpTunnel next = run;
        change(next);
        return CanReloadFrpc(run, next, env);
    };
    CHECK(can([](FrpTunnel&) {}));
    CHECK(can([](FrpTunnel& t) { t.name = "other"; }));
    CHECK(can([](FrpTunnel& t) { t.proxies[0].remotePort = 6100; }));
    CHECK(can([](FrpTunnel& t) { t.proxies.pop_back(); }));
    CHECK(can([](FrpTunnel& t) { t.visitors.clear(); }));
    CHECK_MSG(!can([](FrpTunnel& t) { t.proxies[4].secretRef = "k_00000000000000ff"; }), "a secret the process never got");
    CHECK_MSG(!can([](FrpTunnel& t) { t.visitors[0].secretRef = "k_00000000000000ff"; }), "a visitor's, too");
    CHECK(!can([](FrpTunnel& t) { t.enabled = false; }));
    CHECK(!can([](FrpTunnel& t) { t.frpcPath = "D:\\frpc.exe"; }));
    CHECK(!can([](FrpTunnel& t) { t.serverHost = "other.example.com"; }));
    CHECK(!can([](FrpTunnel& t) { t.serverPort = 7001; }));
    CHECK(!can([](FrpTunnel& t) { t.tokenRef = kKeyRef; }));
    CHECK(!can([](FrpTunnel& t) { t.tls = false; }));
    CHECK(!can([](FrpTunnel& t) { t.egress = EgressKind::Active; }));
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        fn();
    };
    run("the exact file", TheExactFile);
    run("environment names", EnvNames);
    run("environment", Environment);
    run("versions", Versions);
    run("status", Status);
    run("log tail", LogTail);
    run("reload", Reload);
    return pf_test::TestExitCode();
}
