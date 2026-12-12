// Unit: the FRP tunnel model (src/frp_tunnels.h). Every rejected row is Good() with exactly one
// change, so each check is shown to exist on its own.

#include "frp_tunnels.h"
#include "ssh_tunnels.h"
#include "test_support.h"

#include <cstdio>
#include <functional>
#include <string>
#include <vector>

using namespace pf;

namespace {

const char kRef[] = "k_0123456789abcdef";

FrpProxy Proxy(const char* name, FrpProxyType type) {
    FrpProxy p;
    p.name = name;
    p.type = type;
    p.localHost = "127.0.0.1";
    p.localPort = 22;
    return p;
}

// One proxy of every type but xtcp, one visitor, through a node.
FrpTunnel Good() {
    FrpTunnel t;
    t.id = "p_0123456789abcdef";
    t.name = "home";
    t.frpcPath = "C:\\Tools\\frp 0.72\\frpc.exe";
    t.serverHost = "frps.example.com";
    t.tokenRef = kRef;
    t.egress = EgressKind::Node;
    t.nodeId = "n1";
    FrpProxy tcp = Proxy("ssh", FrpProxyType::Tcp);
    tcp.remotePort = 6000;
    FrpProxy udp = Proxy("dns", FrpProxyType::Udp);
    udp.remotePort = 6001;
    FrpProxy http = Proxy("web", FrpProxyType::Http);
    http.customDomains = {"www.example.com", "*.dev.example.com"};
    FrpProxy https = Proxy("webs", FrpProxyType::Https);
    https.subdomain = "www";
    FrpProxy stcp = Proxy("db", FrpProxyType::Stcp);
    stcp.localHost = "192.168.1.20";
    stcp.secretRef = kRef;
    t.proxies = {tcp, udp, http, https, stcp};
    FrpVisitor v;
    v.name = "db_v";
    v.serverName = "other.db";
    v.secretRef = kRef;
    v.listenAddr = "127.0.0.1";
    v.listenPort = 9001;
    t.visitors = {v};
    return t;
}

struct Row {
    const char* what;
    std::function<void(FrpTunnel&)> change;
    const char* code;
};

void OneFaultRows() {
    CHECK_EQ(ValidateStoredFrpTunnel(Good()), std::string());
    const std::vector<Row> rows = {
        {"id", [](FrpTunnel& t) { t.id = "s_0123456789abcdef"; }, ssh_cfg_err::kBadTunnelId},
        {"name", [](FrpTunnel& t) { t.name = ""; }, rule_err::kBadName},
        {"path", [](FrpTunnel& t) { t.frpcPath = "frpc.exe"; }, frp_cfg_err::kBadFrpcPath},
        {"server", [](FrpTunnel& t) { t.serverHost = "127.1"; }, ssh_cfg_err::kBadServer},
        {"server port", [](FrpTunnel& t) { t.serverPort = 65536; }, ssh_cfg_err::kBadServerPort},
        {"token ref", [](FrpTunnel& t) { t.tokenRef = "k_1"; }, frp_cfg_err::kBadTokenRef},
        {"node id", [](FrpTunnel& t) { t.nodeId = ""; }, rule_err::kBadNodeId},
        {"node id on active", [](FrpTunnel& t) { t.egress = EgressKind::Active; }, rule_err::kBadNodeId},
        {"proxies", [](FrpTunnel& t) { t.proxies.assign(kMaxFrpProxies + 1, Proxy("x", FrpProxyType::Tcp)); },
         frp_cfg_err::kBadProxies},
        {"visitors", [](FrpTunnel& t) { t.visitors.assign(kMaxFrpVisitors + 1, FrpVisitor()); },
         frp_cfg_err::kBadVisitors},
        {"proxy name", [](FrpTunnel& t) { t.proxies[0].name = "a\"b"; }, frp_cfg_err::kBadProxyName},
        {"proxy name template", [](FrpTunnel& t) { t.proxies[0].name = "{{x}}"; }, frp_cfg_err::kBadProxyName},
        {"proxy name twice", [](FrpTunnel& t) { t.proxies[1].name = "ssh"; }, frp_cfg_err::kDuplicateProxyName},
        {"visitor named like a proxy", [](FrpTunnel& t) { t.visitors[0].name = "ssh"; },
         frp_cfg_err::kDuplicateProxyName},
        {"local name", [](FrpTunnel& t) { t.proxies[0].localHost = "nas.local"; }, ssh_cfg_err::kTargetNotIp},
        {"local public", [](FrpTunnel& t) { t.proxies[0].localHost = "1.1.1.1"; }, ssh_cfg_err::kTargetNotLocal},
        {"local port", [](FrpTunnel& t) { t.proxies[0].localPort = 0; }, rule_err::kBadRemotePort},
        {"remote port", [](FrpTunnel& t) { t.proxies[0].remotePort = 0; }, rule_err::kBadRemotePort},
        {"remote port on http", [](FrpTunnel& t) { t.proxies[2].remotePort = 80; }, rule_err::kBadRemotePort},
        {"http without a domain", [](FrpTunnel& t) { t.proxies[2].customDomains.clear(); }, frp_cfg_err::kBadDomains},
        {"domain", [](FrpTunnel& t) { t.proxies[2].customDomains[0] = "a b"; }, frp_cfg_err::kBadDomains},
        {"wildcard inside", [](FrpTunnel& t) { t.proxies[2].customDomains[0] = "a.*.com"; }, frp_cfg_err::kBadDomains},
        {"too many domains", [](FrpTunnel& t) { t.proxies[2].customDomains.assign(kMaxFrpDomains + 1, "a.com"); },
         frp_cfg_err::kBadDomains},
        {"subdomain", [](FrpTunnel& t) { t.proxies[3].subdomain = "a.b"; }, frp_cfg_err::kBadDomains},
        {"domain on tcp", [](FrpTunnel& t) { t.proxies[0].subdomain = "www"; }, frp_cfg_err::kBadDomains},
        {"stcp secret", [](FrpTunnel& t) { t.proxies[4].secretRef = ""; }, frp_cfg_err::kBadProxySecret},
        {"secret on tcp", [](FrpTunnel& t) { t.proxies[0].secretRef = kRef; }, frp_cfg_err::kBadProxySecret},
        {"xtcp proxy through a node", [](FrpTunnel& t) { t.proxies[4].type = FrpProxyType::Xtcp; },
         frp_cfg_err::kXtcpNeedsDirect},
        {"visitor type", [](FrpTunnel& t) { t.visitors[0].type = FrpProxyType::Tcp; }, frp_cfg_err::kBadProxyType},
        {"visitor server name", [](FrpTunnel& t) { t.visitors[0].serverName = "a b"; }, frp_cfg_err::kBadServerName},
        {"visitor secret", [](FrpTunnel& t) { t.visitors[0].secretRef = "x"; }, frp_cfg_err::kBadProxySecret},
        {"visitor addr", [](FrpTunnel& t) { t.visitors[0].listenAddr = "localhost"; }, rule_err::kBadListenAddr},
        {"visitor port", [](FrpTunnel& t) { t.visitors[0].listenPort = 0; }, rule_err::kBadListenPort},
        {"visitor on the LAN", [](FrpTunnel& t) { t.visitors[0].listenAddr = "0.0.0.0"; }, rule_err::kLanAckRequired},
        {"xtcp visitor through a node", [](FrpTunnel& t) { t.visitors[0].type = FrpProxyType::Xtcp; },
         frp_cfg_err::kXtcpNeedsDirect},
    };
    for (const Row& r : rows) {
        FrpTunnel t = Good();
        r.change(t);
        const std::string got = ValidateStoredFrpTunnel(t);
        CHECK_MSG(got == r.code, (std::string(r.what) + " -> " + got).c_str());
    }
}

void XtcpIsDirectOnly() {
    FrpTunnel t = Good();
    t.proxies[4].type = FrpProxyType::Xtcp;
    t.visitors[0].type = FrpProxyType::Xtcp;
    t.nodeId.clear();
    t.egress = EgressKind::Direct;
    CHECK_EQ(ValidateStoredFrpTunnel(t), std::string());
    t.egress = EgressKind::Active;
    CHECK_EQ(ValidateStoredFrpTunnel(t), std::string(frp_cfg_err::kXtcpNeedsDirect));
}

void Paths() {
    for (const char* ok : {"C:\\frpc.exe", "d:\\a b\\FRPC.EXE", "C:\\\xE5\xB7\xA5\xE5\x85\xB7\\frpc-0.72.exe"}) {
        CHECK_MSG(IsFrpcPath(ok), ok);
    }
    for (const char* bad :
         {"", "frpc.exe", "\\\\host\\share\\frpc.exe", "\\\\?\\C:\\frpc.exe", "C:frpc.exe", "C:/frp/frpc.exe",
          "C:\\a\\..\\frpc.exe", "C:\\a\\\\frpc.exe", "C:\\frpc.cmd", "C:\\frpc.exe ", "C:\\.exe",
          "C:\\a\\frpc.exe:s.exe", "C:\\a\"b\\frpc.exe", "C:\\a\nb\\frpc.exe", "C:\\\xC3\x28\\frpc.exe"}) {
        CHECK_MSG(!IsFrpcPath(bad), bad);
    }
    CHECK(!IsFrpcPath("C:\\" + std::string(kMaxFrpcPathBytes, 'a') + ".exe"));
}

void Secrets() {
    CHECK(IsValidFrpSecret("a\"b\\c%d{{x}}\xE5\xAF\x86"));
    CHECK(IsValidFrpSecret(std::string(kMaxFrpSecretBytes, 'x')));
    CHECK(!IsValidFrpSecret(std::string(kMaxFrpSecretBytes + 1, 'x')));
    CHECK(!IsValidFrpSecret(""));
    CHECK(!IsValidFrpSecret("a\nb"));
    CHECK(!IsValidFrpSecret("a\x7F"));
    CHECK(!IsValidFrpSecret("\xC3\x28"));
}

void ParseRows() {
    FrpTunnel back;
    CHECK_EQ(ParseFrpTunnel(FrpTunnelToJson(Good()), &back), std::string());
    CHECK(back == Good());
    const json minimal = {{"name", "x"}, {"frpcPath", "C:\\frpc.exe"}, {"server", {{"host", "h.example"}}}};
    CHECK_EQ(ParseFrpTunnel(minimal, &back), std::string());
    CHECK(back.enabled && back.serverPort == 7000 && back.tls && back.tokenRef.empty() &&
          back.egress == EgressKind::Direct && back.proxies.empty() && back.visitors.empty());
    struct JsonRow {
        const char* what;
        std::function<void(json&)> change;
        const char* code;
    };
    const std::vector<JsonRow> rows = {
        {"enabled", [](json& j) { j["enabled"] = 1; }, rule_err::kBadEnabled},
        {"path", [](json& j) { j.erase("frpcPath"); }, frp_cfg_err::kBadFrpcPath},
        {"server", [](json& j) { j["server"] = "h"; }, ssh_cfg_err::kBadServer},
        {"port", [](json& j) { j["server"]["port"] = 7000.0; }, ssh_cfg_err::kBadServerPort},
        {"token", [](json& j) { j["tokenRef"] = nullptr; }, frp_cfg_err::kBadTokenRef},
        {"tls", [](json& j) { j["tls"] = "yes"; }, frp_cfg_err::kBadTls},
        {"egress", [](json& j) { j["egress"] = json{{"kind", "proxy"}}; }, rule_err::kBadEgress},
        {"proxies", [](json& j) { j["proxies"] = json::object(); }, frp_cfg_err::kBadProxies},
        {"proxy", [](json& j) { j["proxies"][0] = 1; }, frp_cfg_err::kBadProxy},
        {"type", [](json& j) { j["proxies"][0]["type"] = "tcpmux"; }, frp_cfg_err::kBadProxyType},
        {"remote port", [](json& j) { j["proxies"][0].erase("remotePort"); }, rule_err::kBadRemotePort},
        {"domains", [](json& j) { j["proxies"][2]["customDomains"] = "a.com"; }, frp_cfg_err::kBadDomains},
        {"visitors", [](json& j) { j["visitors"] = 0; }, frp_cfg_err::kBadVisitors},
        {"visitor", [](json& j) { j["visitors"][0] = "v"; }, frp_cfg_err::kBadVisitor},
        {"server name", [](json& j) { j["visitors"][0].erase("serverName"); }, frp_cfg_err::kBadServerName},
        {"lanAck", [](json& j) { j["visitors"][0]["lanAck"] = 1; }, rule_err::kBadLanAck},
    };
    for (const JsonRow& r : rows) {
        json j = FrpTunnelToJson(Good());
        r.change(j);
        FrpTunnel untouched = Good();
        const std::string got = ParseFrpTunnel(j, &untouched);
        CHECK_MSG(got == r.code, (std::string(r.what) + " -> " + got).c_str());
        CHECK_MSG(untouched == Good(), r.what);
    }
}

void ChangeRows() {
    const std::vector<std::string> addrs = {"192.168.1.10"};
    FrpTunnel t = Good();
    t.visitors[0].listenAddr = "10.9.9.9";
    t.visitors[0].lanAck = true;
    CHECK_EQ(ValidateFrpTunnelChange(nullptr, t, addrs), std::string(rule_err::kListenAddrNotLocal));
    FrpTunnel next = t;
    next.name = "other";
    CHECK_EQ(ValidateFrpTunnelChange(&t, next, addrs), std::string());
    next.visitors[0].listenAddr = "10.9.9.8";
    CHECK_EQ(ValidateFrpTunnelChange(&t, next, addrs), std::string(rule_err::kListenAddrNotLocal));
    next.visitors[0].listenAddr = "192.168.1.10";
    CHECK_EQ(ValidateFrpTunnelChange(&t, next, addrs), std::string());
}

void SetRows() {
    std::vector<FrpTunnel> set;
    for (size_t i = 0; i < kMaxFrpTunnels; ++i) {
        FrpTunnel t = Good();
        t.id = NewFrpTunnelId();
        CHECK(IsFrpTunnelIdShaped(t.id));
        set.push_back(t);
    }
    CHECK_EQ(ValidateFrpSet(set), std::string());
    std::string who;
    const std::vector<FrpTunnel> dup = {set[0], set[1], set[0]};
    CHECK_EQ(ValidateFrpSet(dup, &who), std::string(rule_err::kDuplicateId));
    CHECK_EQ(who, set[0].id);
    set.push_back(Good());
    CHECK_EQ(ValidateFrpSet(set, &who), std::string(frp_cfg_err::kTooManyFrp));
    CHECK_EQ(who, Good().id);
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        fn();
    };
    run("one fault rows", OneFaultRows);
    run("xtcp is direct only", XtcpIsDirectOnly);
    run("paths", Paths);
    run("secrets", Secrets);
    run("parse rows", ParseRows);
    run("change rows", ChangeRows);
    run("set rows", SetRows);
    return pf_test::TestExitCode();
}
