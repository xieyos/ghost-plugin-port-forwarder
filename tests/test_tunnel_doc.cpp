// Unit: tunnels.json as one document (src/tunnel_doc.h): both sections, the one listen table
// and the secret refs.

#include "test_support.h"
#include "tunnel_doc.h"

#include <cstdio>
#include <string>
#include <vector>

using namespace pf;

namespace {

SshTunnel Ssh(int port) {
    SshTunnel t;
    t.id = "s_0123456789abcdef";
    t.name = "office";
    t.serverHost = "ssh.example.com";
    t.user = "me";
    t.authKind = SshAuthKind::Key;
    t.secretRef = "k_0000000000000001";
    t.passphraseRef = "k_0000000000000002";
    SshForward f;
    f.id = "f_0000000000000001";
    f.addr = "127.0.0.1";
    f.port = port;
    f.targetHost = "intranet.example";
    f.targetPort = 80;
    t.forwards = {f};
    return t;
}

FrpVisitor Visitor(const char* name, int port) {
    FrpVisitor v;
    v.name = name;
    v.serverName = "db";
    v.secretRef = "k_0000000000000005";
    v.listenAddr = "127.0.0.1";
    v.listenPort = port;
    return v;
}

FrpTunnel Frp(const char* id, int port) {
    FrpTunnel t;
    t.id = id;
    t.name = "home";
    t.frpcPath = "C:\\frpc.exe";
    t.serverHost = "frps.example.com";
    t.tokenRef = "k_0000000000000003";
    FrpProxy p;
    p.name = "ssh";
    p.type = FrpProxyType::Stcp;
    p.localHost = "127.0.0.1";
    p.localPort = 22;
    p.secretRef = "k_0000000000000004";
    t.proxies = {p};
    t.visitors = {Visitor("v", port)};
    return t;
}

const char kP1[] = "p_0000000000000001";
const char kP2[] = "p_0000000000000002";

void DocumentRows() {
    TunnelSet out;
    out.ssh = {Ssh(1)};
    CHECK_EQ(ParseTunnelDocument(json{{"v", 1}}, &out), std::string());
    CHECK_MSG(out.ssh.empty() && out.frp.empty(), "no section = none");
    const TunnelSet both{{Ssh(8080)}, {Frp(kP1, 9001)}};
    const json doc = TunnelDocumentToJson(both);
    CHECK_EQ(ParseTunnelDocument(doc, &out), std::string());
    CHECK(out.ssh == both.ssh && out.frp == both.frp);
    json onlyFrp = doc;
    onlyFrp.erase("ssh");
    CHECK_EQ(ParseTunnelDocument(onlyFrp, &out), std::string());
    CHECK(out.ssh.empty() && out.frp == both.frp);
    json onlySsh = doc;
    onlySsh.erase("frp");
    CHECK_EQ(ParseTunnelDocument(onlySsh, &out), std::string());
    CHECK(out.ssh == both.ssh && out.frp.empty());
    json bad = doc;
    bad["frp"] = json::object();
    CHECK_EQ(ParseTunnelDocument(bad, &out), std::string(rule_err::kBadDocument));
    bad = doc;
    bad["frp"][0]["proxies"][0]["local"]["host"] = "8.8.8.8";
    CHECK_EQ(ParseTunnelDocument(bad, &out), std::string(ssh_cfg_err::kTargetNotLocal));
    bad = doc;
    bad["frp"] = json::array();
    for (size_t i = 0; i <= kMaxFrpTunnels; ++i) bad["frp"].push_back(doc["frp"][0]);
    CHECK_EQ(ParseTunnelDocument(bad, &out), std::string(frp_cfg_err::kTooManyFrp));
    bad = TunnelDocumentToJson({{Ssh(9001)}, {Frp(kP1, 9001)}});
    CHECK_EQ(ParseTunnelDocument(bad, &out), std::string(rule_err::kListenConflict));
    CHECK_MSG(out.ssh == both.ssh, "out is untouched on failure");
}

void OneListenTable() {
    std::string who;
    CHECK_EQ(ValidateTunnelSet({{Ssh(8080)}, {Frp(kP1, 9001), Frp(kP2, 9002)}}), std::string());
    CHECK_EQ(ValidateTunnelSet({{Ssh(9001)}, {Frp(kP1, 9001)}}, &who), std::string(rule_err::kListenConflict));
    CHECK_EQ(who, std::string(kP1));
    CHECK_EQ(ValidateTunnelSet({{}, {Frp(kP1, 9001), Frp(kP2, 9001)}}, &who), std::string(rule_err::kListenConflict));
    CHECK_EQ(who, std::string(kP2));
    FrpTunnel twice = Frp(kP1, 9001);
    twice.visitors.push_back(Visitor("w", 9001));
    CHECK_EQ(ValidateTunnelSet({{}, {twice}}), std::string(rule_err::kListenConflict));
    // A disabled tunnel listens nowhere.
    SshTunnel sshOff = Ssh(9001);
    sshOff.enabled = false;
    FrpTunnel frpOff = Frp(kP2, 9001);
    frpOff.enabled = false;
    CHECK_EQ(ValidateTunnelSet({{sshOff}, {Frp(kP1, 9001), frpOff}}), std::string());
    // 0.0.0.0 binds every interface.
    FrpTunnel any = Frp(kP1, 9001);
    any.visitors[0].listenAddr = "0.0.0.0";
    CHECK_EQ(ValidateTunnelSet({{Ssh(9001)}, {any}}), std::string(rule_err::kListenConflict));
    // The sections' own checks are asked.
    CHECK_EQ(ValidateTunnelSet({{Ssh(1), Ssh(2)}, {}}), std::string(rule_err::kDuplicateId));
    CHECK_EQ(ValidateTunnelSet({{}, {Frp(kP1, 1), Frp(kP1, 2)}}), std::string(rule_err::kDuplicateId));
}

void AgainstTheRules() {
    Rule r;
    r.id = "r_0123456789abcdef";
    r.name = "web";
    r.listenAddr = "127.0.0.1";
    r.listenPort = 9001;
    r.remoteHost = "example.com";
    r.remotePort = 80;
    const TunnelSet set{{}, {Frp(kP1, 9001)}};
    std::string who;
    CHECK_EQ(ValidateListenAcross({r}, set, &who), std::string(rule_err::kListenConflict));
    CHECK_EQ(who, std::string(kP1));
    Rule udp = r;
    udp.proto = Proto::Udp;
    CHECK_EQ(ValidateListenAcross({udp}, set), std::string());
    Rule off = r;
    off.enabled = false;
    CHECK_EQ(ValidateListenAcross({off}, set), std::string());
    TunnelSet setOff = set;
    setOff.frp[0].enabled = false;
    CHECK_EQ(ValidateListenAcross({r}, setOff), std::string());
}

void Refs() {
    const std::set<std::string> want = {"k_0000000000000001", "k_0000000000000002", "k_0000000000000003",
                                        "k_0000000000000004", "k_0000000000000005"};
    CHECK(SecretRefsOf({{Ssh(1)}, {Frp(kP1, 2)}}) == want);
    FrpTunnel noToken = Frp(kP1, 2);
    noToken.tokenRef.clear();
    CHECK_MSG(SecretRefsOf({{}, {noToken}}).count("") == 0, "no empty ref");
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        fn();
    };
    run("document rows", DocumentRows);
    run("one listen table", OneListenTable);
    run("against the rules", AgainstTheRules);
    run("secret refs", Refs);
    return pf_test::TestExitCode();
}
