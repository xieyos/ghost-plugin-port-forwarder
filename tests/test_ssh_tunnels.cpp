// Unit: the SSH tunnel model (src/ssh_tunnels.h). Every rejected row is Good() with exactly one
// change, so each check is shown to exist on its own -- a row with two faults proves only one.

#include "ssh_tunnels.h"
#include "test_support.h"
#include "tunnel_doc.h"

#include <cstdio>
#include <functional>
#include <string>
#include <vector>

using namespace pf;

namespace {

SshForward LocalFwd(const char* id, const char* addr, int port) {
    SshForward f;
    f.id = id;
    f.dir = SshForwardDir::Local;
    f.addr = addr;
    f.port = port;
    f.targetHost = "intranet.example";
    f.targetPort = 80;
    return f;
}

SshForward RemoteFwd(const char* id, const char* addr, int port, const char* target) {
    SshForward f;
    f.id = id;
    f.dir = SshForwardDir::Remote;
    f.addr = addr;
    f.port = port;
    f.targetHost = target;
    f.targetPort = 3000;
    return f;
}

SshTunnel Good() {
    SshTunnel t;
    t.id = "s_0123456789abcdef";
    t.name = "office";
    t.serverHost = "ssh.example.com";
    t.user = "me";
    t.authKind = SshAuthKind::Key;
    t.secretRef = "k_0123456789abcdef";
    t.passphraseRef = "k_fedcba9876543210";
    t.forwards = {LocalFwd("f_0000000000000001", "127.0.0.1", 8080),
                  RemoteFwd("f_0000000000000002", "127.0.0.1", 9000, "127.0.0.1")};
    return t;
}

void OneFaultRows() {
    CHECK_EQ(ValidateStoredSshTunnel(Good()), std::string());
    struct Row {
        const char* what;
        std::function<void(SshTunnel&)> change;
        const char* code;
    };
    const std::vector<Row> rows = {
        {"tunnel id", [](SshTunnel& t) { t.id = "s_0123456789ABCDEF"; }, ssh_cfg_err::kBadTunnelId},
        {"name", [](SshTunnel& t) { t.name = ""; }, rule_err::kBadName},
        {"server host", [](SshTunnel& t) { t.serverHost = "127.1"; }, ssh_cfg_err::kBadServer},
        {"server port", [](SshTunnel& t) { t.serverPort = 0; }, ssh_cfg_err::kBadServerPort},
        {"user empty", [](SshTunnel& t) { t.user = ""; }, ssh_cfg_err::kBadUser},
        {"user control", [](SshTunnel& t) { t.user = "a\nb"; }, ssh_cfg_err::kBadUser},
        {"user bad utf-8", [](SshTunnel& t) { t.user = "\xC3\x28"; }, ssh_cfg_err::kBadUser},
        {"user too long", [](SshTunnel& t) { t.user = std::string(256, 'a'); }, ssh_cfg_err::kBadUser},
        {"secret ref", [](SshTunnel& t) { t.secretRef = "../secrets/x"; }, ssh_cfg_err::kBadAuth},
        {"secret ref empty", [](SshTunnel& t) { t.secretRef = ""; }, ssh_cfg_err::kBadAuth},
        {"passphrase ref", [](SshTunnel& t) { t.passphraseRef = "k_xyz"; }, ssh_cfg_err::kBadAuth},
        {"passphrase on password", [](SshTunnel& t) { t.authKind = SshAuthKind::Password; }, ssh_cfg_err::kBadAuth},
        {"node id on direct", [](SshTunnel& t) { t.nodeId = "n1"; }, rule_err::kBadNodeId},
        {"node without id", [](SshTunnel& t) { t.egress = EgressKind::Node; }, rule_err::kBadNodeId},
        {"forward id", [](SshTunnel& t) { t.forwards[0].id = "f_1"; }, ssh_cfg_err::kBadForwardId},
        {"listen addr", [](SshTunnel& t) { t.forwards[0].addr = "127.0.0.01"; }, rule_err::kBadListenAddr},
        {"listen port", [](SshTunnel& t) { t.forwards[0].port = 65536; }, rule_err::kBadListenPort},
        {"lan ack", [](SshTunnel& t) { t.forwards[0].addr = "0.0.0.0"; }, rule_err::kLanAckRequired},
        {"-L target host", [](SshTunnel& t) { t.forwards[0].targetHost = "0x7f000001"; }, rule_err::kBadHost},
        {"-L target port", [](SshTunnel& t) { t.forwards[0].targetPort = 0; }, rule_err::kBadRemotePort},
        {"bind addr", [](SshTunnel& t) { t.forwards[1].addr = "localhost"; }, ssh_cfg_err::kBadBind},
        {"bind port", [](SshTunnel& t) { t.forwards[1].port = 0; }, ssh_cfg_err::kBadBind},
        {"-R target name", [](SshTunnel& t) { t.forwards[1].targetHost = "localhost"; }, ssh_cfg_err::kTargetNotIp},
        {"-R target public", [](SshTunnel& t) { t.forwards[1].targetHost = "8.8.8.8"; }, ssh_cfg_err::kTargetNotLocal},
        {"-R target port", [](SshTunnel& t) { t.forwards[1].targetPort = 70000; }, rule_err::kBadRemotePort},
        {"too many forwards",
         [](SshTunnel& t) {
             t.forwards.clear();
             char id[32];
             for (int i = 0; i < 17; ++i) {
                 std::snprintf(id, sizeof(id), "f_%016x", i + 1);
                 t.forwards.push_back(RemoteFwd(id, "127.0.0.1", 9000 + i, "127.0.0.1"));
             }
         },
         ssh_cfg_err::kBadForwards},
        {"two -R on one bind",
         [](SshTunnel& t) { t.forwards.push_back(RemoteFwd("f_0000000000000003", "127.0.0.1", 9000, "10.0.0.2")); },
         ssh_cfg_err::kRemoteConflict},
        {"-R on 0.0.0.0 covers 127.0.0.1",
         [](SshTunnel& t) { t.forwards.push_back(RemoteFwd("f_0000000000000003", "0.0.0.0", 9000, "10.0.0.2")); },
         ssh_cfg_err::kRemoteConflict},
    };
    for (const Row& r : rows) {
        SshTunnel t = Good();
        r.change(t);
        CHECK_MSG(ValidateStoredSshTunnel(t) == r.code, r.what);
    }
    SshTunnel ok = Good();
    ok.forwards.push_back(RemoteFwd("f_0000000000000003", "127.0.0.1", 9001, "192.168.1.5"));
    CHECK_MSG(ValidateStoredSshTunnel(ok).empty(), "-R on another port is fine");
}

void LocalTargets() {
    struct Row {
        const char* ip;
        bool local;
    };
    const Row rows[] = {
        {"127.0.0.1", true},       {"127.255.255.254", true}, {"10.1.2.3", true},     {"172.16.0.1", true},
        {"172.31.255.255", true},  {"172.32.0.1", false},     {"172.15.255.255", false}, {"192.168.0.1", true},
        {"192.169.0.1", false},    {"8.8.8.8", false},        {"100.64.0.1", false},  {"169.254.1.1", false},
        {"::1", true},             {"0:0:0:0:0:0:0:1", true}, {"fd00::1", true},      {"fc00::1", true},
        {"fe80::1", false},        {"2001:db8::1", false},    {"::ffff:10.0.0.1", false}, {"localhost", false},
        {"", false},
    };
    for (const Row& r : rows) CHECK_MSG(IsLocalTargetIp(r.ip) == r.local, r.ip);
}

void ParseAndRoundTrip() {
    const SshTunnel g = Good();
    SshTunnel back;
    CHECK_EQ(ParseSshTunnel(SshTunnelToJson(g), &back), std::string());
    CHECK_MSG(back == g, "round trip");

    json j = SshTunnelToJson(g);
    j["future"] = 1;
    CHECK_MSG(ParseSshTunnel(j, &back).empty(), "an unknown field is ignored");

    struct Row {
        const char* what;
        std::function<void(json&)> change;
        const char* code;
    };
    const std::vector<Row> rows = {
        {"not an object", [](json& x) { x = json::array(); }, ssh_cfg_err::kBadTunnel},
        {"id type", [](json& x) { x["id"] = 1; }, ssh_cfg_err::kBadTunnelId},
        {"enabled type", [](json& x) { x["enabled"] = "yes"; }, rule_err::kBadEnabled},
        {"server missing", [](json& x) { x.erase("server"); }, ssh_cfg_err::kBadServer},
        {"server port type", [](json& x) { x["server"]["port"] = "22"; }, ssh_cfg_err::kBadServerPort},
        {"user type", [](json& x) { x["user"] = 7; }, ssh_cfg_err::kBadUser},
        {"auth kind", [](json& x) { x["auth"]["kind"] = "agent"; }, ssh_cfg_err::kBadAuth},
        {"forwards type", [](json& x) { x["forwards"] = json::object(); }, ssh_cfg_err::kBadForwards},
        {"forward dir", [](json& x) { x["forwards"][0]["dir"] = "dynamic"; }, ssh_cfg_err::kBadForward},
        {"lanAck type", [](json& x) { x["forwards"][0]["lanAck"] = 1; }, rule_err::kBadLanAck},
    };
    for (const Row& r : rows) {
        json x = SshTunnelToJson(g);
        r.change(x);
        CHECK_MSG(ParseSshTunnel(x, &back) == r.code, r.what);
    }

    json minimal = {{"name", "n"}, {"server", {{"host", "h.example"}}}, {"user", "u"}, {"auth", {{"kind", "password"}}}};
    SshTunnel m;
    CHECK_EQ(ParseSshTunnel(minimal, &m), std::string());
    CHECK(m.enabled && m.serverPort == 22 && m.egress == EgressKind::Direct && m.forwards.empty() && m.secretRef.empty());
}

void SetRows() {
    SshTunnel a = Good();
    SshTunnel b = Good();
    b.id = "s_1111111111111111";
    b.forwards = {LocalFwd("f_0000000000000009", "127.0.0.1", 8081)};
    CHECK_EQ(ValidateSshSet({a, b}), std::string());

    SshTunnel dupId = b;
    dupId.id = a.id;
    CHECK_EQ(ValidateSshSet({a, dupId}), std::string(rule_err::kDuplicateId));

    SshTunnel dupFwd = b;
    dupFwd.forwards[0].id = a.forwards[0].id;
    CHECK_EQ(ValidateSshSet({a, dupFwd}), std::string(rule_err::kDuplicateId));

    SshTunnel clash = b;
    clash.forwards[0].addr = "0.0.0.0";
    clash.forwards[0].lanAck = true;
    clash.forwards[0].port = 8080;
    std::string who;
    CHECK_EQ(ValidateSshSet({a, clash}, &who), std::string(rule_err::kListenConflict));
    CHECK_EQ(who, clash.id);
    clash.enabled = false;
    CHECK_MSG(ValidateSshSet({a, clash}).empty(), "a disabled tunnel listens nowhere");

    std::vector<SshTunnel> many;
    for (int i = 0; i < 17; ++i) {
        SshTunnel t = Good();
        char id[32];
        std::snprintf(id, sizeof(id), "s_%016x", i);
        t.id = id;
        t.forwards.clear();
        many.push_back(t);
    }
    who.clear();
    CHECK_EQ(ValidateSshSet(many, &who), std::string(ssh_cfg_err::kTooManyTunnels));
    CHECK_EQ(who, many[16].id);

    SshTunnel twinFwd = Good();
    twinFwd.forwards[1].id = twinFwd.forwards[0].id;
    who.clear();
    CHECK_EQ(ValidateSshSet({twinFwd}, &who), std::string(rule_err::kDuplicateId));
    CHECK_EQ(who, twinFwd.id);

    SshTunnel twinListen = Good();
    twinListen.forwards.push_back(LocalFwd("f_0000000000000003", "127.0.0.1", 8080));
    CHECK_EQ(ValidateStoredSshTunnel(twinListen), std::string());
    who.clear();
    CHECK_EQ(ValidateSshSet({twinListen}, &who), std::string(rule_err::kListenConflict));
    CHECK_EQ(who, twinListen.id);
    SshTunnel twinAny = Good();
    SshForward anyFwd = LocalFwd("f_0000000000000003", "0.0.0.0", 8080);
    anyFwd.lanAck = true;
    twinAny.forwards.push_back(anyFwd);
    CHECK_EQ(ValidateSshSet({twinAny}), std::string(rule_err::kListenConflict));
    SshTunnel twinOther = Good();
    twinOther.forwards.push_back(LocalFwd("f_0000000000000003", "127.0.0.1", 8082));
    CHECK_MSG(ValidateSshSet({twinOther}).empty(), "another port in the same tunnel is fine");
    twinListen.enabled = false;
    CHECK_MSG(ValidateSshSet({twinListen}).empty(), "a disabled tunnel listens nowhere");
}

void AcrossRows() {
    Rule r;
    r.id = "r_0123456789abcdef";
    r.name = "web";
    r.proto = Proto::Tcp;
    r.listenAddr = "127.0.0.1";
    r.listenPort = 8080;
    r.remoteHost = "example.com";
    r.remotePort = 80;
    SshTunnel t = Good();  // a local forward on 127.0.0.1:8080
    std::string who;
    CHECK_EQ(ValidateListenAcross({r}, {{t}, {}}, &who), std::string(rule_err::kListenConflict));
    CHECK_EQ(who, t.id);
    Rule udp = r;
    udp.proto = Proto::Udp;
    CHECK_MSG(ValidateListenAcross({udp}, {{t}, {}}).empty(), "-L is TCP: a UDP rule on the port is fine");
    Rule off = r;
    off.enabled = false;
    CHECK_MSG(ValidateListenAcross({off}, {{t}, {}}).empty(), "a disabled rule listens nowhere");
    SshTunnel offT = t;
    offT.enabled = false;
    CHECK_MSG(ValidateListenAcross({r}, {{offT}, {}}).empty(), "a disabled tunnel listens nowhere");
    Rule any = r;
    any.listenAddr = "0.0.0.0";
    any.lanAck = true;
    CHECK_EQ(ValidateListenAcross({any}, {{t}, {}}), std::string(rule_err::kListenConflict));
    Rule other = r;
    other.listenPort = 8081;
    CHECK_MSG(ValidateListenAcross({other}, {{t}, {}}).empty(), "another port is fine");
}

void ChangeRows() {
    const std::vector<std::string> addrs = {"192.168.1.10"};
    SshTunnel t = Good();
    t.forwards[0].addr = "10.9.9.9";
    t.forwards[0].lanAck = true;
    CHECK_EQ(ValidateSshTunnelChange(nullptr, t, addrs), std::string(rule_err::kListenAddrNotLocal));
    const SshTunnel before = t;
    SshTunnel renamed = t;
    renamed.name = "renamed";
    CHECK_MSG(ValidateSshTunnelChange(&before, renamed, addrs).empty(), "an unchanged listen address keeps the stored check");
    SshTunnel moved = t;
    moved.forwards[0].addr = "10.9.9.8";
    CHECK_EQ(ValidateSshTunnelChange(&before, moved, addrs), std::string(rule_err::kListenAddrNotLocal));
    moved.forwards[0].addr = "192.168.1.10";
    CHECK_MSG(ValidateSshTunnelChange(&before, moved, addrs).empty(), "one of ours");
}

void DocumentRows() {
    TunnelSet out{{Good()}, {}};
    CHECK_EQ(ParseTunnelDocument(json{{"v", 1}}, &out), std::string());
    CHECK_MSG(out.ssh.empty(), "no ssh key = no tunnels");
    CHECK_EQ(ParseTunnelDocument(json{{"v", 2}, {"ssh", json::array()}}, &out), std::string(rule_err::kBadVersion));
    CHECK_EQ(ParseTunnelDocument(json{{"v", 1}, {"ssh", json::object()}}, &out), std::string(rule_err::kBadDocument));
    CHECK_EQ(ParseTunnelDocument(json::array(), &out), std::string(rule_err::kBadDocument));
    TunnelSet back;
    CHECK_EQ(ParseTunnelDocument(TunnelDocumentToJson({{Good()}, {}}), &back), std::string());
    CHECK(back.ssh.size() == 1 && back.ssh[0] == Good());
    json bad = TunnelDocumentToJson({{Good()}, {}});
    bad["ssh"][0]["forwards"][1]["target"]["host"] = "1.1.1.1";
    TunnelSet untouched{{Good()}, {}};
    CHECK_EQ(ParseTunnelDocument(bad, &untouched), std::string(ssh_cfg_err::kTargetNotLocal));
    CHECK_MSG(untouched.ssh.size() == 1, "out is untouched on failure");
    SshTunnel twin = Good();
    twin.forwards.push_back(LocalFwd("f_0000000000000003", "127.0.0.1", 8080));
    CHECK_EQ(ParseTunnelDocument(TunnelDocumentToJson({{twin}, {}}), &untouched), std::string(rule_err::kListenConflict));
    CHECK_MSG(untouched.ssh.size() == 1 && untouched.ssh[0] == Good(), "out is untouched on a same-tunnel listen conflict");
}

void Ids() {
    CHECK(IsSshTunnelIdShaped(NewTunnelId()));
    CHECK(IsForwardIdShaped(NewForwardId()));
    CHECK(IsSecretRefShaped(NewSecretRef()));
    CHECK(NewSecretRef() != NewSecretRef());
}

}  // namespace

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    const auto run = [](const char* name, void (*fn)()) {
        std::printf("== %s\n", name);
        fn();
    };
    run("one fault rows", OneFaultRows);
    run("local targets", LocalTargets);
    run("parse and round trip", ParseAndRoundTrip);
    run("set rows", SetRows);
    run("across rows", AcrossRows);
    run("change rows", ChangeRows);
    run("document rows", DocumentRows);
    run("ids", Ids);
    return pf_test::TestExitCode();
}
