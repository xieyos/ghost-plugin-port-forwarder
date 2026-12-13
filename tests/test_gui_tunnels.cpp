// Unit: what the window's Tunnels tab shows and sends (gui_tunnels.h), without a window.
//
//   * api/state's "ssh" and "frp" become rows: server, egress, status and its kind, the next try
//     in seconds, the fingerprint question, forwards, proxies and visitors. Mistyped fields read
//     as empty.
//   * The forms: what a stored tunnel fills in (never a secret), and the body they send. The
//     bodies are judged by the plugin's own parsers, so a field the plugin would not know or not
//     take shows here. Only a type's own fields are sent; the rules for secrets are the page's.

#include "gui_tunnels.h"

#include "frp_tunnels.h"
#include "ssh_tunnels.h"
#include "test_support.h"

#include <string>
#include <vector>

using namespace pf;

namespace {

constexpr uint64_t kNow = 1760262000000;

json Forward(const char* dir, int port, const char* status) {
    const bool local = std::string(dir) == "local";
    return json{{"id", local ? "f_0000000000000001" : "f_0000000000000002"},
                {"dir", dir},
                {local ? "listen" : "bind", {{"addr", "127.0.0.1"}, {"port", port}}},
                {"target", {{"host", local ? "2001:db8::1" : "127.0.0.1"}, {"port", 80}}},
                {"lanAck", false},
                {"status", status},
                {"detail", ""}};
}

json Ssh() {
    return json{{"id", "s_0000000000000001"},
                {"name", "office"},
                {"enabled", true},
                {"server", {{"host", "ssh.example.com"}, {"port", 2222}}},
                {"user", "me"},
                {"auth", {{"kind", "password"}, {"secretSet", true}, {"passphraseSet", false}}},
                {"egress", {{"kind", "direct"}}},
                {"forwards", json::array({Forward("local", 8080, "listening"), Forward("remote", 9000, "waiting")})},
                {"status", "connected"},
                {"detail", ""},
                {"offeredFingerprint", ""},
                {"retryAt", 0},
                {"session", {{"bytesUp", 1536}, {"bytesDown", 18874368}}}};
}

json Frp() {
    return json{{"id", "p_0000000000000001"},
                {"name", "home"},
                {"enabled", true},
                {"frpcPath", "C:\\frp\\frpc.exe"},
                {"server", {{"host", "frps.example.com"}, {"port", 7000}}},
                {"tokenSet", true},
                {"tls", false},
                {"egress", {{"kind", "node"}, {"nodeId", "hk-01"}}},
                {"proxies", json::array({json{{"name", "ssh"}, {"type", "tcp"}, {"local", {{"host", "127.0.0.1"}, {"port", 22}}},
                                              {"remotePort", 6000}, {"status", "start error"}, {"detail", "port already used"}},
                                         json{{"name", "web"}, {"type", "http"}, {"local", {{"host", "10.0.0.2"}, {"port", 80}}},
                                              {"customDomains", {"a.example.com", "b.example.com"}}, {"subdomain", "www"},
                                              {"status", "running"}, {"detail", ""}},
                                         json{{"name", "db"}, {"type", "stcp"}, {"local", {{"host", "127.0.0.1"}, {"port", 5432}}},
                                              {"secretSet", true}, {"status", "running"}, {"detail", ""}}})},
                {"visitors", json::array({json{{"name", "v"}, {"type", "stcp"}, {"serverName", "other"}, {"secretSet", true},
                                               {"listen", {{"addr", "0.0.0.0"}, {"port", 9001}}}, {"lanAck", true},
                                               {"status", "bind_failed"}, {"detail", ""}}})},
                {"status", "retrying"},
                {"detail", "frpc_exited"},
                {"note", "exit code 1"},
                {"retryAt", kNow + 4200},
                {"bytesUp", 0},
                {"bytesDown", 10}};
}

json State(const json& ssh, const json& frp) {
    return json{{"hosted", false}, {"ssh", {{"tunnels", ssh}, {"store", json::object()}}}, {"frp", {{"tunnels", frp}}}};
}

void Rows() {
    const std::vector<GuiTunnelRow> r =
        BuildGuiTunnels(State(json::array({Ssh()}), json::array({Frp()})), kNow, GuiLang::En);
    CHECK_EQ(r.size(), static_cast<size_t>(2));
    const GuiTunnelRow& s = r.at(0);
    CHECK(s.ssh && s.enabled && s.id == "s_0000000000000001" && s.name == "office");
    CHECK_EQ(s.server, std::string("me@ssh.example.com:2222"));
    CHECK_EQ(s.egress, std::string("Direct"));
    CHECK(s.status == "Connected" && s.kind == 0 && s.detail.empty() && s.hostKey == 0);
    CHECK(s.up == "1.5 KB" && s.down == "18.0 MB");
    CHECK_EQ(s.items.size(), static_cast<size_t>(2));
    CHECK_EQ(s.items.at(0).text, std::string("-L  127.0.0.1:8080  →  [2001:db8::1]:80"));
    CHECK(s.items.at(0).status == "Listening" && s.items.at(0).kind == 0);
    CHECK_EQ(s.items.at(1).text, std::string("-R  127.0.0.1:9000  →  127.0.0.1:80"));
    CHECK(s.items.at(1).kind == 3);

    const GuiTunnelRow& f = r.at(1);
    CHECK(!f.ssh && f.kind == 2);
    CHECK_EQ(f.server, std::string("frps.example.com:7000"));
    CHECK_EQ(f.egress, std::string("Node: hk-01"));
    CHECK_EQ(f.status, std::string("Waiting to retry"));
    CHECK_EQ(f.detail, std::string("frpc ended · exit code 1 · next try in 5 s"));
    CHECK_EQ(f.items.size(), static_cast<size_t>(4));
    CHECK_EQ(f.items.at(0).text, std::string("TCP  ssh: 127.0.0.1:22  →  :6000"));
    CHECK(f.items.at(0).status == "Failed to start" && f.items.at(0).kind == 2);
    CHECK_EQ(f.items.at(0).detail, std::string("port already used"));
    CHECK_EQ(f.items.at(1).text, std::string("HTTP  web: 10.0.0.2:80  →  a.example.com, b.example.com, www"));
    CHECK_EQ(f.items.at(2).text, std::string("STCP  db: 127.0.0.1:5432"));
    CHECK_EQ(f.items.at(3).text, std::string("STCP  v: 0.0.0.0:9001  →  other"));
    CHECK(f.items.at(3).kind == 2);

    CHECK_EQ(BuildGuiTunnels(State(json::array(), json::array({Frp()})), kNow + 60000, GuiLang::Zh).at(0).detail,
             std::string("frpc 已退出 · exit code 1"));
}

void HostKeys() {
    json s = Ssh();
    s["status"] = "hostkey_unconfirmed";
    s["offeredFingerprint"] = "SHA256:abc";
    GuiTunnelRow r = BuildGuiTunnels(State(json::array({s}), json::array()), kNow, GuiLang::En).at(0);
    CHECK(r.hostKey == 1 && r.fingerprint == "SHA256:abc" && r.kind == 2);
    CHECK_EQ(r.address, std::string("ssh.example.com:2222"));
    s["status"] = "hostkey_mismatch";
    r = BuildGuiTunnels(State(json::array({s}), json::array()), kNow, GuiLang::En).at(0);
    CHECK_EQ(r.hostKey, 2);
    s["status"] = "connecting";
    r = BuildGuiTunnels(State(json::array({s}), json::array()), kNow, GuiLang::En).at(0);
    CHECK(r.hostKey == 0 && r.fingerprint.empty() && r.kind == 3);
}

void OddStates() {
    CHECK(BuildGuiTunnels(json("x"), kNow, GuiLang::En).empty());
    CHECK(BuildGuiTunnels(json{{"ssh", 5}, {"frp", {{"tunnels", "x"}}}}, kNow, GuiLang::En).empty());
    const json odd = {{"id", "s_0000000000000003"}, {"name", 7}, {"server", "x"}, {"retryAt", "soon"}, {"forwards", {1, "x"}}};
    const std::vector<GuiTunnelRow> r = BuildGuiTunnels(State(json::array({odd, 3}), json::array()), kNow, GuiLang::En);
    CHECK(r.size() == 1 && r.at(0).name.empty() && r.at(0).items.empty());

    json s = State(json::array(), json::array());
    CHECK(GuiTunnelBanners(s, GuiLang::En).empty());
    s["ssh"]["store"] = {{"corrupt", true}, {"code", "bad_json"}, {"corruptFile", "tunnels.json.corrupt-1"}};
    const std::vector<GuiBanner> b = GuiTunnelBanners(s, GuiLang::En);
    CHECK(b.size() == 1 && b.at(0).error && b.at(0).text.find("tunnels.json.corrupt-1") != std::string::npos);
    s["ssh"]["store"] = {{"locked", true}, {"code", "io_error"}};
    CHECK_EQ(GuiTunnelBanners(s, GuiLang::Zh).size(), static_cast<size_t>(1));
}

void SshForm() {
    const GuiSshForm fresh = GuiSshFormFrom(nullptr);
    CHECK(fresh.port == "22" && fresh.enabled && !fresh.key && !fresh.secretSet && fresh.egress == "direct");
    const json stored = Ssh();
    GuiSshForm f = GuiSshFormFrom(&stored);
    CHECK(f.name == "office" && f.host == "ssh.example.com" && f.port == "2222" && f.user == "me");
    CHECK_MSG(f.secretSet && f.secret.empty(), "a stored password is only 'set'");
    CHECK(f.forwards.size() == 2 && !f.forwards.at(0).remote && f.forwards.at(1).remote);
    json body = GuiSshFormToBody(f);
    CHECK_EQ(body["auth"], json({{"kind", "password"}}));
    SshTunnel t;
    CHECK_EQ(ParseSshTunnel(body, &t), std::string());
    CHECK(t.serverPort == 2222 && t.forwards.size() == 2 && t.forwards.at(0).id == "f_0000000000000001");
    CHECK(t.forwards.at(1).dir == SshForwardDir::Remote && t.forwards.at(1).addr == "127.0.0.1" && t.forwards.at(1).port == 9000);
    CHECK_MSG(!body["forwards"][1].contains("listen") && !body["forwards"][1].contains("lanAck"), "a -R has no listener here");

    f.forwards.at(0).addr = "0.0.0.0";
    f.forwards.at(0).lanAck = true;
    f.forwards.at(1).targetPort = "80x";
    f.secret = "pw";
    f.passphrase = "left over";
    body = GuiSshFormToBody(f);
    CHECK_EQ(body["forwards"][0]["lanAck"], json(true));
    CHECK_MSG(body["forwards"][1]["target"]["port"] == "80x", "as typed: the plugin names the field");
    CHECK_EQ(body["auth"], json({{"kind", "password"}, {"secret", "pw"}}));

    // A key: the new one's passphrase, also none; without a new key only a typed one.
    f.key = true;
    f.secret = "-----BEGIN";
    f.passphrase.clear();
    CHECK_EQ(GuiSshFormToBody(f)["auth"], json({{"kind", "key"}, {"secret", "-----BEGIN"}, {"passphrase", ""}}));
    f.secret = " \r\n";
    CHECK_EQ(GuiSshFormToBody(f)["auth"], json({{"kind", "key"}}));
    f.passphrase = "pp";
    CHECK_EQ(GuiSshFormToBody(f)["auth"], json({{"kind", "key"}, {"passphrase", "pp"}}));
}

void FrpForm() {
    const GuiFrpForm fresh = GuiFrpFormFrom(nullptr);
    CHECK(fresh.port == "7000" && fresh.tls && fresh.enabled && !fresh.tokenSet);
    const json stored = Frp();
    GuiFrpForm f = GuiFrpFormFrom(&stored);
    CHECK(f.frpcPath == "C:\\frp\\frpc.exe" && !f.tls && f.tokenSet && f.token.empty() && f.egress == "node:hk-01");
    CHECK(f.proxies.size() == 3 && f.visitors.size() == 1);
    CHECK_EQ(f.proxies.at(1).domains, std::string("a.example.com, b.example.com"));
    CHECK(f.proxies.at(2).type == 4 && f.proxies.at(2).secretSet && f.visitors.at(0).lanAck);
    f.frpcPath = " \"C:\\frp\\frpc.exe\" ";  // Explorer's "Copy as path"
    f.proxies.at(0).domains = "left.over";    // typed while the type was http
    f.proxies.at(0).secret = "left over";
    json body = GuiFrpFormToBody(f);
    CHECK(!body.contains("token"));
    CHECK_EQ(body["frpcPath"], json("C:\\frp\\frpc.exe"));
    CHECK_EQ(body["proxies"][0], json({{"name", "ssh"}, {"type", "tcp"}, {"local", {{"host", "127.0.0.1"}, {"port", 22}}},
                                       {"remotePort", 6000}}));
    CHECK_EQ(body["proxies"][1]["customDomains"], json({"a.example.com", "b.example.com"}));
    CHECK_MSG(!body["proxies"][2].contains("secret"), "an untouched key is not sent");
    FrpTunnel t;
    CHECK_EQ(ParseFrpTunnel(body, &t), std::string());
    CHECK(t.proxies.at(1).subdomain == "www" && t.visitors.at(0).serverName == "other" && t.visitors.at(0).lanAck && !t.tls);

    f.token = "typed";
    f.proxies.at(2).secret = "k";
    f.proxies.at(1).domains = "  x.example , y.example  z.example，";
    body = GuiFrpFormToBody(f);
    CHECK(body["token"] == "typed" && body["proxies"][2]["secret"] == "k");
    CHECK_EQ(body["proxies"][1]["customDomains"], json({"x.example", "y.example", "z.example"}));
    f.clearToken = true;
    CHECK_EQ(GuiFrpFormToBody(f)["token"], json(""));
}

}  // namespace

int main() {
    Rows();
    HostKeys();
    OddStates();
    SshForm();
    FrpForm();
    return pf_test::TestExitCode();
}
