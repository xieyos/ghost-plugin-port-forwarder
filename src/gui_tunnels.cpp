#include "gui_tunnels.h"

#include "gui_json.h"

#include <algorithm>

namespace pf {

using namespace gui_json;

namespace {

const char* const kProxyTypes[] = {"tcp", "udp", "http", "https", "stcp", "xtcp"};
constexpr int kFirstSecretType = 4;

int ProxyTypeIndex(const std::string& type) {
    for (int i = 0; i < 6; ++i) {
        if (type == kProxyTypes[i]) return i;
    }
    return 0;
}

std::string Upper(std::string s) {
    for (char& c : s) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    return s;
}

// frpc names a proxy's phase in words ("start error"); the table has them with '_'.
std::string StatusText(const std::string& status, GuiLang lang) {
    std::string code = status;
    std::replace(code.begin(), code.end(), ' ', '_');
    const std::string text = GuiCodeText(code, lang);
    return text == code ? status : text;
}

int StatusKind(const std::string& status) {
    for (const char* s : {"connected", "listening", "running"}) {
        if (status == s) return kGuiGood;
    }
    if (status == "disabled" || status == "stopped") return kGuiIdle;
    for (const char* s : {"connecting", "waiting", "new", "wait start"}) {
        if (status == s) return kGuiPending;
    }
    return kGuiProblem;
}

std::string Endpoint(const json& obj, const char* key, const char* hostKey) {
    const json& e = Obj(obj, key);
    return HostPort(Str(e, hostKey), IntText(e, "port"));
}

GuiTunnelItem Item(const json& j, std::string text, GuiLang lang) {
    GuiTunnelItem i;
    i.text = std::move(text);
    const std::string status = Str(j, "status");
    const std::string detail = Str(j, "detail");
    i.status = StatusText(status, lang);
    i.detail = detail.empty() ? detail : GuiCodeText(detail, lang);
    i.kind = StatusKind(status);
    return i;
}

void AddSshItems(const json& t, GuiLang lang, std::vector<GuiTunnelItem>* out) {
    for (const json& f : Arr(t, "forwards")) {
        if (!f.is_object()) continue;
        const bool remote = Str(f, "dir") == "remote";
        out->push_back(Item(f,
                            (remote ? "-R  " : "-L  ") + Endpoint(f, remote ? "bind" : "listen", "addr") + "  →  " +
                                Endpoint(f, "target", "host"),
                            lang));
    }
}

void AddFrpItems(const json& t, GuiLang lang, std::vector<GuiTunnelItem>* out) {
    for (const json& p : Arr(t, "proxies")) {
        if (!p.is_object()) continue;
        std::string where = IntText(p, "remotePort");
        if (!where.empty()) where = ":" + where;
        const auto add = [&where](const std::string& name) {
            if (!name.empty()) where += (where.empty() ? "" : ", ") + name;
        };
        for (const json& d : Arr(p, "customDomains")) {
            if (d.is_string()) add(d.get<std::string>());
        }
        add(Str(p, "subdomain"));
        out->push_back(Item(p,
                            Upper(Str(p, "type")) + "  " + Str(p, "name") + ": " + Endpoint(p, "local", "host") +
                                (where.empty() ? "" : "  →  " + where),
                            lang));
    }
    for (const json& v : Arr(t, "visitors")) {
        if (!v.is_object()) continue;
        out->push_back(Item(v,
                            Upper(Str(v, "type")) + "  " + Str(v, "name") + ": " + Endpoint(v, "listen", "addr") +
                                "  →  " + Str(v, "serverName"),
                            lang));
    }
}

GuiTunnelRow Row(const json& t, bool ssh, uint64_t now, GuiLang lang) {
    GuiTunnelRow r;
    r.id = Str(t, "id");
    r.ssh = ssh;
    r.enabled = Bool(t, "enabled");
    r.name = Str(t, "name");
    r.address = Endpoint(t, "server", "host");
    r.server = ssh ? Str(t, "user") + "@" + r.address : r.address;
    r.egress = EgressText(Obj(t, "egress"), lang);
    const std::string status = Str(t, "status");
    r.status = StatusText(status, lang);
    r.kind = StatusKind(status);

    const auto add = [&r](const std::string& what) {
        if (!what.empty()) r.detail += (r.detail.empty() ? "" : " · ") + what;
    };
    const std::string detail = Str(t, "detail");
    if (!detail.empty()) add(GuiCodeText(detail, lang));
    add(Str(t, "note"));
    const uint64_t retryAt = U64(t, "retryAt");
    if (status == "retrying" && retryAt > now) {
        add(Fill(Pick({"{n} 秒后重试", "next try in {n} s"}, lang), {{"n", std::to_string((retryAt - now + 999) / 1000)}}));
    }

    const json& bytes = ssh ? Obj(t, "session") : t;
    r.up = GuiFormatBytes(U64(bytes, "bytesUp"));
    r.down = GuiFormatBytes(U64(bytes, "bytesDown"));
    r.hostKey = status == "hostkey_unconfirmed" ? 1 : status == "hostkey_mismatch" ? 2 : 0;
    if (r.hostKey) r.fingerprint = Str(t, "offeredFingerprint");
    if (ssh) {
        AddSshItems(t, lang, &r.items);
    } else {
        AddFrpItems(t, lang, &r.items);
    }
    return r;
}

std::vector<std::string> SplitDomains(const std::string& text) {
    std::vector<std::string> out;
    std::string s = text;
    const std::string wide = "，";
    for (size_t at = 0; (at = s.find(wide, at)) != std::string::npos;) s.replace(at, wide.size(), ",");
    size_t from = 0;
    while (from <= s.size()) {
        const size_t to = std::min(s.find_first_of(", \t\r\n", from), s.size());
        if (to > from) out.push_back(s.substr(from, to - from));
        from = to + 1;
    }
    return out;
}

std::string Unquote(const std::string& text) {
    const std::string s = Trim(text);
    return s.size() >= 2 && s.front() == '"' && s.back() == '"' ? s.substr(1, s.size() - 2) : s;
}

}  // namespace

std::vector<GuiTunnelRow> BuildGuiTunnels(const json& state, uint64_t nowUnixMs, GuiLang lang) {
    std::vector<GuiTunnelRow> out;
    for (const bool ssh : {true, false}) {
        for (const json& t : Arr(Obj(state, ssh ? "ssh" : "frp"), "tunnels")) {
            if (t.is_object()) out.push_back(Row(t, ssh, nowUnixMs, lang));
        }
    }
    return out;
}

std::vector<GuiBanner> GuiTunnelBanners(const json& state, GuiLang lang) {
    const json& store = Obj(Obj(state, "ssh"), "store");
    const std::string code = GuiCodeText(Str(store, "code"), lang);
    const std::string file = Str(store, "corruptFile");
    if (Bool(store, "corrupt")) {
        return {{Fill(Pick(file.empty() ? Pair{"隧道文件无效（{c}），且未能另存；在问题解决前不会保存对隧道的更改。",
                                               "The tunnels file is invalid ({c}) and could not be moved aside; changes to "
                                               "tunnels will not be saved until that is fixed."}
                                        : Pair{"隧道文件无效（{c}），已另存为 {f}，本次以空列表启动。",
                                               "The tunnels file was invalid ({c}); it was kept as {f} and the plugin "
                                               "started with no tunnels."},
                           lang),
                      {{"c", code}, {"f", file}}),
                 true}};
    }
    if (Bool(store, "locked")) {
        return {{Fill(Pick({"隧道文件未能读取（{c}）；在能读取之前不会保存对隧道的更改。",
                            "The tunnels file could not be read ({c}); changes to tunnels will not be saved until it can."},
                           lang),
                      {{"c", code}}),
                 true}};
    }
    return {};
}

GuiSshForm GuiSshFormFrom(const json* tunnel) {
    GuiSshForm f;
    if (!tunnel) return f;
    const json& t = *tunnel;
    f.name = Str(t, "name");
    f.host = Str(Obj(t, "server"), "host");
    f.port = IntText(Obj(t, "server"), "port");
    f.user = Str(t, "user");
    const json& auth = Obj(t, "auth");
    f.key = Str(auth, "kind") == "key";
    f.secretSet = Bool(auth, "secretSet");
    f.passphraseSet = Bool(auth, "passphraseSet");
    f.egress = EgressValue(Obj(t, "egress"));
    f.enabled = Bool(t, "enabled", true);
    for (const json& j : Arr(t, "forwards")) {
        GuiForwardForm w;
        w.id = Str(j, "id");
        w.remote = Str(j, "dir") == "remote";
        const json& at = Obj(j, w.remote ? "bind" : "listen");
        w.addr = Str(at, "addr");
        w.port = IntText(at, "port");
        w.targetHost = Str(Obj(j, "target"), "host");
        w.targetPort = IntText(Obj(j, "target"), "port");
        w.lanAck = Bool(j, "lanAck");
        f.forwards.push_back(std::move(w));
    }
    return f;
}

json GuiSshFormToBody(const GuiSshForm& f) {
    json auth = {{"kind", f.key ? "key" : "password"}};
    const bool given = f.key ? !Trim(f.secret).empty() : !f.secret.empty();
    if (given) auth["secret"] = f.secret;
    // A new key comes with its own passphrase, also when that is none: the old key's must not
    // stay. Without a new key the field, if used, changes the stored one's passphrase.
    if (f.key && (given || !f.passphrase.empty())) auth["passphrase"] = f.passphrase;

    json forwards = json::array();
    for (const GuiForwardForm& w : f.forwards) {
        json j = {{"dir", w.remote ? "remote" : "local"},
                  {"target", {{"host", Trim(w.targetHost)}, {"port", NumberField(w.targetPort)}}}};
        if (!w.id.empty()) j["id"] = w.id;
        j[w.remote ? "bind" : "listen"] = json{{"addr", Trim(w.addr)}, {"port", NumberField(w.port)}};
        if (!w.remote) j["lanAck"] = w.addr != "127.0.0.1" && w.lanAck;
        forwards.push_back(std::move(j));
    }
    return json{{"name", f.name},
                {"enabled", f.enabled},
                {"server", {{"host", Trim(f.host)}, {"port", NumberField(f.port)}}},
                {"user", f.user},
                {"auth", std::move(auth)},
                {"egress", EgressOf(f.egress)},
                {"forwards", std::move(forwards)}};
}

GuiFrpForm GuiFrpFormFrom(const json* tunnel) {
    GuiFrpForm f;
    if (!tunnel) return f;
    const json& t = *tunnel;
    f.name = Str(t, "name");
    f.frpcPath = Str(t, "frpcPath");
    f.host = Str(Obj(t, "server"), "host");
    f.port = IntText(Obj(t, "server"), "port");
    f.tokenSet = Bool(t, "tokenSet");
    f.tls = Bool(t, "tls", true);
    f.egress = EgressValue(Obj(t, "egress"));
    f.enabled = Bool(t, "enabled", true);
    for (const json& j : Arr(t, "proxies")) {
        GuiProxyForm p;
        p.name = Str(j, "name");
        p.type = ProxyTypeIndex(Str(j, "type"));
        p.localHost = Str(Obj(j, "local"), "host");
        p.localPort = IntText(Obj(j, "local"), "port");
        p.remotePort = IntText(j, "remotePort");
        for (const json& d : Arr(j, "customDomains")) {
            if (d.is_string()) p.domains += (p.domains.empty() ? "" : ", ") + d.get<std::string>();
        }
        p.subdomain = Str(j, "subdomain");
        p.secretSet = Bool(j, "secretSet");
        f.proxies.push_back(std::move(p));
    }
    for (const json& j : Arr(t, "visitors")) {
        GuiVisitorForm v;
        v.name = Str(j, "name");
        v.type = Str(j, "type") == "xtcp" ? 1 : 0;
        v.serverName = Str(j, "serverName");
        v.secretSet = Bool(j, "secretSet");
        v.addr = Str(Obj(j, "listen"), "addr");
        v.port = IntText(Obj(j, "listen"), "port");
        v.lanAck = Bool(j, "lanAck");
        f.visitors.push_back(std::move(v));
    }
    return f;
}

json GuiFrpFormToBody(const GuiFrpForm& f) {
    json proxies = json::array();
    for (const GuiProxyForm& p : f.proxies) {
        const int type = p.type >= 0 && p.type < 6 ? p.type : 0;
        json j = {{"name", Trim(p.name)},
                  {"type", kProxyTypes[type]},
                  {"local", {{"host", Trim(p.localHost)}, {"port", NumberField(p.localPort)}}}};
        if (type < 2) {
            j["remotePort"] = NumberField(p.remotePort);
        } else if (type < kFirstSecretType) {
            j["customDomains"] = SplitDomains(p.domains);
            j["subdomain"] = Trim(p.subdomain);
        } else if (!p.secret.empty()) {
            j["secret"] = p.secret;
        }
        proxies.push_back(std::move(j));
    }
    json visitors = json::array();
    for (const GuiVisitorForm& v : f.visitors) {
        json j = {{"name", Trim(v.name)},
                  {"type", v.type == 1 ? "xtcp" : "stcp"},
                  {"serverName", Trim(v.serverName)},
                  {"listen", {{"addr", v.addr}, {"port", NumberField(v.port)}}},
                  {"lanAck", v.addr != "127.0.0.1" && v.lanAck}};
        if (!v.secret.empty()) j["secret"] = v.secret;
        visitors.push_back(std::move(j));
    }
    json j = {{"name", f.name},
              {"enabled", f.enabled},
              {"frpcPath", Unquote(f.frpcPath)},
              {"server", {{"host", Trim(f.host)}, {"port", NumberField(f.port)}}},
              {"tls", f.tls},
              {"egress", EgressOf(f.egress)},
              {"proxies", std::move(proxies)},
              {"visitors", std::move(visitors)}};
    if (f.clearToken) {
        j["token"] = "";
    } else if (!f.token.empty()) {
        j["token"] = f.token;
    }
    return j;
}

}  // namespace pf
