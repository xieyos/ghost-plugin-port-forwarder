#include "frp_tunnels.h"

#include "random_hex.h"
#include "ssh_tunnels.h"  // ssh_cfg_err, IsLocalTargetIp, IsSecretRefShaped
#include "tunnel_fields.h"

#include <windows.h>

#include <set>

namespace pf {

using namespace tunnel_fields;

namespace {

struct TypeName {
    FrpProxyType type;
    const char* name;
};
constexpr TypeName kTypes[] = {{FrpProxyType::Tcp, "tcp"},   {FrpProxyType::Udp, "udp"},
                               {FrpProxyType::Http, "http"}, {FrpProxyType::Https, "https"},
                               {FrpProxyType::Stcp, "stcp"}, {FrpProxyType::Xtcp, "xtcp"}};

bool ReadType(const json& j, FrpProxyType* out) {
    std::string s;
    if (!JsonGetString(j, "type", &s)) return false;
    for (const TypeName& t : kTypes) {
        if (s == t.name) {
            *out = t.type;
            return true;
        }
    }
    return false;
}

bool HasRemotePort(FrpProxyType t) { return t == FrpProxyType::Tcp || t == FrpProxyType::Udp; }
bool HasDomains(FrpProxyType t) { return t == FrpProxyType::Http || t == FrpProxyType::Https; }
bool HasSecret(FrpProxyType t) { return t == FrpProxyType::Stcp || t == FrpProxyType::Xtcp; }

bool IsUtf8(const std::string& s) {
    return !s.empty() &&
           MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0) > 0;
}

bool HasControl(const std::string& s) {
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7F) return true;
    }
    return false;
}

// A host name, or one under "*." (frps routes a wildcard domain to one proxy).
bool IsFrpDomain(const std::string& s) { return IsHostName(s.compare(0, 2, "*.") == 0 ? s.substr(2) : s); }

// One label: frps puts it in front of its own domain.
bool IsSubdomain(const std::string& s) { return s.find('.') == std::string::npos && IsHostName(s + ".x"); }

std::string ParseProxy(const json& j, FrpProxy* out) {
    if (!j.is_object()) return frp_cfg_err::kBadProxy;
    FrpProxy p;
    if (!JsonGetString(j, "name", &p.name)) return frp_cfg_err::kBadProxyName;
    if (!ReadType(j, &p.type)) return frp_cfg_err::kBadProxyType;
    const auto local = j.find("local");
    if (local == j.end() || !local->is_object()) return rule_err::kBadHost;
    if (!JsonGetString(*local, "host", &p.localHost)) return rule_err::kBadHost;
    if (!GetPort(*local, "port", &p.localPort)) return rule_err::kBadRemotePort;
    if (HasRemotePort(p.type) && !GetPort(j, "remotePort", &p.remotePort)) return rule_err::kBadRemotePort;
    if (HasDomains(p.type)) {
        if (JsonHas(j, "customDomains") && !JsonGetStringArray(j, "customDomains", &p.customDomains)) {
            return frp_cfg_err::kBadDomains;
        }
        if (JsonHas(j, "subdomain") && !JsonGetString(j, "subdomain", &p.subdomain)) return frp_cfg_err::kBadDomains;
    }
    if (HasSecret(p.type) && JsonHas(j, "secretRef") && !JsonGetString(j, "secretRef", &p.secretRef)) {
        return frp_cfg_err::kBadProxySecret;
    }
    *out = std::move(p);
    return std::string();
}

std::string ParseVisitor(const json& j, FrpVisitor* out) {
    if (!j.is_object()) return frp_cfg_err::kBadVisitor;
    FrpVisitor v;
    if (!JsonGetString(j, "name", &v.name)) return frp_cfg_err::kBadProxyName;
    if (!ReadType(j, &v.type)) return frp_cfg_err::kBadProxyType;
    if (!JsonGetString(j, "serverName", &v.serverName)) return frp_cfg_err::kBadServerName;
    if (JsonHas(j, "secretRef") && !JsonGetString(j, "secretRef", &v.secretRef)) return frp_cfg_err::kBadProxySecret;
    const auto listen = j.find("listen");
    if (listen == j.end() || !listen->is_object()) return rule_err::kBadListenAddr;
    if (!JsonGetString(*listen, "addr", &v.listenAddr)) return rule_err::kBadListenAddr;
    if (!GetPort(*listen, "port", &v.listenPort)) return rule_err::kBadListenPort;
    if (JsonHas(j, "lanAck") && !JsonGetBool(j, "lanAck", &v.lanAck)) return rule_err::kBadLanAck;
    *out = std::move(v);
    return std::string();
}

std::string ValidateProxy(const FrpProxy& p, EgressKind egress) {
    if (!IsFrpName(p.name)) return frp_cfg_err::kBadProxyName;
    if (!IsStrictIPv4(p.localHost) && !IsIPv6Literal(p.localHost)) return ssh_cfg_err::kTargetNotIp;
    if (!IsLocalTargetIp(p.localHost)) return ssh_cfg_err::kTargetNotLocal;
    if (!PortInRange(p.localPort)) return rule_err::kBadRemotePort;
    if (HasRemotePort(p.type) ? !PortInRange(p.remotePort) : p.remotePort != 0) return rule_err::kBadRemotePort;
    if (HasDomains(p.type)) {
        if (p.customDomains.empty() && p.subdomain.empty()) return frp_cfg_err::kBadDomains;
        if (p.customDomains.size() > kMaxFrpDomains) return frp_cfg_err::kBadDomains;
        for (const std::string& d : p.customDomains) {
            if (!IsFrpDomain(d)) return frp_cfg_err::kBadDomains;
        }
        if (!p.subdomain.empty() && !IsSubdomain(p.subdomain)) return frp_cfg_err::kBadDomains;
    } else if (!p.customDomains.empty() || !p.subdomain.empty()) {
        return frp_cfg_err::kBadDomains;
    }
    if (HasSecret(p.type) ? !IsSecretRefShaped(p.secretRef) : !p.secretRef.empty()) return frp_cfg_err::kBadProxySecret;
    if (p.type == FrpProxyType::Xtcp && egress != EgressKind::Direct) return frp_cfg_err::kXtcpNeedsDirect;
    return std::string();
}

// needsMembership(v): whether a visitor's listen address must be one of localAddrs.
template <typename NeedsMembership>
std::string Validate(const FrpTunnel& t, const std::vector<std::string>* localAddrs, NeedsMembership needsMembership) {
    if (!IsFrpTunnelIdShaped(t.id)) return ssh_cfg_err::kBadTunnelId;
    if (!IsValidRuleName(t.name)) return rule_err::kBadName;
    if (!IsFrpcPath(t.frpcPath)) return frp_cfg_err::kBadFrpcPath;
    if (!IsValidRemoteHost(t.serverHost)) return ssh_cfg_err::kBadServer;
    if (!PortInRange(t.serverPort)) return ssh_cfg_err::kBadServerPort;
    if (!t.tokenRef.empty() && !IsSecretRefShaped(t.tokenRef)) return frp_cfg_err::kBadTokenRef;
    const std::string egress = ValidateEgress(t.egress, t.nodeId);
    if (!egress.empty()) return egress;
    if (t.proxies.size() > kMaxFrpProxies) return frp_cfg_err::kBadProxies;
    if (t.visitors.size() > kMaxFrpVisitors) return frp_cfg_err::kBadVisitors;
    std::set<std::string> names;
    for (const FrpProxy& p : t.proxies) {
        const std::string code = ValidateProxy(p, t.egress);
        if (!code.empty()) return code;
        if (!names.insert(p.name).second) return frp_cfg_err::kDuplicateProxyName;
    }
    for (const FrpVisitor& v : t.visitors) {
        if (!IsFrpName(v.name)) return frp_cfg_err::kBadProxyName;
        if (!HasSecret(v.type)) return frp_cfg_err::kBadProxyType;
        if (!IsFrpName(v.serverName)) return frp_cfg_err::kBadServerName;
        if (!IsSecretRefShaped(v.secretRef)) return frp_cfg_err::kBadProxySecret;
        if (!IsStrictIPv4(v.listenAddr)) return rule_err::kBadListenAddr;
        if (localAddrs && needsMembership(v) && v.listenAddr != kLoopbackAddr && v.listenAddr != kAnyAddr &&
            !Contains(*localAddrs, v.listenAddr)) {
            return rule_err::kListenAddrNotLocal;
        }
        if (!PortInRange(v.listenPort)) return rule_err::kBadListenPort;
        if (v.listenAddr != kLoopbackAddr && !v.lanAck) return rule_err::kLanAckRequired;
        if (v.type == FrpProxyType::Xtcp && t.egress != EgressKind::Direct) return frp_cfg_err::kXtcpNeedsDirect;
        if (!names.insert(v.name).second) return frp_cfg_err::kDuplicateProxyName;
    }
    return std::string();
}

}  // namespace

const char* FrpProxyTypeName(FrpProxyType t) {
    for (const TypeName& n : kTypes) {
        if (n.type == t) return n.name;
    }
    return "";
}

bool operator==(const FrpProxy& a, const FrpProxy& b) {
    return a.name == b.name && a.type == b.type && a.localHost == b.localHost && a.localPort == b.localPort &&
           a.remotePort == b.remotePort && a.customDomains == b.customDomains && a.subdomain == b.subdomain &&
           a.secretRef == b.secretRef;
}

bool operator==(const FrpVisitor& a, const FrpVisitor& b) {
    return a.name == b.name && a.type == b.type && a.serverName == b.serverName && a.secretRef == b.secretRef &&
           a.listenAddr == b.listenAddr && a.listenPort == b.listenPort && a.lanAck == b.lanAck;
}

bool operator==(const FrpTunnel& a, const FrpTunnel& b) {
    return a.id == b.id && a.name == b.name && a.enabled == b.enabled && a.frpcPath == b.frpcPath &&
           a.serverHost == b.serverHost && a.serverPort == b.serverPort && a.tokenRef == b.tokenRef &&
           a.tls == b.tls && a.egress == b.egress && a.nodeId == b.nodeId && a.proxies == b.proxies &&
           a.visitors == b.visitors;
}

bool IsFrpTunnelIdShaped(const std::string& s) { return IdShaped(s, 'p'); }

// The node id grammar, under its own name: what matters here is that nothing in it means
// anything in TOML, in a Go template or in a path.
bool IsFrpName(const std::string& s) { return IsNodeIdShaped(s); }

bool IsFrpcPath(const std::string& p) {
    if (p.size() > kMaxFrpcPathBytes || p.size() < 4 || !IsUtf8(p) || HasControl(p)) return false;
    const char d = p[0];
    if (!((d >= 'A' && d <= 'Z') || (d >= 'a' && d <= 'z')) || p[1] != ':' || p[2] != '\\') return false;
    if (p.find_first_of("\"<>|?*/:", 2) != std::string::npos) return false;
    size_t start = 3;
    std::string last;
    for (;;) {
        const size_t end = p.find('\\', start);
        last = p.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (last.empty() || last == "." || last == "..") return false;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    if (last.size() < 5) return false;  // at least x.exe
    std::string ext = last.substr(last.size() - 4);
    for (char& c : ext) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return ext == ".exe";
}

bool IsValidFrpSecret(const std::string& s) {
    return s.size() <= kMaxFrpSecretBytes && IsUtf8(s) && !HasControl(s);
}

std::string ParseFrpTunnel(const json& j, FrpTunnel* out) {
    if (!j.is_object()) return ssh_cfg_err::kBadTunnel;
    FrpTunnel t;
    if (JsonHas(j, "id") && !JsonGetString(j, "id", &t.id)) return ssh_cfg_err::kBadTunnelId;
    if (!JsonGetString(j, "name", &t.name)) return rule_err::kBadName;
    if (JsonHas(j, "enabled") && !JsonGetBool(j, "enabled", &t.enabled)) return rule_err::kBadEnabled;
    if (!JsonGetString(j, "frpcPath", &t.frpcPath)) return frp_cfg_err::kBadFrpcPath;
    const auto server = j.find("server");
    if (server == j.end() || !server->is_object()) return ssh_cfg_err::kBadServer;
    if (!JsonGetString(*server, "host", &t.serverHost)) return ssh_cfg_err::kBadServer;
    if (JsonHas(*server, "port") && !GetPort(*server, "port", &t.serverPort)) return ssh_cfg_err::kBadServerPort;
    if (JsonHas(j, "tokenRef") && !JsonGetString(j, "tokenRef", &t.tokenRef)) return frp_cfg_err::kBadTokenRef;
    if (JsonHas(j, "tls") && !JsonGetBool(j, "tls", &t.tls)) return frp_cfg_err::kBadTls;
    const std::string egress = ParseEgress(j, &t.egress, &t.nodeId);
    if (!egress.empty()) return egress;
    if (JsonHas(j, "proxies")) {
        if (!j["proxies"].is_array()) return frp_cfg_err::kBadProxies;
        for (const json& pj : j["proxies"]) {
            FrpProxy p;
            const std::string code = ParseProxy(pj, &p);
            if (!code.empty()) return code;
            t.proxies.push_back(std::move(p));
        }
    }
    if (JsonHas(j, "visitors")) {
        if (!j["visitors"].is_array()) return frp_cfg_err::kBadVisitors;
        for (const json& vj : j["visitors"]) {
            FrpVisitor v;
            const std::string code = ParseVisitor(vj, &v);
            if (!code.empty()) return code;
            t.visitors.push_back(std::move(v));
        }
    }
    *out = std::move(t);
    return std::string();
}

json FrpTunnelToJson(const FrpTunnel& t) {
    json j = json::object();
    j["id"] = t.id;
    j["name"] = t.name;
    j["enabled"] = t.enabled;
    j["frpcPath"] = t.frpcPath;
    j["server"] = json{{"host", t.serverHost}, {"port", t.serverPort}};
    if (!t.tokenRef.empty()) j["tokenRef"] = t.tokenRef;
    j["tls"] = t.tls;
    j["egress"] = EgressToJson(t.egress, t.nodeId);
    j["proxies"] = json::array();
    for (const FrpProxy& p : t.proxies) {
        json pj = json{{"name", p.name}, {"type", FrpProxyTypeName(p.type)}};
        pj["local"] = json{{"host", p.localHost}, {"port", p.localPort}};
        if (HasRemotePort(p.type)) pj["remotePort"] = p.remotePort;
        if (HasDomains(p.type)) {
            pj["customDomains"] = p.customDomains;
            pj["subdomain"] = p.subdomain;
        }
        if (HasSecret(p.type)) pj["secretRef"] = p.secretRef;
        j["proxies"].push_back(std::move(pj));
    }
    j["visitors"] = json::array();
    for (const FrpVisitor& v : t.visitors) {
        json vj = json{{"name", v.name}, {"type", FrpProxyTypeName(v.type)}, {"serverName", v.serverName}};
        vj["secretRef"] = v.secretRef;
        vj["listen"] = json{{"addr", v.listenAddr}, {"port", v.listenPort}};
        vj["lanAck"] = v.lanAck;
        j["visitors"].push_back(std::move(vj));
    }
    return j;
}

std::string ValidateStoredFrpTunnel(const FrpTunnel& t) {
    return Validate(t, nullptr, [](const FrpVisitor&) { return false; });
}

std::string ValidateFrpTunnelChange(const FrpTunnel* before, const FrpTunnel& after,
                                    const std::vector<std::string>& localAddrs) {
    return Validate(after, &localAddrs, [before](const FrpVisitor& v) {
        if (!before) return true;
        for (const FrpVisitor& b : before->visitors) {
            if (b.name == v.name && b.listenAddr == v.listenAddr) return false;
        }
        return true;
    });
}

std::string ValidateFrpSet(const std::vector<FrpTunnel>& tunnels, std::string* offendingId) {
    auto fail = [&](const char* code, const std::string& id) {
        if (offendingId) *offendingId = id;
        return std::string(code);
    };
    if (tunnels.size() > kMaxFrpTunnels) return fail(frp_cfg_err::kTooManyFrp, tunnels[kMaxFrpTunnels].id);
    for (size_t i = 0; i < tunnels.size(); ++i) {
        for (size_t k = 0; k < i; ++k) {
            if (tunnels[k].id == tunnels[i].id) return fail(rule_err::kDuplicateId, tunnels[i].id);
        }
    }
    return std::string();
}

std::string NewFrpTunnelId() {
    const std::string h = RandomHex(8);
    return h.empty() ? std::string() : "p_" + h;
}

}  // namespace pf
