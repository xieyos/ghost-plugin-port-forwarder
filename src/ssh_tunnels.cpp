#include "ssh_tunnels.h"

#include "random_hex.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstring>

namespace pf {

namespace {

bool PortInRange(int p) { return p >= 1 && p <= 65535; }

bool IdShaped(const std::string& s, char prefix) {
    if (s.size() != 18 || s[0] != prefix || s[1] != '_') return false;
    for (size_t i = 2; i < s.size(); ++i) {
        const char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

// A port field: present and an integer. Out of int range reads as -1 (then fails validation).
bool GetPort(const json& obj, const char* key, int* out) {
    long long v = 0;
    if (!JsonGetInt64(obj, key, &v)) return false;
    *out = (v < 0 || v > 65535) ? -1 : static_cast<int>(v);
    return true;
}

std::string ParseForward(const json& j, SshForward* out) {
    if (!j.is_object()) return ssh_cfg_err::kBadForward;
    SshForward f;
    if (JsonHas(j, "id") && !JsonGetString(j, "id", &f.id)) return ssh_cfg_err::kBadForwardId;
    std::string dir;
    if (!JsonGetString(j, "dir", &dir)) return ssh_cfg_err::kBadForward;
    const bool local = dir == "local";
    if (!local && dir != "remote") return ssh_cfg_err::kBadForward;
    f.dir = local ? SshForwardDir::Local : SshForwardDir::Remote;
    const char* endpoint = local ? "listen" : "bind";
    const auto ep = j.find(endpoint);
    if (ep == j.end() || !ep->is_object()) return local ? rule_err::kBadListenAddr : ssh_cfg_err::kBadBind;
    if (!JsonGetString(*ep, "addr", &f.addr)) return local ? rule_err::kBadListenAddr : ssh_cfg_err::kBadBind;
    if (!GetPort(*ep, "port", &f.port)) return local ? rule_err::kBadListenPort : ssh_cfg_err::kBadBind;
    const auto target = j.find("target");
    if (target == j.end() || !target->is_object()) return rule_err::kBadHost;
    if (!JsonGetString(*target, "host", &f.targetHost)) return rule_err::kBadHost;
    if (!GetPort(*target, "port", &f.targetPort)) return rule_err::kBadRemotePort;
    if (local && JsonHas(j, "lanAck") && !JsonGetBool(j, "lanAck", &f.lanAck)) return rule_err::kBadLanAck;
    *out = std::move(f);
    return std::string();
}

json ForwardToJson(const SshForward& f) {
    json j = json::object();
    j["id"] = f.id;
    if (f.dir == SshForwardDir::Local) {
        j["dir"] = "local";
        j["listen"] = json{{"addr", f.addr}, {"port", f.port}};
        j["target"] = json{{"host", f.targetHost}, {"port", f.targetPort}};
        j["lanAck"] = f.lanAck;
    } else {
        j["dir"] = "remote";
        j["bind"] = json{{"addr", f.addr}, {"port", f.port}};
        j["target"] = json{{"host", f.targetHost}, {"port", f.targetPort}};
    }
    return j;
}

bool Contains(const std::vector<std::string>& v, const std::string& s) {
    for (const auto& x : v) {
        if (x == s) return true;
    }
    return false;
}

// needsMembership(f): whether a local forward's listen address must be one of localAddrs.
template <typename NeedsMembership>
std::string Validate(const SshTunnel& t, const std::vector<std::string>* localAddrs, NeedsMembership needsMembership) {
    if (!IsSshTunnelIdShaped(t.id)) return ssh_cfg_err::kBadTunnelId;
    if (!IsValidRuleName(t.name)) return rule_err::kBadName;
    if (!IsValidRemoteHost(t.serverHost)) return ssh_cfg_err::kBadServer;
    if (!PortInRange(t.serverPort)) return ssh_cfg_err::kBadServerPort;
    if (!IsValidSshUser(t.user)) return ssh_cfg_err::kBadUser;
    if (!IsSecretRefShaped(t.secretRef)) return ssh_cfg_err::kBadAuth;
    if (!t.passphraseRef.empty()) {
        if (t.authKind != SshAuthKind::Key || !IsSecretRefShaped(t.passphraseRef)) return ssh_cfg_err::kBadAuth;
    }
    switch (t.egress) {
        case EgressKind::Direct:
        case EgressKind::Active:
            if (!t.nodeId.empty()) return rule_err::kBadNodeId;
            break;
        case EgressKind::Node:
            if (!IsNodeIdShaped(t.nodeId)) return rule_err::kBadNodeId;
            break;
        default:
            return rule_err::kBadEgress;
    }
    if (t.forwards.size() > kMaxForwardsPerTunnel) return ssh_cfg_err::kBadForwards;
    for (const SshForward& f : t.forwards) {
        if (!IsForwardIdShaped(f.id)) return ssh_cfg_err::kBadForwardId;
        if (f.dir == SshForwardDir::Local) {
            if (!IsStrictIPv4(f.addr)) return rule_err::kBadListenAddr;
            if (localAddrs && needsMembership(f) && f.addr != kLoopbackAddr && f.addr != kAnyAddr &&
                !Contains(*localAddrs, f.addr)) {
                return rule_err::kListenAddrNotLocal;
            }
            if (!PortInRange(f.port)) return rule_err::kBadListenPort;
            if (f.addr != kLoopbackAddr && !f.lanAck) return rule_err::kLanAckRequired;
            if (!IsValidRemoteHost(f.targetHost)) return rule_err::kBadHost;
            if (!PortInRange(f.targetPort)) return rule_err::kBadRemotePort;
        } else {
            if (!IsStrictIPv4(f.addr) || !PortInRange(f.port)) return ssh_cfg_err::kBadBind;
            if (!IsStrictIPv4(f.targetHost) && !IsIPv6Literal(f.targetHost)) return ssh_cfg_err::kTargetNotIp;
            if (!IsLocalTargetIp(f.targetHost)) return ssh_cfg_err::kTargetNotLocal;
            if (!PortInRange(f.targetPort)) return rule_err::kBadRemotePort;
        }
    }
    for (size_t i = 0; i < t.forwards.size(); ++i) {
        const SshForward& a = t.forwards[i];
        if (a.dir != SshForwardDir::Remote) continue;
        for (size_t k = 0; k < i; ++k) {
            const SshForward& b = t.forwards[k];
            if (b.dir == SshForwardDir::Remote && ListenEndpointsOverlap(a.addr, a.port, b.addr, b.port)) {
                return ssh_cfg_err::kRemoteConflict;
            }
        }
    }
    return std::string();
}

}  // namespace

bool operator==(const SshForward& a, const SshForward& b) {
    return a.id == b.id && a.dir == b.dir && a.addr == b.addr && a.port == b.port && a.targetHost == b.targetHost &&
           a.targetPort == b.targetPort && a.lanAck == b.lanAck;
}

bool operator==(const SshTunnel& a, const SshTunnel& b) {
    return a.id == b.id && a.name == b.name && a.enabled == b.enabled && a.serverHost == b.serverHost &&
           a.serverPort == b.serverPort && a.user == b.user && a.authKind == b.authKind &&
           a.secretRef == b.secretRef && a.passphraseRef == b.passphraseRef && a.egress == b.egress &&
           a.nodeId == b.nodeId && a.forwards == b.forwards;
}

bool IsSshTunnelIdShaped(const std::string& s) { return IdShaped(s, 's'); }
bool IsForwardIdShaped(const std::string& s) { return IdShaped(s, 'f'); }
bool IsSecretRefShaped(const std::string& s) { return IdShaped(s, 'k'); }

bool IsValidSshUser(const std::string& s) {
    if (s.empty() || s.size() > 255) return false;
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7F) return false;
    }
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0) > 0;
}

bool IsLocalTargetIp(const std::string& ip) {
    if (IsStrictIPv4(ip)) {
        IN_ADDR a = {};
        if (InetPtonA(AF_INET, ip.c_str(), &a) != 1) return false;
        const unsigned char* b = reinterpret_cast<const unsigned char*>(&a);
        return b[0] == 127 || b[0] == 10 || (b[0] == 172 && (b[1] & 0xF0) == 16) || (b[0] == 192 && b[1] == 168);
    }
    if (IsIPv6Literal(ip)) {
        IN6_ADDR a = {};
        if (InetPtonA(AF_INET6, ip.c_str(), &a) != 1) return false;
        static const unsigned char kLoopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        return std::memcmp(a.u.Byte, kLoopback, 16) == 0 || (a.u.Byte[0] & 0xFE) == 0xFC;
    }
    return false;
}

std::string ParseSshTunnel(const json& j, SshTunnel* out) {
    if (!j.is_object()) return ssh_cfg_err::kBadTunnel;
    SshTunnel t;
    if (JsonHas(j, "id") && !JsonGetString(j, "id", &t.id)) return ssh_cfg_err::kBadTunnelId;
    if (!JsonGetString(j, "name", &t.name)) return rule_err::kBadName;
    if (JsonHas(j, "enabled") && !JsonGetBool(j, "enabled", &t.enabled)) return rule_err::kBadEnabled;
    const auto server = j.find("server");
    if (server == j.end() || !server->is_object()) return ssh_cfg_err::kBadServer;
    if (!JsonGetString(*server, "host", &t.serverHost)) return ssh_cfg_err::kBadServer;
    if (JsonHas(*server, "port") && !GetPort(*server, "port", &t.serverPort)) return ssh_cfg_err::kBadServerPort;
    if (!JsonGetString(j, "user", &t.user)) return ssh_cfg_err::kBadUser;
    const auto auth = j.find("auth");
    if (auth == j.end() || !auth->is_object()) return ssh_cfg_err::kBadAuth;
    std::string kind;
    if (!JsonGetString(*auth, "kind", &kind)) return ssh_cfg_err::kBadAuth;
    if (kind == "password") {
        t.authKind = SshAuthKind::Password;
    } else if (kind == "key") {
        t.authKind = SshAuthKind::Key;
    } else {
        return ssh_cfg_err::kBadAuth;
    }
    if (JsonHas(*auth, "secretRef") && !JsonGetString(*auth, "secretRef", &t.secretRef)) return ssh_cfg_err::kBadAuth;
    if (JsonHas(*auth, "passphraseRef") && !JsonGetString(*auth, "passphraseRef", &t.passphraseRef)) {
        return ssh_cfg_err::kBadAuth;
    }
    if (JsonHas(j, "egress")) {
        const json& e = j["egress"];
        std::string ek;
        if (!JsonGetString(e, "kind", &ek)) return rule_err::kBadEgress;
        if (ek == "direct") {
            t.egress = EgressKind::Direct;
        } else if (ek == "active") {
            t.egress = EgressKind::Active;
        } else if (ek == "node") {
            t.egress = EgressKind::Node;
            if (!JsonGetString(e, "nodeId", &t.nodeId)) return rule_err::kBadNodeId;
        } else {
            return rule_err::kBadEgress;
        }
    }
    if (JsonHas(j, "forwards")) {
        const json& fw = j["forwards"];
        if (!fw.is_array()) return ssh_cfg_err::kBadForwards;
        for (const json& f : fw) {
            SshForward parsed;
            const std::string code = ParseForward(f, &parsed);
            if (!code.empty()) return code;
            t.forwards.push_back(std::move(parsed));
        }
    }
    *out = std::move(t);
    return std::string();
}

json SshTunnelToJson(const SshTunnel& t) {
    json j = json::object();
    j["id"] = t.id;
    j["name"] = t.name;
    j["enabled"] = t.enabled;
    j["server"] = json{{"host", t.serverHost}, {"port", t.serverPort}};
    j["user"] = t.user;
    json auth = json{{"kind", t.authKind == SshAuthKind::Key ? "key" : "password"}, {"secretRef", t.secretRef}};
    if (!t.passphraseRef.empty()) auth["passphraseRef"] = t.passphraseRef;
    j["auth"] = auth;
    json egress = json{{"kind", EgressKindName(t.egress)}};
    if (t.egress == EgressKind::Node) egress["nodeId"] = t.nodeId;
    j["egress"] = egress;
    json fw = json::array();
    for (const SshForward& f : t.forwards) fw.push_back(ForwardToJson(f));
    j["forwards"] = fw;
    return j;
}

std::string ValidateStoredSshTunnel(const SshTunnel& t) {
    return Validate(t, nullptr, [](const SshForward&) { return false; });
}

std::string ValidateSshTunnelChange(const SshTunnel* before, const SshTunnel& after,
                                    const std::vector<std::string>& localAddrs) {
    return Validate(after, &localAddrs, [before](const SshForward& f) {
        if (!before) return true;
        for (const SshForward& b : before->forwards) {
            if (b.id == f.id && b.dir == SshForwardDir::Local && b.addr == f.addr) return false;
        }
        return true;
    });
}

std::string ValidateSshSet(const std::vector<SshTunnel>& tunnels, std::string* offendingId) {
    auto fail = [&](const char* code, const std::string& id) {
        if (offendingId) *offendingId = id;
        return std::string(code);
    };
    if (tunnels.size() > kMaxSshTunnels) return fail(ssh_cfg_err::kTooManyTunnels, tunnels[kMaxSshTunnels].id);
    for (size_t i = 0; i < tunnels.size(); ++i) {
        for (size_t k = 0; k < i; ++k) {
            if (tunnels[k].id == tunnels[i].id) return fail(rule_err::kDuplicateId, tunnels[i].id);
        }
    }
    for (size_t i = 0; i < tunnels.size(); ++i) {
        for (size_t fi = 0; fi < tunnels[i].forwards.size(); ++fi) {
            const std::string& id = tunnels[i].forwards[fi].id;
            for (size_t k = 0; k <= i; ++k) {
                const size_t end = k == i ? fi : tunnels[k].forwards.size();
                for (size_t fk = 0; fk < end; ++fk) {
                    if (tunnels[k].forwards[fk].id == id) return fail(rule_err::kDuplicateId, tunnels[i].id);
                }
            }
        }
    }
    for (size_t i = 0; i < tunnels.size(); ++i) {
        if (!tunnels[i].enabled) continue;
        const std::vector<SshForward>& own = tunnels[i].forwards;
        for (size_t ai = 0; ai < own.size(); ++ai) {
            if (own[ai].dir != SshForwardDir::Local) continue;
            for (size_t bi = 0; bi < ai; ++bi) {
                if (own[bi].dir == SshForwardDir::Local &&
                    ListenEndpointsOverlap(own[ai].addr, own[ai].port, own[bi].addr, own[bi].port)) {
                    return fail(rule_err::kListenConflict, tunnels[i].id);
                }
            }
        }
        for (size_t k = 0; k < i; ++k) {
            if (!tunnels[k].enabled) continue;
            for (const SshForward& a : tunnels[i].forwards) {
                if (a.dir != SshForwardDir::Local) continue;
                for (const SshForward& b : tunnels[k].forwards) {
                    if (b.dir == SshForwardDir::Local && ListenEndpointsOverlap(a.addr, a.port, b.addr, b.port)) {
                        return fail(rule_err::kListenConflict, tunnels[i].id);
                    }
                }
            }
        }
    }
    return std::string();
}

std::string ValidateListenAcross(const std::vector<Rule>& rules, const std::vector<SshTunnel>& tunnels,
                                 std::string* offendingId) {
    for (const SshTunnel& t : tunnels) {
        if (!t.enabled) continue;
        for (const SshForward& f : t.forwards) {
            if (f.dir != SshForwardDir::Local) continue;
            for (const Rule& r : rules) {
                if (!r.enabled || r.proto != Proto::Tcp) continue;
                if (ListenEndpointsOverlap(r.listenAddr, r.listenPort, f.addr, f.port)) {
                    if (offendingId) *offendingId = t.id;
                    return rule_err::kListenConflict;
                }
            }
        }
    }
    return std::string();
}

std::string ParseTunnelDocument(const json& doc, std::vector<SshTunnel>* out) {
    if (!doc.is_object()) return rule_err::kBadDocument;
    long long v = 0;
    if (!JsonGetInt64(doc, "v", &v) || v != 1) return rule_err::kBadVersion;
    std::vector<SshTunnel> parsed;
    const auto ssh = doc.find("ssh");
    if (ssh != doc.end()) {
        if (!ssh->is_array()) return rule_err::kBadDocument;
        if (ssh->size() > kMaxSshTunnels) return ssh_cfg_err::kTooManyTunnels;
        for (const json& j : *ssh) {
            SshTunnel t;
            std::string code = ParseSshTunnel(j, &t);
            if (code.empty()) code = ValidateStoredSshTunnel(t);
            if (!code.empty()) return code;
            parsed.push_back(std::move(t));
        }
    }
    const std::string code = ValidateSshSet(parsed);
    if (!code.empty()) return code;
    *out = std::move(parsed);
    return std::string();
}

json TunnelDocumentToJson(const std::vector<SshTunnel>& tunnels) {
    json list = json::array();
    for (const SshTunnel& t : tunnels) list.push_back(SshTunnelToJson(t));
    return json{{"v", 1}, {"ssh", list}};
}

std::string NewTunnelId() {
    const std::string h = RandomHex(8);
    return h.empty() ? std::string() : "s_" + h;
}
std::string NewForwardId() {
    const std::string h = RandomHex(8);
    return h.empty() ? std::string() : "f_" + h;
}
std::string NewSecretRef() {
    const std::string h = RandomHex(8);
    return h.empty() ? std::string() : "k_" + h;
}

}  // namespace pf
