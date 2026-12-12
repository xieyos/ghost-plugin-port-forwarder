// Field helpers the SSH and the FRP tunnel models share (ssh_tunnels.cpp, frp_tunnels.cpp).
#pragma once

#include "json_util.h"
#include "rules.h"

#include <string>
#include <vector>

namespace pf {
namespace tunnel_fields {

inline bool PortInRange(int p) { return p >= 1 && p <= 65535; }

// ^<prefix>_[0-9a-f]{16}$
inline bool IdShaped(const std::string& s, char prefix) {
    if (s.size() != 18 || s[0] != prefix || s[1] != '_') return false;
    for (size_t i = 2; i < s.size(); ++i) {
        const char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

// A port field: present and an integer. Out of range reads as -1 (then fails validation).
inline bool GetPort(const json& obj, const char* key, int* out) {
    long long v = 0;
    if (!JsonGetInt64(obj, key, &v)) return false;
    *out = (v < 0 || v > 65535) ? -1 : static_cast<int>(v);
    return true;
}

inline bool Contains(const std::vector<std::string>& v, const std::string& s) {
    for (const auto& x : v) {
        if (x == s) return true;
    }
    return false;
}

// "egress" of a tunnel: absent = direct. "" or bad_egress / bad_node_id. nodeId is read only
// for kind "node".
inline std::string ParseEgress(const json& j, EgressKind* egress, std::string* nodeId) {
    if (!JsonHas(j, "egress")) return std::string();
    const json& e = j["egress"];
    std::string kind;
    if (!JsonGetString(e, "kind", &kind)) return rule_err::kBadEgress;
    if (kind == "direct") {
        *egress = EgressKind::Direct;
    } else if (kind == "active") {
        *egress = EgressKind::Active;
    } else if (kind == "node") {
        *egress = EgressKind::Node;
        if (!JsonGetString(e, "nodeId", nodeId)) return rule_err::kBadNodeId;
    } else {
        return rule_err::kBadEgress;
    }
    return std::string();
}

inline json EgressToJson(EgressKind egress, const std::string& nodeId) {
    json e = json{{"kind", EgressKindName(egress)}};
    if (egress == EgressKind::Node) e["nodeId"] = nodeId;
    return e;
}

inline std::string ValidateEgress(EgressKind egress, const std::string& nodeId) {
    switch (egress) {
        case EgressKind::Direct:
        case EgressKind::Active:
            return nodeId.empty() ? std::string() : std::string(rule_err::kBadNodeId);
        case EgressKind::Node:
            return IsNodeIdShaped(nodeId) ? std::string() : std::string(rule_err::kBadNodeId);
        default:
            return rule_err::kBadEgress;
    }
}

}  // namespace tunnel_fields
}  // namespace pf
