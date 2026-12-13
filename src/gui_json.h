// What gui_view.cpp and gui_tunnels.cpp share: reading api/state without ever throwing on it,
// and the small conversions between a form's text and JSON.
#pragma once

#include "gui_view.h"
#include "json_util.h"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace pf {
namespace gui_json {

using Pair = std::pair<const char*, const char*>;  // zh, en

inline const char* Pick(const Pair& p, GuiLang lang) { return lang == GuiLang::Zh ? p.first : p.second; }

// "{a}" -> value, for every pair.
inline std::string Fill(std::string s, const std::vector<std::pair<const char*, std::string>>& vars) {
    for (const auto& v : vars) {
        const std::string key = std::string("{") + v.first + "}";
        size_t at = 0;
        while ((at = s.find(key, at)) != std::string::npos) {
            s.replace(at, key.size(), v.second);
            at += v.second.size();
        }
    }
    return s;
}

inline std::string Str(const json& obj, const char* key) {
    std::string s;
    JsonGetString(obj, key, &s);
    return s;
}

inline bool Bool(const json& obj, const char* key, bool absent = false) {
    if (!obj.is_object()) return absent;
    auto it = obj.find(key);
    return it != obj.end() && it->is_boolean() ? it->get<bool>() : absent;
}

inline uint64_t U64(const json& obj, const char* key) {
    long long v = 0;
    return JsonGetInt64(obj, key, &v) && v > 0 ? static_cast<uint64_t>(v) : 0;
}

inline const json& Obj(const json& obj, const char* key) {
    static const json empty = json::object();
    if (!obj.is_object()) return empty;
    auto it = obj.find(key);
    return it != obj.end() && it->is_object() ? *it : empty;
}

inline const json& Arr(const json& obj, const char* key) {
    static const json empty = json::array();
    if (!obj.is_object()) return empty;
    auto it = obj.find(key);
    return it != obj.end() && it->is_array() ? *it : empty;
}

// A port or a limit as the page shows it: the integer, or "" when absent.
inline std::string IntText(const json& obj, const char* key) {
    long long v = 0;
    return JsonGetInt64(obj, key, &v) ? std::to_string(v) : std::string();
}

// An IPv6 literal is written in brackets before its port, so that "::1:80" is not read as one
// address.
inline std::string HostPort(const std::string& host, const std::string& port) {
    return (host.find(':') != std::string::npos ? "[" + host + "]" : host) + ":" + port;
}

inline std::string EgressText(const json& egress, GuiLang lang) {
    const std::string kind = Str(egress, "kind");
    if (kind == "active") return Pick({"Ghost 激活节点", "Ghost active node"}, lang);
    if (kind == "node") return Pick({"节点：", "Node: "}, lang) + Str(egress, "nodeId");
    return Pick({"直连", "Direct"}, lang);
}

// The GuiChoice value of an egress, and back.
inline std::string EgressValue(const json& egress) {
    const std::string kind = Str(egress, "kind");
    return kind == "active" ? "active" : kind == "node" ? "node:" + Str(egress, "nodeId") : "direct";
}
inline json EgressOf(const std::string& value) {
    if (value == "active") return json{{"kind", "active"}};
    if (value.compare(0, 5, "node:") == 0) return json{{"kind", "node"}, {"nodeId", value.substr(5)}};
    return json{{"kind", "direct"}};
}

inline std::string Trim(const std::string& s) {
    const char* ws = " \t\r\n";
    const size_t b = s.find_first_not_of(ws);
    if (b == std::string::npos) return std::string();
    const size_t e = s.find_last_not_of(ws);
    return s.substr(b, e - b + 1);
}

// The page's num(): an integer when the field holds one, else the field's text.
inline json NumberField(const std::string& raw) {
    const std::string t = Trim(raw);
    if (t.empty() || t.size() > 18) return json(t);
    for (char c : t) {
        if (c < '0' || c > '9') return json(t);
    }
    return json(std::stoll(t));  // at most 18 digits: always fits
}

}  // namespace gui_json
}  // namespace pf
