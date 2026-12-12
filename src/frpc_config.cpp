#include "frpc_config.h"

#include "ssh_tunnels.h"  // IsSecretRefShaped

#include <windows.h>

#include <algorithm>

namespace pf {

namespace {

std::string Quoted(const std::string& s) { return "\"" + s + "\""; }
std::string FromEnv(const std::string& name) { return "{{ printf \"%q\" .Envs." + name + " }}"; }

int CompareNames(const std::wstring& a, const std::wstring& b) {
    return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE);
}

// The name of "NAME=value". The per-drive entries ("=C:=C:\dir") begin with '='.
std::wstring EnvName(const std::wstring& entry) { return entry.substr(0, entry.find(L'=', 1)); }

bool HasPrefixNoCase(const std::wstring& s, const std::wstring& prefix) {
    return s.size() >= prefix.size() && CompareNames(s.substr(0, prefix.size()), prefix) == CSTR_EQUAL;
}

bool IsDropped(const std::wstring& name) {
    if (HasPrefixNoCase(name, L"GHOST_") || HasPrefixNoCase(name, L"PF_FRP_")) return true;
    for (const wchar_t* p : {L"http_proxy", L"https_proxy", L"all_proxy", L"no_proxy"}) {
        if (CompareNames(name, p) == CSTR_EQUAL) return true;
    }
    return false;
}

}  // namespace

std::string FrpcSecretEnvName(const std::string& ref) {
    return IsSecretRefShaped(ref) ? "PF_FRP_S_" + ref.substr(2) : std::string();
}

std::string FrpcToml(const FrpTunnel& t, int relayPort, int adminPort) {
    std::string s;
    const auto line = [&s](const std::string& key, const std::string& value) { s += key + " = " + value + "\n"; };
    line("serverAddr", Quoted("127.0.0.1"));
    line("serverPort", std::to_string(relayPort));
    // Written although it is the default: the manager reads a failed first login as frpc's exit.
    line("loginFailExit", "true");
    if (!t.tokenRef.empty()) line("auth.token", FromEnv(kFrpcEnvToken));
    line("transport.tls.enable", t.tls ? "true" : "false");
    line("webServer.addr", Quoted("127.0.0.1"));
    line("webServer.port", std::to_string(adminPort));
    line("webServer.user", FromEnv(kFrpcEnvAdminUser));
    line("webServer.password", FromEnv(kFrpcEnvAdminPass));
    line("log.to", Quoted("./frpc.log"));
    line("log.level", Quoted("warn"));
    line("log.maxDays", "1");
    for (const FrpProxy& p : t.proxies) {
        s += "\n[[proxies]]\n";
        line("name", Quoted(p.name));
        line("type", Quoted(FrpProxyTypeName(p.type)));
        line("localIP", Quoted(p.localHost));
        line("localPort", std::to_string(p.localPort));
        if (p.remotePort != 0) line("remotePort", std::to_string(p.remotePort));
        if (!p.customDomains.empty()) {
            std::string list;
            for (const std::string& d : p.customDomains) list += (list.empty() ? "" : ", ") + Quoted(d);
            line("customDomains", "[" + list + "]");
        }
        if (!p.subdomain.empty()) line("subdomain", Quoted(p.subdomain));
        if (!p.secretRef.empty()) line("secretKey", FromEnv(FrpcSecretEnvName(p.secretRef)));
    }
    for (const FrpVisitor& v : t.visitors) {
        s += "\n[[visitors]]\n";
        line("name", Quoted(v.name));
        line("type", Quoted(FrpProxyTypeName(v.type)));
        line("serverName", Quoted(v.serverName));
        line("secretKey", FromEnv(FrpcSecretEnvName(v.secretRef)));
        line("bindAddr", Quoted(v.listenAddr));
        line("bindPort", std::to_string(v.listenPort));
    }
    return s;
}

std::vector<wchar_t> FrpcEnvironment(const std::vector<std::wstring>& base,
                                     const std::map<std::wstring, std::wstring>& add) {
    std::vector<std::wstring> all;
    for (const std::wstring& e : base) {
        if (e.empty() || IsDropped(EnvName(e))) continue;
        all.push_back(e);
    }
    for (const auto& kv : add) all.push_back(kv.first + L"=" + kv.second);
    std::sort(all.begin(), all.end(), [](const std::wstring& a, const std::wstring& b) {
        return CompareNames(EnvName(a), EnvName(b)) == CSTR_LESS_THAN;
    });
    std::vector<wchar_t> block;
    for (const std::wstring& e : all) {
        block.insert(block.end(), e.begin(), e.end());
        block.push_back(L'\0');
    }
    if (block.empty()) block.push_back(L'\0');
    block.push_back(L'\0');
    for (std::wstring& e : all) {  // `add` is secrets
        if (!e.empty()) SecureZeroMemory(e.data(), e.size() * sizeof(wchar_t));
    }
    return block;
}

bool ParseFrpcVersion(const std::string& out, int v[3]) {
    size_t i = !out.empty() && out[0] == 'v' ? 1 : 0;
    for (int part = 0; part < 3; ++part) {
        if (part > 0) {
            if (i >= out.size() || out[i] != '.') return false;
            ++i;
        }
        const size_t start = i;
        int n = 0;
        while (i < out.size() && out[i] >= '0' && out[i] <= '9') {
            if (i - start >= 6) return false;
            n = n * 10 + (out[i] - '0');
            ++i;
        }
        if (i == start) return false;
        v[part] = n;
    }
    return true;
}

bool FrpcVersionOk(const int v[3]) {
    for (int i = 0; i < 3; ++i) {
        if (v[i] != kMinFrpcVersion[i]) return v[i] > kMinFrpcVersion[i];
    }
    return true;
}

bool ParseFrpcStatus(const std::string& body, std::vector<FrpProxyState>* out) {
    out->clear();
    const json j = ParseJsonNoThrow(body);
    if (j.is_null()) return true;
    if (!j.is_object()) return false;
    for (const auto& type : j.items()) {
        if (!type.value().is_array()) continue;
        for (const json& p : type.value()) {
            FrpProxyState s;
            if (!JsonGetString(p, "name", &s.name) || !JsonGetString(p, "status", &s.status)) continue;
            JsonGetString(p, "err", &s.err);
            out->push_back(std::move(s));
        }
    }
    return true;
}

std::string ClassifyFrpcLog(const std::string& tail) {
    // frps' own sentence, which frpc repeats: "token in login doesn't match token from configuration".
    return tail.find("token in login doesn't match") != std::string::npos ? frp_run_err::kLoginFailed : "";
}

std::set<std::string> FrpSecretRefs(const FrpTunnel& t) {
    std::set<std::string> refs;
    if (!t.tokenRef.empty()) refs.insert(t.tokenRef);
    for (const FrpProxy& p : t.proxies) {
        if (!p.secretRef.empty()) refs.insert(p.secretRef);
    }
    for (const FrpVisitor& v : t.visitors) refs.insert(v.secretRef);
    return refs;
}

bool CanReloadFrpc(const FrpTunnel& running, const FrpTunnel& next, const std::set<std::string>& refsInEnv) {
    FrpTunnel same = next;
    same.name = running.name;
    same.proxies = running.proxies;
    same.visitors = running.visitors;
    if (same != running) return false;
    for (const std::string& ref : FrpSecretRefs(next)) {
        if (refsInEnv.count(ref) == 0) return false;
    }
    return true;
}

}  // namespace pf
