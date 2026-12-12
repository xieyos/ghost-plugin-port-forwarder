// What frpc is told, and what it says: its configuration text, its environment, and the
// reading of its version, status and log. Pure logic.
//
// - frpc never learns the real server: serverAddr is 127.0.0.1 and serverPort the hidden relay
//   (frp_relay.h).
// - No secret is ever in the file. frpc renders its configuration as a Go template before it
//   parses it, with the process environment as .Envs, so each secret is written as
//   {{ printf "%q" .Envs.NAME }}. The %q matters: a bare {{ .Envs.NAME }} would paste the value
//   into TOML text, where a quote or a backslash in a token breaks the file or adds a setting.
//   What %q prints is valid TOML for every secret IsValidFrpSecret accepts.
// - Everything else in the file is a number, a boolean, or a string of a grammar that has no
//   character with a meaning in TOML or in a template (IsFrpName, host names, IP literals).
// - log.to is relative: frpc runs in its own directory (frp_manager.h). Level "warn": at "info"
//   frpc logs the address of everyone who connects.
#pragma once

#include "frp_tunnels.h"

#include <map>
#include <set>
#include <string>
#include <vector>

namespace pf {

namespace frp_run_err {
constexpr const char* kMissing = "frpc_missing";           // no such file
constexpr const char* kTooOld = "frpc_too_old";            // older than kMinFrpcVersion, or no version at all
constexpr const char* kStartFailed = "frpc_start_failed";  // CreateProcess refused; detail: the Win32 error
constexpr const char* kExited = "frpc_exited";             // detail: the exit code
constexpr const char* kNoAdmin = "frpc_no_admin";          // its admin interface never came up (the port was taken)
constexpr const char* kLoginFailed = "frp_login_failed";   // frps refused the token
constexpr const char* kUnreachable = "frp_unreachable";    // the direct connection to frps failed
}  // namespace frp_run_err

// The oldest frpc this was run against. Lower versions may differ in settings and in the admin API.
constexpr int kMinFrpcVersion[3] = {0, 72, 0};

constexpr const char* kFrpcEnvToken = "PF_FRP_TOKEN";
constexpr const char* kFrpcEnvAdminUser = "PF_FRP_ADMIN_USER";
constexpr const char* kFrpcEnvAdminPass = "PF_FRP_ADMIN_PASS";
// "PF_FRP_S_" + the ref's 16 digits. "" for a malformed ref.
std::string FrpcSecretEnvName(const std::string& ref);

// The configuration file. `t` has passed ValidateStoredFrpTunnel.
std::string FrpcToml(const FrpTunnel& t, int relayPort, int adminPort);

// An environment block for CreateProcessW (CREATE_UNICODE_ENVIRONMENT): `base` ("NAME=value",
// as GetEnvironmentStringsW gives them) without every GHOST_* and PF_FRP_* and without
// http_proxy, https_proxy, all_proxy and no_proxy, plus `add`. Names compare without case.
// frpc falls back to http_proxy for its connection to the server: inherited, it would take the
// connection away from the relay.
std::vector<wchar_t> FrpcEnvironment(const std::vector<std::wstring>& base,
                                     const std::map<std::wstring, std::wstring>& add);

// The first line of `frpc -v`: digits.digits.digits, a leading "v" allowed, anything after the
// third number ignored ("0.73.0-rc1").
bool ParseFrpcVersion(const std::string& out, int v[3]);
bool FrpcVersionOk(const int v[3]);

struct FrpProxyState {
    std::string name;
    std::string status;  // frpc's words: "running", "start error", "new", "wait start", ...
    std::string err;     // frpc's sentence; for the page only, never logged
};
// The answer of GET /api/status: {"tcp":[{"name","status","err",...}],"udp":[...]}. False when it
// is not an object (null counts as "no proxies"). An entry without a name or status is skipped.
bool ParseFrpcStatus(const std::string& body, std::vector<FrpProxyState>* out);

// Why a frpc that exited did, as far as the end of its log says: frp_login_failed, or "".
std::string ClassifyFrpcLog(const std::string& tail);

// Every secret ref of `t`: the token's, each proxy's, each visitor's.
std::set<std::string> FrpSecretRefs(const FrpTunnel& t);

// Whether the running frpc can take `next` through /api/reload. frpc reloads proxies and
// visitors only, and a process's environment is fixed at its start: a secret that was not in
// it (`refsInEnv`) needs a new process.
bool CanReloadFrpc(const FrpTunnel& running, const FrpTunnel& next, const std::set<std::string>& refsInEnv);

}  // namespace pf
