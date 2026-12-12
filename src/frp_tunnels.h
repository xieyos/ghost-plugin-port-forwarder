// The FRP tunnel model and its validation. Pure logic: no I/O, no system state.
//
// The FRP section of tunnels.json (and, with secrets in place of refs, the body of api/frp):
//
//   {"id":"p_<16hex>","name":"...","enabled":true,"frpcPath":"C:\\...\\frpc.exe",
//    "server":{"host":"frps.example.com","port":7000},"tokenRef":"k_<16hex>","tls":true,
//    "egress":{"kind":"direct"|"active"|"node","nodeId":"..."},
//    "proxies":[
//      {"name":"ssh","type":"tcp"|"udp","local":{"host":"127.0.0.1","port":22},"remotePort":6000},
//      {"name":"web","type":"http"|"https","local":{...},"customDomains":["www.example.com"],"subdomain":"www"},
//      {"name":"db","type":"stcp"|"xtcp","local":{...},"secretRef":"k_<16hex>"}],
//    "visitors":[{"name":"db_v","type":"stcp"|"xtcp","serverName":"db","secretRef":"k_<16hex>",
//      "listen":{"addr":"127.0.0.1","port":9001},"lanAck":false}]}
//
// One such tunnel is one frps, served by one frpc process (frp_manager.h).
//
// - A proxy's local target is an IP literal that is loopback or private, for the reason a -R
//   target is (ssh_tunnels.h): anything else is an open proxy from the server's side.
// - A visitor listens on this machine. The listener is frpc's, but the port takes part in the
//   one listen-conflict table (tunnel_doc.h).
// - xtcp is a direct connection between the two peers. With an egress that is a node it would
//   show the real address to the other side, so it is refused (xtcp_needs_direct).
// - Names go into frpc.toml: IsFrpName and the host grammars are the escaping layer there.
//
// Reading follows rules.h: unknown fields are ignored, a known field of the wrong type rejects
// the item, a default is used only when the field is absent. Secrets are never in this
// document, only their refs (secret_store.h).
#pragma once

#include "json_util.h"
#include "rules.h"

#include <string>
#include <vector>

namespace pf {

namespace frp_cfg_err {
constexpr const char* kBadFrpcPath = "bad_frpc_path";        // not X:\...\<name>.exe (IsFrpcPath)
constexpr const char* kBadTokenRef = "bad_token_ref";        // tokenRef malformed
constexpr const char* kBadTls = "bad_tls";                   // not a boolean
constexpr const char* kBadProxies = "bad_proxies";           // not an array, more than kMaxFrpProxies
constexpr const char* kBadProxy = "bad_proxy";               // not an object
constexpr const char* kBadProxyName = "bad_proxy_name";      // a proxy's or visitor's name fails IsFrpName
constexpr const char* kBadProxyType = "bad_proxy_type";      // unknown, or not stcp/xtcp on a visitor
constexpr const char* kDuplicateProxyName = "duplicate_proxy_name";  // proxies and visitors share the names
constexpr const char* kBadDomains = "bad_domains";           // http/https without a domain, or a malformed one
constexpr const char* kBadProxySecret = "bad_proxy_secret";  // stcp/xtcp without a well-formed secretRef
constexpr const char* kBadVisitors = "bad_visitors";         // not an array, more than kMaxFrpVisitors
constexpr const char* kBadVisitor = "bad_visitor";           // not an object
constexpr const char* kBadServerName = "bad_server_name";    // a visitor's serverName fails IsFrpName
constexpr const char* kXtcpNeedsDirect = "xtcp_needs_direct";
constexpr const char* kTooManyFrp = "too_many_frp";          // more than kMaxFrpTunnels
constexpr const char* kBadSecret = "bad_secret";             // a token or key fails IsValidFrpSecret
}  // namespace frp_cfg_err
// Also answered: ssh_cfg_err bad_tunnel, bad_tunnel_id, bad_server, bad_server_port,
// target_not_ip, target_not_local; rule_err bad_name, bad_enabled, bad_egress, bad_node_id,
// bad_host, bad_remote_port, bad_listen_addr, listen_addr_not_local, bad_listen_port,
// bad_lan_ack, lan_ack_required, duplicate_id.

constexpr size_t kMaxFrpTunnels = 8;
constexpr size_t kMaxFrpProxies = 32;
constexpr size_t kMaxFrpVisitors = 16;
constexpr size_t kMaxFrpDomains = 8;
constexpr int kDefaultFrpPort = 7000;
constexpr size_t kMaxFrpSecretBytes = 1024;
constexpr size_t kMaxFrpcPathBytes = 1024;

enum class FrpProxyType { Tcp, Udp, Http, Https, Stcp, Xtcp };
const char* FrpProxyTypeName(FrpProxyType t);  // "tcp", "udp", ...

struct FrpProxy {
    std::string name;
    FrpProxyType type = FrpProxyType::Tcp;
    std::string localHost;
    int localPort = 0;
    int remotePort = 0;                      // tcp, udp; 0 otherwise
    std::vector<std::string> customDomains;  // http, https
    std::string subdomain;                   // http, https
    std::string secretRef;                   // stcp, xtcp
};

struct FrpVisitor {
    std::string name;
    FrpProxyType type = FrpProxyType::Stcp;  // Stcp or Xtcp
    std::string serverName;                  // the proxy's name on the other side
    std::string secretRef;
    std::string listenAddr;
    int listenPort = 0;
    bool lanAck = false;
};

struct FrpTunnel {
    std::string id;  // p_<16 hex>
    std::string name;
    bool enabled = true;
    std::string frpcPath;
    std::string serverHost;
    int serverPort = kDefaultFrpPort;
    std::string tokenRef;  // "" = frps asks for none
    bool tls = true;
    EgressKind egress = EgressKind::Direct;
    std::string nodeId;  // only for Node
    std::vector<FrpProxy> proxies;
    std::vector<FrpVisitor> visitors;
};

bool operator==(const FrpProxy& a, const FrpProxy& b);
bool operator==(const FrpVisitor& a, const FrpVisitor& b);
bool operator==(const FrpTunnel& a, const FrpTunnel& b);
inline bool operator!=(const FrpTunnel& a, const FrpTunnel& b) { return !(a == b); }

bool IsFrpTunnelIdShaped(const std::string& s);  // ^p_[0-9a-f]{16}$
bool IsFrpName(const std::string& s);            // ^[A-Za-z0-9._-]{1,64}$
// X:\...\<name>.exe in UTF-8: a drive letter (never UNC: opening \\host\... sends the user's
// credentials to that host), no empty, "." or ".." part, no control character, none of
// " < > | ? * / and no second colon.
bool IsFrpcPath(const std::string& utf8);
// 1..kMaxFrpSecretBytes of valid UTF-8 without control characters: what frpc_config.h can put
// through frpc's template into TOML unchanged.
bool IsValidFrpSecret(const std::string& s);

// JSON -> FrpTunnel: types and enumerations only. "" or a code. Required: name, frpcPath,
// server.host, and per proxy / visitor the fields its type has. Optional: id (""), enabled
// (true), server.port (7000), tokenRef (""), tls (true), egress (direct), proxies and visitors
// ([]), customDomains ([]), subdomain (""), secretRef (""), lanAck (false). A field that
// belongs to another type is dropped.
std::string ParseFrpTunnel(const json& j, FrpTunnel* out);
json FrpTunnelToJson(const FrpTunnel& t);  // every field the types have; tokenRef only when set

// The stored check: every grammar and range rule; listen addresses need only be strict IPv4.
std::string ValidateStoredFrpTunnel(const FrpTunnel& t);
// A tunnel being created (before == nullptr) or changed: as above, and a visitor's listen
// address must be 127.0.0.1, 0.0.0.0 or one of localAddrs -- unless `before` has a visitor of
// the same name on the same address.
std::string ValidateFrpTunnelChange(const FrpTunnel* before, const FrpTunnel& after,
                                    const std::vector<std::string>& localAddrs);
// too_many_frp, duplicate_id. Listen conflicts: tunnel_doc.h.
std::string ValidateFrpSet(const std::vector<FrpTunnel>& tunnels, std::string* offendingId = nullptr);

std::string NewFrpTunnelId();  // "" when the RNG failed

}  // namespace pf
