// The SSH tunnel model and its validation. Pure logic: no I/O, no system state.
//
// The SSH section of tunnels.json (and the body of the page's api/ssh routes):
//
//   {"v":1,"ssh":[{"id":"s_<16hex>","name":"...","enabled":true,
//     "server":{"host":"example.com","port":22},"user":"me",
//     "auth":{"kind":"password"|"key","secretRef":"k_<16hex>","passphraseRef":"k_<16hex>"},
//     "egress":{"kind":"direct"|"active"|"node","nodeId":"..."},
//     "forwards":[
//       {"id":"f_<16hex>","dir":"local","listen":{"addr":"127.0.0.1","port":8080},
//        "target":{"host":"intranet.example","port":80},"lanAck":false},
//       {"id":"f_<16hex>","dir":"remote","bind":{"addr":"127.0.0.1","port":9000},
//        "target":{"host":"127.0.0.1","port":3000}}]}]}
//
// -L (dir local): this machine listens; the target is sent to the SSH server as written and
// resolved there. -R (dir remote): the server listens on bind; each connection is opened here,
// directly, to the target -- which must be an IP literal that is loopback or private, or one
// -R forward would be an open proxy from the server's side out of this machine's real address.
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

namespace ssh_cfg_err {
constexpr const char* kBadTunnel = "bad_tunnel";            // not a JSON object
constexpr const char* kBadTunnelId = "bad_tunnel_id";       // not s_<16 lower hex>
constexpr const char* kBadServer = "bad_server";            // server not an object, host invalid
constexpr const char* kBadServerPort = "bad_server_port";   // server.port not 1..65535
constexpr const char* kBadUser = "bad_user";                // 1..255 bytes of UTF-8, no controls
constexpr const char* kBadAuth = "bad_auth";                // kind unknown, a ref malformed, a passphrase on a password
constexpr const char* kBadForwards = "bad_forwards";        // not an array, more than kMaxForwardsPerTunnel
constexpr const char* kBadForward = "bad_forward";          // not an object, dir unknown
constexpr const char* kBadForwardId = "bad_forward_id";     // not f_<16 lower hex>
constexpr const char* kBadBind = "bad_bind";                // -R bind.addr not a strict IPv4, or port not 1..65535
constexpr const char* kTargetNotIp = "target_not_ip";       // -R target.host is not an IP literal
constexpr const char* kTargetNotLocal = "target_not_local"; // -R target is not loopback or private
constexpr const char* kRemoteConflict = "remote_conflict";  // two -R of one tunnel on one bind endpoint
constexpr const char* kTooManyTunnels = "too_many_tunnels"; // more than kMaxSshTunnels
}  // namespace ssh_cfg_err
// Also answered, from rule_err: bad_name, bad_enabled, bad_egress, bad_node_id, bad_listen_addr,
// listen_addr_not_local, bad_listen_port, bad_lan_ack, lan_ack_required, bad_host,
// bad_remote_port, duplicate_id, listen_conflict, bad_document, bad_version.

constexpr size_t kMaxSshTunnels = 16;
constexpr size_t kMaxForwardsPerTunnel = 16;
constexpr int kDefaultSshPort = 22;

enum class SshAuthKind { Password, Key };
enum class SshForwardDir { Local, Remote };

struct SshForward {
    std::string id;  // f_<16 hex>
    SshForwardDir dir = SshForwardDir::Local;
    std::string addr;  // Local: listen address (this machine). Remote: bind address (the server).
    int port = 0;      // Local: listen port. Remote: bind port.
    std::string targetHost;
    int targetPort = 0;
    bool lanAck = false;  // Local only
};

struct SshTunnel {
    std::string id;  // s_<16 hex>
    std::string name;
    bool enabled = true;
    std::string serverHost;
    int serverPort = kDefaultSshPort;
    std::string user;
    SshAuthKind authKind = SshAuthKind::Password;
    std::string secretRef;      // the password or the private key
    std::string passphraseRef;  // Key only; "" = the key is not encrypted
    EgressKind egress = EgressKind::Direct;
    std::string nodeId;  // only for Node
    std::vector<SshForward> forwards;
};

bool operator==(const SshForward& a, const SshForward& b);
bool operator==(const SshTunnel& a, const SshTunnel& b);
inline bool operator!=(const SshTunnel& a, const SshTunnel& b) { return !(a == b); }

bool IsSshTunnelIdShaped(const std::string& s);  // ^s_[0-9a-f]{16}$
bool IsForwardIdShaped(const std::string& s);    // ^f_[0-9a-f]{16}$
bool IsSecretRefShaped(const std::string& s);    // ^k_[0-9a-f]{16}$
// 1..255 bytes, valid UTF-8, no C0 control and no DEL.
bool IsValidSshUser(const std::string& s);
// IPv4 127/8, 10/8, 172.16/12, 192.168/16; IPv6 ::1 and fc00::/7. Only literals: a name is false.
bool IsLocalTargetIp(const std::string& ip);

// JSON -> SshTunnel: types and enumerations only. "" or a code. Required: name, server.host,
// user, auth.kind. Optional: id (""), enabled (true), server.port (22), auth.secretRef (""),
// auth.passphraseRef (""), egress (direct), forwards ([]), a forward's id (""), lanAck (false).
std::string ParseSshTunnel(const json& j, SshTunnel* out);
json SshTunnelToJson(const SshTunnel& t);  // every field; passphraseRef only when set; nodeId only for node

// The stored check: every grammar and range rule; listen addresses need only be strict IPv4.
std::string ValidateStoredSshTunnel(const SshTunnel& t);
// A tunnel being created (before == nullptr) or changed: as above, and a local forward's listen
// address must be 127.0.0.1, 0.0.0.0 or one of localAddrs -- unless `before` has a local forward
// with the same id and the same address (an adapter that went away does not block an edit).
std::string ValidateSshTunnelChange(const SshTunnel* before, const SshTunnel& after,
                                    const std::vector<std::string>& localAddrs);

// too_many_tunnels, duplicate_id (tunnel ids; forward ids across every tunnel), listen_conflict
// (two local forwards of one tunnel, or of two ENABLED tunnels). `offendingId` receives the tunnel id involved.
std::string ValidateSshSet(const std::vector<SshTunnel>& tunnels, std::string* offendingId = nullptr);
// listen_conflict between an enabled TCP rule and a local forward of an enabled tunnel.
// `offendingId` receives the tunnel id.
std::string ValidateListenAcross(const std::vector<Rule>& rules, const std::vector<SshTunnel>& tunnels,
                                 std::string* offendingId = nullptr);

// v == 1, "ssh" absent (no tunnels) or an array of tunnels that each parse and pass the stored
// check, then ValidateSshSet. `out` untouched on failure.
std::string ParseTunnelDocument(const json& doc, std::vector<SshTunnel>* out);
json TunnelDocumentToJson(const std::vector<SshTunnel>& tunnels);

// "" when the RNG failed.
std::string NewTunnelId();
std::string NewForwardId();
std::string NewSecretRef();

}  // namespace pf
