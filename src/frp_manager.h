// The FRP tunnels at run time: one supervisor and one frpc process per enabled tunnel of the
// last Apply. frpc.exe is the user's own (frpcPath); the plugin neither ships nor downloads it.
//
// One attempt, in this order:
//   egress    EgressAvailability (dialer.h): direct needs ghost.egress, a node needs Ghost.
//             Before anything is started.
//   version   `frpc -v`, at least 0.72.0 (frpc_process.h)
//   secrets   SecretStore::Get of every ref; into frpc's environment, then wiped here
//   relay     a hidden loopback port (frp_relay.h); it dials frps over the tunnel's egress
//   files     <dataDir>\frp\<id>\frpc.toml (frpc_config.h); the old frpc.log goes
//   start     suspended, in its job; the relay is told whose the job is; resumed
//   watch     GET /api/status every pollMs (every kPollSliceMs until connected), only while the
//             admin port's listener is frpc's (in its job) -- another process that took the
//             port first would be handed the admin password. Without one for adminWaitMs the
//             attempt is over (frpc_no_admin): the next one picks another port
// The admin user and password are drawn for each attempt.
//
// Connected means: the relay has a live link to frps, and frpc lists one of the tunnel's
// proxies (it creates them after its first login) or one link that frps has answered lived
// through two polls (visitors only, and every reconnect). When an established connection ends,
// frpc itself reconnects through the relay; the tunnel shows "retrying" meanwhile.
// When frpc ends (a failed first login does that), the supervisor starts it again after
// SshBackoffMs -- unless the code is terminal (IsTerminalFrpCode): then it waits for the user.
//
// Apply(tunnels, restart) matches by id, like SshManager's: an unchanged tunnel keeps its
// process, also one stopped on a terminal code. A change that frpc can take while it runs
// (CanReloadFrpc: proxies, visitors, the display name) is handed to it through /api/reload, so
// the other proxies' connections survive; any other change, and a reload frpc refuses, is a new
// process. Run directories of tunnels that are gone are removed.
//
// Stop: SignalStop() flags everything and returns at once; Stop() waits until stopBudgetMs after
// the first SignalStop. frpc is killed (its job), not asked: frps notices the closed connection.
//
// Logs say "frp tunnel <name> connected / disconnected (<code>) / failed (<code>), retrying /
// stopped (<code>)" with {"tunnel": "<id>"} -- never the server, frpcPath, a secret, or anything
// frpc printed. A proxy's error sentence is for the page only. A connection that comes and goes
// is logged once a minute.
#pragma once

#include "forward_common.h"
#include "frp_tunnels.h"
#include "frpc_config.h"  // frp_run_err
#include "secret_store.h"
#include "tunnel_source.h"

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <vector>

namespace pf {

// A tunnel's status is one of ssh_status (ssh_manager.h) or a terminal code. "retrying" has the
// code in detail: frp_run_err (frpc_config.h), a node's dial code, io_error, or:
namespace frp_run_err {
constexpr const char* kDisconnected = "frp_disconnected";  // the connection ended; frpc is reconnecting
}  // namespace frp_run_err

struct FrpItemStatus {  // a proxy or a visitor
    std::string name;
    // A proxy: "waiting", or frpc's word ("running", "start error", "wait start", ...).
    // A visitor: "waiting", rule_status::kListening or kBindFailed.
    std::string status;
    std::string detail;  // frpc's own sentence
};

struct FrpTunnelStatus {
    std::string id;
    std::string status;
    std::string detail;
    std::string note;  // beside some codes: "exit code 1", "Win32 error 193"
    uint64_t retryAtUnixMs = 0;
    uint64_t bytesUp = 0, bytesDown = 0;  // to and from frps since the tunnel was started
    std::vector<FrpItemStatus> proxies;   // in the tunnel's order
    std::vector<FrpItemStatus> visitors;
};

// frpc_missing, frpc_too_old, frp_login_failed, secret_missing, secret_unreadable,
// bad_secret_ref, permission_missing, needs_ghost, ghost_unavailable.
bool IsTerminalFrpCode(const std::string& code);

struct FrpManagerOptions {
    std::wstring dataDir;
    std::shared_ptr<TunnelSource> tunnel;  // null = standalone: node tunnels show needs_ghost
    bool egressPermitted = true;           // ghost.egress (hosted); standalone always true
    std::shared_ptr<SecretStore> secrets;
    LogFn log;
    DWORD stopBudgetMs = 2000;
    DWORD pollMs = 2000;
    DWORD versionTimeoutMs = 5000;
    DWORD adminTimeoutMs = 1000;
    DWORD reloadTimeoutMs = 3000;  // frpc answers once the reload is done
    DWORD adminWaitMs = 10000;     // frpc without its admin interface for this long: started again
    DWORD stableMs = 60000;  // connected this long: the backoff starts over
    std::function<DWORD(int failures)> backoff;  // test seam; null = SshBackoffMs
};

struct FrpShared;  // frp_manager.cpp

class FrpManager {
public:
    explicit FrpManager(FrpManagerOptions opts);
    ~FrpManager();  // Stop()
    FrpManager(const FrpManager&) = delete;
    FrpManager& operator=(const FrpManager&) = delete;

    // See above. Does nothing after SignalStop().
    void Apply(const std::vector<FrpTunnel>& tunnels, const std::set<std::string>& restart = {});
    // One entry per tunnel of the last Apply, in its order. Empty after Stop().
    std::vector<FrpTunnelStatus> Snapshot() const;
    void SignalStop();
    void Stop();
    int StragglerThreads() const;

private:
    struct Entry {
        FrpTunnel cfg;
        std::shared_ptr<FrpShared> run;  // null when the tunnel does not run
        std::string status;
        std::string detail;
    };
    void PruneRetired();

    FrpManagerOptions opts_;
    std::atomic<bool> stopRequested_{false};
    std::atomic<uint64_t> stopTick_{0};
    mutable std::mutex mu_;
    bool stopped_ = false;
    std::vector<Entry> entries_;
    std::vector<std::shared_ptr<FrpShared>> retired_;
};

}  // namespace pf
