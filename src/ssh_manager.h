// The SSH tunnels at run time: one supervisor per enabled tunnel of the last Apply.
//
// A supervisor (a detached thread, counted) loops:
//   egress check  direct needs ghost.egress (permission_missing); a node needs a TunnelSource
//                 (needs_ghost) that says it can tunnel (its Availability() code otherwise)
//   secrets       SecretStore::Get of secretRef (and passphraseRef); the plaintext is wiped
//                 right after SshSession::Open
//   dial          DialTcp over the tunnel's egress. A direct dial's resolve_failed and
//                 connect_failed are shown as ssh_unreachable; a node's code as it is. There
//                 is no fallback from a node to a direct connection.
//   open          SshSession::Open with the confirmed fingerprint (HostKeyStore) or "" --
//                 pf_ssh judges the key before any credential is sent
//   connected     asks for every -R forward; one that failed is asked again on a backoff while
//                 the session lives (a server that still holds the port from a dropped session
//                 frees it later); watches Alive() every kPollSliceMs
//   failure       a terminal code (IsTerminalSshCode) is shown and the supervisor waits for the
//                 stop; any other is shown as "retrying" (detail: the code) for SshBackoffMs.
//                 The backoff starts over only after a session that lived stableSessionMs: a
//                 server that accepts the login and then ends the session is not logged in to
//                 every second.
//
// Each -L forward is a listener of the tunnel, bound for as long as the tunnel runs -- also while
// it reconnects, like a TCP rule whose remote is down. A client accepted without a session is
// closed at once and the reason is that forward's lastError. With a session, a thread per client
// asks for the channel (at most kMaxSshOpensInFlight waiting); the bytes are then pf_ssh's.
//
// Apply(tunnels) matches by id. An unchanged tunnel (operator==) whose supervisor is still
// trying (connecting, connected, retrying) keeps it; anything else -- changed, removed,
// disabled, or stopped on a terminal code -- is stopped, and a new or changed enabled tunnel is
// started. Applying the same tunnels again is therefore how a confirmed host key or a fixed
// secret is retried.
//
// Stop: SignalStop() flags everything and returns at once (the App calls it before the engine's
// Stop, so both run down in parallel); Stop() then waits until kSshStopBudgetMs after the first
// SignalStop. A supervisor inside SshSession::Open (up to openTimeoutMs; it has no cancel) or
// inside ForwardRemote (or a -L opener inside ForwardLocal) with a server that does not answer (up to forwardTimeoutMs), or a node
// dial whose request is past its abort, is left running: it owns what it uses through
// shared_ptrs and ends when its call returns. StragglerThreads() counts those.
//
// Logs say "ssh tunnel <name> connected / disconnected (<code>) / failed (<code>), retrying /
// stopped (<code>)" with {"tunnel": "<id>"} -- never the server's address, a fingerprint or a
// secret. A failure is logged once per run of the same code.
#pragma once

#include "forward_common.h"
#include "host_key_store.h"
#include "secret_store.h"
#include "ssh_client.h"
#include "ssh_tunnels.h"
#include "stats.h"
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

namespace ssh_status {
constexpr const char* kConnecting = "connecting";
constexpr const char* kConnected = "connected";
constexpr const char* kRetrying = "retrying";  // detail: the code of the last failure
constexpr const char* kDisabled = "disabled";
constexpr const char* kInvalid = "invalid";    // detail: the validation code
constexpr const char* kStopped = "stopped";
}  // namespace ssh_status
// A terminal failure is shown as the status itself (hostkey_unconfirmed, ssh_auth_failed, ...);
// so is internal_error, when the supervisor itself failed (the next Apply starts a new one).

namespace ssh_fwd_status {
constexpr const char* kWaiting = "waiting";  // -R: no session
}  // namespace ssh_fwd_status
// -L: rule_status::kListening / kBindFailed (detail: BindFailureDetail). -R: kListening (boundPort
// set) or the code ForwardRemote answered (ssh_forward_refused, ssh_timeout, target_not_local).

namespace ssh_run_err {
constexpr const char* kUnreachable = "ssh_unreachable";
}  // namespace ssh_run_err

struct SshForwardStatus {
    std::string id;
    std::string status;
    std::string detail;
    int boundPort = 0;    // -R while listening
    StatsSnapshot stats;  // -L: accepted / rejected / lastError
};

struct SshTunnelStatus {
    std::string id;
    std::string status;
    std::string detail;
    std::string offeredFingerprint;  // hostkey_unconfirmed / hostkey_mismatch: the server's key
    uint64_t retryAtUnixMs = 0;      // retrying: when the next attempt starts
    pf_ssh_stats session = {};       // the last session's counters, refreshed while connected
    std::vector<SshForwardStatus> forwards;  // in the tunnel's order
};

constexpr DWORD kSshStopBudgetMs = 2000;
constexpr int kMaxSshOpensInFlight = 16;  // per -L forward (Task 7)

// 1, 2, 4, 8, 16, 32 s, then 60 s.
DWORD SshBackoffMs(int failures);
// hostkey_unconfirmed, hostkey_mismatch, ssh_auth_failed, ssh_bad_key, secret_missing,
// secret_unreadable, bad_secret_ref, permission_missing, needs_ghost, ghost_unavailable.
bool IsTerminalSshCode(const std::string& code);

struct SshManagerOptions {
    std::shared_ptr<TunnelSource> tunnel;  // null = standalone: node tunnels show needs_ghost
    bool egressPermitted = true;           // ghost.egress (hosted); standalone always true
    std::shared_ptr<SecretStore> secrets;
    std::shared_ptr<HostKeyStore> hostKeys;
    LogFn log;
    DWORD stopBudgetMs = kSshStopBudgetMs;
    uint32_t openTimeoutMs = 10000;
    uint32_t keepaliveSec = 30;
    uint32_t forwardTimeoutMs = 10000;
    uint32_t stableSessionMs = 60000;  // a session that lived this long resets the backoff
    // Test seam. Null = SshBackoffMs.
    std::function<DWORD(int failures)> backoff;
};

struct SshConnShared;  // ssh_manager.cpp

class SshManager {
public:
    explicit SshManager(SshManagerOptions opts);
    ~SshManager();  // Stop()
    SshManager(const SshManager&) = delete;
    SshManager& operator=(const SshManager&) = delete;

    // Tunnels whose id is in `restart` are started anew even when unchanged and connected (their
    // server's confirmed key was forgotten). Does nothing after SignalStop().
    void Apply(const std::vector<SshTunnel>& tunnels, const std::set<std::string>& restart = {});
    // One entry per tunnel of the last Apply, in its order. Empty after Stop().
    std::vector<SshTunnelStatus> Snapshot() const;
    // Flags every supervisor and listener, ends the tunnel source's waits
    // (TunnelSource::Shutdown), and returns at once. The stop budget counts from the first call.
    void SignalStop();
    // SignalStop, then waits until the budget is spent. Final.
    void Stop();
    int StragglerThreads() const;

private:
    struct Entry {
        SshTunnel cfg;
        std::shared_ptr<SshConnShared> conn;  // null when the tunnel does not run
        std::string status;
        std::string detail;
    };
    void PruneRetired();

    SshManagerOptions opts_;
    std::atomic<bool> stopRequested_{false};
    std::atomic<uint64_t> stopTick_{0};
    mutable std::mutex mu_;
    bool stopped_ = false;
    std::vector<Entry> entries_;
    std::vector<std::shared_ptr<SshConnShared>> retired_;
};

}  // namespace pf
