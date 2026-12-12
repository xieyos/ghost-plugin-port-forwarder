// The SSH part of the page's API: the routes under api/ssh and the "ssh" member of api/state.
//
// Every write is judged here, never trusted from the page:
// - ids are drawn here;
// - a tunnel is checked against this machine's addresses as they are now (ValidateSshTunnelChange);
// - the set is checked across tunnels (ValidateSshSet), and against the TCP rules for listen
//   conflicts (ValidateListenAcross: a local port is a local port, whichever file asked for it);
// - then saved;
// - only then is the manager re-applied, so what runs is what is on disk.
//
// Secrets arrive in the body (auth.secret, auth.passphrase) and go straight to the SecretStore;
// tunnels.json gets their refs. No answer ever carries a secret or a ref: api/state shows
// "secretSet" / "passphraseSet". A secret is written only after every check passed, and deleted
// again if the save fails; secrets nothing refers to are pruned at load (only when tunnels.json
// loaded cleanly -- a corrupt file renamed aside may be restored by the user, refs and all).
//
// Host keys: confirm stores exactly the fingerprint the server offered on the last attempt, and
// only while the tunnel is stopped on hostkey_unconfirmed. A changed key (hostkey_mismatch) can
// only be forgotten, after which every tunnel to that server reconnects and asks again -- there
// is no "accept anyway".
//
// Errors answer {"error":"<code>"} ("tunnelId" when a set check names a tunnel): 400 an
// ssh_cfg_err / rule_err code, bad_body, secret_required, bad_fingerprint; 404
// tunnel_not_found, not_found; 405; 409 store_locked, nothing_to_confirm, fingerprint_changed;
// 500 io_error, rng_failed, bad_data_dir.
#pragma once

#include "forward_common.h"
#include "host_key_store.h"
#include "rules.h"
#include "secret_store.h"
#include "ssh_manager.h"
#include "ssh_tunnels.h"
#include "tunnel_source.h"
#include "tunnel_store.h"
#include "ui_server.h"

#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace pf {

constexpr const char* kPermGhostEgress = "ghost.egress";

namespace ssh_api_err {
constexpr const char* kSecretRequired = "secret_required";
constexpr const char* kTunnelNotFound = "tunnel_not_found";
constexpr const char* kNothingToConfirm = "nothing_to_confirm";
constexpr const char* kFingerprintChanged = "fingerprint_changed";
}  // namespace ssh_api_err

struct SshApiOptions {
    std::wstring dataDir;
    std::shared_ptr<TunnelSource> tunnel;  // null standalone
    bool egressPermitted = true;
    LogFn log;
    std::function<std::vector<std::string>()> localAddrs;  // null = EnumerateLocalIPv4
    // Timeouts, keepalive, backoff, stop budget. secrets, hostKeys, tunnel, egressPermitted and
    // log are set by SshApi itself.
    SshManagerOptions manager;
};

class SshApi {
public:
    explicit SshApi(SshApiOptions o);
    SshApi(const SshApi&) = delete;
    SshApi& operator=(const SshApi&) = delete;

    // tunnels.json and known_hosts.json; prunes unreferenced secrets after an Ok or Missing load.
    TunnelLoadResult Load();
    // SshManager::Apply of the loaded tunnels.
    void Start();
    // One api/ssh request. The caller has checked the API may write, and holds the write lock;
    // `rules` are the current rules, for the listen check.
    UiResponse Handle(const UiRequest& req, const std::vector<Rule>& rules);
    // {"tunnels":[...], "store":{"status","code","corrupt","corruptFile","locked"}}
    json StateJson() const;
    // For the rules' own commit: a listen conflict between `rules` and the enabled tunnels.
    std::string ListenConflictWithRules(const std::vector<Rule>& rules, std::string* tunnelId) const;

    void SignalStop();
    void Stop();

private:
    struct Given;  // ssh_api.cpp: the secrets a body carried
    UiResponse Create(const std::string& body, const std::vector<Rule>& rules);
    UiResponse Replace(const std::string& id, const std::string& body, const std::vector<Rule>& rules);
    UiResponse SetEnabled(const std::string& id, bool enabled, const std::vector<Rule>& rules);
    UiResponse Delete(const std::string& id);
    UiResponse Confirm(const std::string& id, const std::string& body);
    UiResponse Forget(const std::string& id);
    UiResponse Commit(const SshTunnel* before, SshTunnel after, const Given& given, const std::vector<Rule>& rules,
                      const char* what);
    std::vector<SshTunnel> Tunnels() const;
    bool Find(const std::string& id, SshTunnel* out) const;
    void Log(LogLevel level, const std::string& text, const std::string& tunnelId) const;

    SshApiOptions opts_;
    TunnelStore store_;
    std::shared_ptr<SecretStore> secrets_;
    std::shared_ptr<HostKeyStore> keys_;
    std::unique_ptr<SshManager> manager_;
    mutable std::mutex mu_;
    std::vector<SshTunnel> tunnels_;
    TunnelLoadResult load_;
};

}  // namespace pf
