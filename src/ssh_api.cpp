#include "ssh_api.h"

#include "app.h"          // app_err::kBadBody
#include "local_addrs.h"
#include "paths.h"        // FileNameOf

#include <set>

namespace pf {

namespace {

const char kPlaceholderRef[] = "k_0000000000000000";  // stands in for a secret not written yet

UiResponse JsonAnswer(int status, const json& body) {
    UiResponse r;
    r.status = status;
    r.body = DumpSafe(body);
    return r;
}

UiResponse Err(int status, const std::string& code, const std::string& tunnelId = std::string()) {
    json j = json::object();
    j["error"] = code;
    if (!tunnelId.empty()) j["tunnelId"] = tunnelId;
    return JsonAnswer(status, j);
}

UiResponse Ok(const std::string& id) { return JsonAnswer(200, json{{"ok", true}, {"id", id}}); }

int StatusForCode(const std::string& code) {
    if (code == store_err::kStoreLocked) return 409;
    if (code == store_err::kIoError || code == store_err::kRngFailed || code == store_err::kBadDataDir) return 500;
    return 400;
}

json LastErrorJson(const LastError& e) {
    if (e.code.empty()) return nullptr;
    return json{{"code", e.code}, {"at", e.atUnixMs}, {"count", e.count}};
}

}  // namespace

struct SshApi::Given {
    bool hasSecret = false, hasPass = false;
    std::string secret, pass;
    ~Given() {
        SecureWipe(&secret);
        SecureWipe(&pass);
    }
};

namespace {

// auth.secret / auth.passphrase: absent = not given; present = a string, else bad_auth.
std::string ReadGiven(const json& body, bool* hasSecret, std::string* secret, bool* hasPass, std::string* pass) {
    const auto auth = body.find("auth");
    if (auth == body.end() || !auth->is_object()) return std::string();
    if (JsonHas(*auth, "secret")) {
        if (!JsonGetString(*auth, "secret", secret)) return ssh_cfg_err::kBadAuth;
        *hasSecret = true;
    }
    if (JsonHas(*auth, "passphrase")) {
        if (!JsonGetString(*auth, "passphrase", pass)) return ssh_cfg_err::kBadAuth;
        *hasPass = true;
    }
    return std::string();
}

}  // namespace

SshApi::SshApi(SshApiOptions o)
    : opts_(std::move(o)),
      store_(opts_.dataDir),
      secrets_(std::make_shared<SecretStore>(opts_.dataDir)),
      keys_(std::make_shared<HostKeyStore>(opts_.dataDir)) {
    SshManagerOptions m = opts_.manager;
    m.tunnel = opts_.tunnel;
    m.egressPermitted = opts_.egressPermitted;
    m.secrets = secrets_;
    m.hostKeys = keys_;
    m.log = opts_.log;
    manager_ = std::make_unique<SshManager>(std::move(m));
}

void SshApi::Log(LogLevel level, const std::string& text, const std::string& tunnelId) const {
    if (!opts_.log) return;
    try {
        opts_.log(level, text, {{"tunnel", tunnelId}});
    } catch (...) {
    }
}

TunnelLoadResult SshApi::Load() {
    TunnelLoadResult r = store_.Load();
    keys_->Load();
    if ((r.status == LoadStatus::Ok || r.status == LoadStatus::Missing) && !store_.HasCorruptCopy()) {
        std::set<std::string> keep;
        for (const SshTunnel& t : r.ssh) {
            keep.insert(t.secretRef);
            if (!t.passphraseRef.empty()) keep.insert(t.passphraseRef);
        }
        secrets_->Prune(keep);
    }
    std::lock_guard<std::mutex> lock(mu_);
    tunnels_ = r.ssh;
    load_ = r;
    load_.ssh.clear();
    return r;
}

void SshApi::Start() { manager_->Apply(Tunnels()); }

void SshApi::SignalStop() { manager_->SignalStop(); }
void SshApi::Stop() { manager_->Stop(); }

std::vector<SshTunnel> SshApi::Tunnels() const {
    std::lock_guard<std::mutex> lock(mu_);
    return tunnels_;
}

bool SshApi::Find(const std::string& id, SshTunnel* out) const {
    std::lock_guard<std::mutex> lock(mu_);
    for (const SshTunnel& t : tunnels_) {
        if (t.id == id) {
            *out = t;
            return true;
        }
    }
    return false;
}

std::string SshApi::ListenConflictWithRules(const std::vector<Rule>& rules, std::string* tunnelId) const {
    return ValidateListenAcross(rules, Tunnels(), tunnelId);
}

UiResponse SshApi::Handle(const UiRequest& req, const std::vector<Rule>& rules) {
    if (req.method != "POST") return Err(405, ui_err::kMethodNotAllowed);
    if (req.path == "api/ssh") return Create(req.body, rules);
    const std::string prefix = "api/ssh/";
    if (req.path.compare(0, prefix.size(), prefix) != 0) return Err(404, ui_err::kNotFound);
    const std::string rest = req.path.substr(prefix.size());
    const size_t slash = rest.find('/');
    const std::string id = rest.substr(0, slash);
    const std::string action = slash == std::string::npos ? std::string() : rest.substr(slash + 1);
    if (!IsSshTunnelIdShaped(id)) return Err(404, ssh_api_err::kTunnelNotFound);
    if (action.empty()) return Replace(id, req.body, rules);
    if (action == "enable") return SetEnabled(id, true, rules);
    if (action == "disable") return SetEnabled(id, false, rules);
    if (action == "delete") return Delete(id);
    if (action == "hostkey/confirm") return Confirm(id, req.body);
    if (action == "hostkey/forget") return Forget(id);
    return Err(404, ui_err::kNotFound);
}

UiResponse SshApi::Create(const std::string& body, const std::vector<Rule>& rules) {
    const json j = ParseJsonNoThrow(body);
    if (!j.is_object()) return Err(400, app_err::kBadBody);
    SshTunnel t;
    std::string code = ParseSshTunnel(j, &t);
    if (!code.empty()) return Err(400, code);
    Given g;
    code = ReadGiven(j, &g.hasSecret, &g.secret, &g.hasPass, &g.pass);
    if (!code.empty()) return Err(400, code);
    if (!g.hasSecret || g.secret.empty()) return Err(400, ssh_api_err::kSecretRequired);
    t.id = NewTunnelId();
    if (t.id.empty()) return Err(500, store_err::kRngFailed);
    for (SshForward& f : t.forwards) {
        f.id = NewForwardId();
        if (f.id.empty()) return Err(500, store_err::kRngFailed);
    }
    return Commit(nullptr, std::move(t), g, rules, "added");
}

UiResponse SshApi::Replace(const std::string& id, const std::string& body, const std::vector<Rule>& rules) {
    SshTunnel before;
    if (!Find(id, &before)) return Err(404, ssh_api_err::kTunnelNotFound);
    const json j = ParseJsonNoThrow(body);
    if (!j.is_object()) return Err(400, app_err::kBadBody);
    SshTunnel after;
    std::string code = ParseSshTunnel(j, &after);
    if (!code.empty()) return Err(400, code);
    Given g;
    code = ReadGiven(j, &g.hasSecret, &g.secret, &g.hasPass, &g.pass);
    if (!code.empty()) return Err(400, code);
    if (g.hasSecret && g.secret.empty()) return Err(400, ssh_api_err::kSecretRequired);
    after.id = id;
    // A forward keeps its id only if the stored tunnel has it; anything else gets a new one.
    for (SshForward& f : after.forwards) {
        bool known = false;
        for (const SshForward& b : before.forwards) known = known || (IsForwardIdShaped(f.id) && b.id == f.id);
        if (!known) {
            f.id = NewForwardId();
            if (f.id.empty()) return Err(500, store_err::kRngFailed);
        }
    }
    return Commit(&before, std::move(after), g, rules, "changed");
}

UiResponse SshApi::SetEnabled(const std::string& id, bool enabled, const std::vector<Rule>& rules) {
    SshTunnel before;
    if (!Find(id, &before)) return Err(404, ssh_api_err::kTunnelNotFound);
    SshTunnel after = before;
    after.enabled = enabled;
    Given none;
    return Commit(&before, std::move(after), none, rules, enabled ? "enabled" : "disabled");
}

UiResponse SshApi::Commit(const SshTunnel* before, SshTunnel after, const Given& g, const std::vector<Rule>& rules,
                          const char* what) {
    // 1. Which secrets this change writes, keeps or clears.
    const bool newSecret = g.hasSecret;
    if (!newSecret) {
        if (!before || before->authKind != after.authKind) return Err(400, ssh_api_err::kSecretRequired);
        after.secretRef = before->secretRef;
    }
    const bool newPass = g.hasPass && !g.pass.empty();
    const bool clearPass = g.hasPass && g.pass.empty();
    if (after.authKind != SshAuthKind::Key) {
        if (newPass) return Err(400, ssh_cfg_err::kBadAuth);
        after.passphraseRef.clear();
    } else if (clearPass) {
        after.passphraseRef.clear();
    } else if (!newPass) {
        after.passphraseRef = (before && before->authKind == SshAuthKind::Key) ? before->passphraseRef : std::string();
    }
    if (newSecret) after.secretRef = kPlaceholderRef;
    if (newPass) after.passphraseRef = kPlaceholderRef;

    // 2. Every check, before any secret is written.
    const std::vector<std::string> addrs = opts_.localAddrs ? opts_.localAddrs() : EnumerateLocalIPv4();
    std::string code = ValidateSshTunnelChange(before, after, addrs);
    if (!code.empty()) return Err(400, code);
    std::vector<SshTunnel> next = Tunnels();
    bool replaced = false;
    for (SshTunnel& t : next) {
        if (t.id == after.id) {
            t = after;
            replaced = true;
        }
    }
    if (!replaced) next.push_back(after);
    std::string who;
    code = ValidateSshSet(next, &who);
    if (code.empty()) code = ValidateListenAcross(rules, next, &who);
    if (!code.empty()) return Err(400, code, who);

    // 3. The secrets, then the file.
    std::vector<std::string> written;
    auto undo = [&] {
        for (const auto& ref : written) secrets_->Delete(ref);
    };
    if (newSecret) {
        const std::string ref = secrets_->Put(g.secret, &code);
        if (ref.empty()) return Err(StatusForCode(code), code);
        written.push_back(ref);
        after.secretRef = ref;
    }
    if (newPass) {
        const std::string ref = secrets_->Put(g.pass, &code);
        if (ref.empty()) {
            undo();
            return Err(StatusForCode(code), code);
        }
        written.push_back(ref);
        after.passphraseRef = ref;
    }
    for (SshTunnel& t : next) {
        if (t.id == after.id) t = after;
    }
    std::string detail;
    if (!store_.Save(next, &code, &detail)) {
        undo();
        if (StatusForCode(code) != 400) {
            Log(LogLevel::Warn, "saving the SSH tunnels failed: " + code + (detail.empty() ? "" : " (" + detail + ")"), after.id);
        }
        return Err(StatusForCode(code), code);
    }

    // 4. What this change replaced is gone now that the file no longer refers to it.
    if (before) {
        if (after.secretRef != before->secretRef) secrets_->Delete(before->secretRef);
        if (!before->passphraseRef.empty() && after.passphraseRef != before->passphraseRef) {
            secrets_->Delete(before->passphraseRef);
        }
    }
    {
        std::lock_guard<std::mutex> lock(mu_);
        tunnels_ = next;
    }
    Log(LogLevel::Info, std::string("ssh tunnel ") + what + ": " + after.name, after.id);
    // Saving a tunnel that stopped on a refusal is the user's "try again", changed or not.
    std::set<std::string> restart;
    for (const auto& s : manager_->Snapshot()) {
        if (s.id == after.id && IsTerminalSshCode(s.status)) restart.insert(s.id);
    }
    manager_->Apply(next, restart);
    return Ok(after.id);
}

UiResponse SshApi::Delete(const std::string& id) {
    SshTunnel gone;
    if (!Find(id, &gone)) return Err(404, ssh_api_err::kTunnelNotFound);
    std::vector<SshTunnel> next;
    for (const SshTunnel& t : Tunnels()) {
        if (t.id != id) next.push_back(t);
    }
    std::string code, detail;
    if (!store_.Save(next, &code, &detail)) return Err(StatusForCode(code), code);
    secrets_->Delete(gone.secretRef);
    if (!gone.passphraseRef.empty()) secrets_->Delete(gone.passphraseRef);
    {
        std::lock_guard<std::mutex> lock(mu_);
        tunnels_ = next;
    }
    Log(LogLevel::Info, "ssh tunnel removed: " + gone.name, id);
    manager_->Apply(next);
    return Ok(id);
}

UiResponse SshApi::Confirm(const std::string& id, const std::string& body) {
    SshTunnel t;
    if (!Find(id, &t)) return Err(404, ssh_api_err::kTunnelNotFound);
    const json j = ParseJsonNoThrow(body);
    std::string fp;
    if (!j.is_object() || !JsonGetString(j, "fingerprint", &fp)) return Err(400, app_err::kBadBody);
    SshTunnelStatus s;
    for (const auto& x : manager_->Snapshot()) {
        if (x.id == id) s = x;
    }
    if (s.status != ssh_err::kHostkeyUnconfirmed) return Err(409, ssh_api_err::kNothingToConfirm);
    if (s.offeredFingerprint != fp) return Err(409, ssh_api_err::kFingerprintChanged);
    const std::string code = keys_->Put(t.serverHost, t.serverPort, fp);
    if (!code.empty()) return Err(code == hostkey_err::kBadFingerprint ? 400 : StatusForCode(code), code);
    Log(LogLevel::Info, "ssh tunnel " + t.name + ": host key confirmed", id);
    // Every tunnel to that server that has no session: each was waiting for this answer, or is
    // connecting with the one from before it.
    const std::vector<SshTunnel> all = Tunnels();
    std::set<std::string> restart;
    for (const SshTunnel& x : all) {
        if (HostKeyName(x.serverHost, x.serverPort) == HostKeyName(t.serverHost, t.serverPort)) restart.insert(x.id);
    }
    for (const auto& x : manager_->Snapshot()) {
        if (x.status == ssh_status::kConnected) restart.erase(x.id);
    }
    manager_->Apply(all, restart);
    return Ok(id);
}

UiResponse SshApi::Forget(const std::string& id) {
    SshTunnel t;
    if (!Find(id, &t)) return Err(404, ssh_api_err::kTunnelNotFound);
    const std::string code = keys_->Forget(t.serverHost, t.serverPort);
    if (!code.empty()) return Err(StatusForCode(code), code);
    Log(LogLevel::Info, "ssh tunnel " + t.name + ": host key forgotten", id);
    // Every tunnel to that server, not only this one: their sessions rest on the same
    // confirmation, and an unchanged tunnel that is connected would otherwise be kept.
    const std::vector<SshTunnel> all = Tunnels();
    std::set<std::string> restart;
    for (const SshTunnel& x : all) {
        if (HostKeyName(x.serverHost, x.serverPort) == HostKeyName(t.serverHost, t.serverPort)) restart.insert(x.id);
    }
    manager_->Apply(all, restart);
    return Ok(id);
}

json SshApi::StateJson() const {
    const std::vector<SshTunnel> tunnels = Tunnels();
    const std::vector<SshTunnelStatus> statuses = manager_->Snapshot();
    json list = json::array();
    for (const SshTunnel& t : tunnels) {
        json j = SshTunnelToJson(t);
        j["auth"].erase("secretRef");
        j["auth"].erase("passphraseRef");
        j["auth"]["secretSet"] = !t.secretRef.empty();
        j["auth"]["passphraseSet"] = !t.passphraseRef.empty();
        const SshTunnelStatus* s = nullptr;
        for (const auto& x : statuses) {
            if (x.id == t.id) s = &x;
        }
        j["status"] = s ? s->status : std::string(ssh_status::kStopped);
        j["detail"] = s ? s->detail : std::string();
        const bool keyQuestion = s && (s->status == ssh_err::kHostkeyUnconfirmed || s->status == ssh_err::kHostkeyMismatch);
        j["offeredFingerprint"] = keyQuestion ? s->offeredFingerprint : std::string();
        j["retryAt"] = s ? s->retryAtUnixMs : 0;
        j["session"] = json{{"bytesUp", s ? s->session.bytes_up : 0},
                            {"bytesDown", s ? s->session.bytes_down : 0},
                            {"channelsOpen", s ? s->session.channels_open : 0},
                            {"channelsTotal", s ? s->session.channels_total : 0}};
        for (json& fj : j["forwards"]) {
            const std::string fid = fj.value("id", "");
            fj["status"] = std::string(ssh_status::kStopped);
            fj["detail"] = "";
            fj["boundPort"] = 0;
            fj["stats"] = json{{"totalConnections", 0}, {"rejectedConnections", 0}, {"lastError", nullptr}};
            if (!s) continue;
            for (const SshForwardStatus& fs : s->forwards) {
                if (fs.id != fid) continue;
                fj["status"] = fs.status;
                fj["detail"] = fs.detail;
                fj["boundPort"] = fs.boundPort;
                fj["stats"] = json{{"totalConnections", fs.stats.totalConnections},
                                   {"rejectedConnections", fs.stats.rejectedConnections},
                                   {"lastError", LastErrorJson(fs.stats.lastError)}};
            }
        }
        list.push_back(std::move(j));
    }
    json store = json::object();
    {
        std::lock_guard<std::mutex> lock(mu_);
        store["status"] = LoadStatusName(load_.status);
        store["code"] = load_.code;
        store["corrupt"] = load_.corrupt;
        store["corruptFile"] = FileNameOf(load_.corruptPath);
        store["locked"] = !store_.MayOverwrite();
    }
    return json{{"tunnels", list}, {"store", store}};
}

}  // namespace pf
