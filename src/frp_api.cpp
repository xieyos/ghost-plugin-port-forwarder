#include "frp_api.h"

#include "api_answer.h"
#include "app.h"          // app_err::kBadBody
#include "frpc_config.h"  // FrpSecretRefs
#include "ssh_api.h"      // ssh_api_err
#include "ssh_manager.h"  // ssh_status

#include <algorithm>
#include <map>
#include <set>

namespace pf {

using namespace api_answer;

namespace {

const char kPlaceholderRef[] = "k_0000000000000000";  // stands in for a secret not written yet

bool NeedsSecret(const FrpProxy& p) { return p.type == FrpProxyType::Stcp || p.type == FrpProxyType::Xtcp; }

// The ref the item of this name has in `list`, or "".
template <typename Item>
std::string StoredRef(const std::vector<Item>* list, const std::string& name) {
    if (list) {
        for (const Item& i : *list) {
            if (i.name == name) return i.secretRef;
        }
    }
    return std::string();
}

json ItemStatus(const std::vector<FrpItemStatus>* items, const std::string& name) {
    if (items) {
        for (const FrpItemStatus& i : *items) {
            if (i.name == name) return json{{"status", i.status}, {"detail", i.detail}};
        }
    }
    return json{{"status", ssh_status::kStopped}, {"detail", ""}};
}

// Takes the ref out of an item and says whether there was one; adds the status.
void ShowItems(json* items, const std::vector<FrpItemStatus>* statuses) {
    for (json& j : *items) {
        std::string ref;
        if (JsonGetString(j, "secretRef", &ref)) {
            j.erase("secretRef");
            j["secretSet"] = !ref.empty();
        }
        j.update(ItemStatus(statuses, j.value("name", "")));
    }
}

}  // namespace

struct FrpApi::Given {
    bool hasToken = false;
    std::string token;
    std::map<std::string, std::string> proxies, visitors;  // by name
    ~Given() {
        SecureWipe(&token);
        for (auto& kv : proxies) SecureWipe(&kv.second);
        for (auto& kv : visitors) SecureWipe(&kv.second);
    }

    // "" or bad_secret. The body has passed ParseFrpTunnel.
    std::string Read(const json& body) {
        if (JsonHas(body, "token")) {
            if (!JsonGetString(body, "token", &token)) return frp_cfg_err::kBadSecret;
            if (!token.empty() && !IsValidFrpSecret(token)) return frp_cfg_err::kBadSecret;
            hasToken = true;
        }
        std::string code = ReadItems(body, "proxies", &proxies);
        return code.empty() ? ReadItems(body, "visitors", &visitors) : code;
    }

private:
    static std::string ReadItems(const json& body, const char* key, std::map<std::string, std::string>* out) {
        const auto list = body.find(key);
        if (list == body.end()) return std::string();
        for (const json& item : *list) {
            if (!JsonHas(item, "secret")) continue;
            std::string name, secret;
            JsonGetString(item, "name", &name);
            if (!JsonGetString(item, "secret", &secret) || !IsValidFrpSecret(secret)) return frp_cfg_err::kBadSecret;
            (*out)[name] = secret;
            SecureWipe(&secret);
        }
        return std::string();
    }
};

FrpApi::FrpApi(FrpApiOptions o) : opts_(std::move(o)) {
    FrpManagerOptions m = opts_.manager;
    m.dataDir = opts_.dataDir;
    m.tunnel = opts_.tunnel;
    m.egressPermitted = opts_.egressPermitted;
    m.secrets = opts_.book->secrets();
    m.log = opts_.log;
    manager_ = std::make_unique<FrpManager>(std::move(m));
}

void FrpApi::Log(LogLevel level, const std::string& text, const std::string& tunnelId) const {
    if (!opts_.log) return;
    try {
        opts_.log(level, text, {{"tunnel", tunnelId}});
    } catch (...) {
    }
}

void FrpApi::Start() { manager_->Apply(opts_.book->Get().frp); }
void FrpApi::SignalStop() { manager_->SignalStop(); }
void FrpApi::Stop() { manager_->Stop(); }

bool FrpApi::Find(const std::string& id, FrpTunnel* out) const {
    TunnelSet set = opts_.book->Get();
    for (FrpTunnel& t : set.frp) {
        if (t.id == id) {
            *out = std::move(t);
            return true;
        }
    }
    return false;
}

UiResponse FrpApi::Handle(const UiRequest& req, const std::vector<Rule>& rules) {
    if (req.method != "POST") return Err(405, ui_err::kMethodNotAllowed);
    if (req.path == "api/frp") return Write(nullptr, req.body, rules);
    const std::string prefix = "api/frp/";
    if (req.path.compare(0, prefix.size(), prefix) != 0) return Err(404, ui_err::kNotFound);
    const std::string rest = req.path.substr(prefix.size());
    const size_t slash = rest.find('/');
    const std::string action = slash == std::string::npos ? std::string() : rest.substr(slash + 1);
    FrpTunnel t;
    if (!Find(rest.substr(0, slash), &t)) return Err(404, ssh_api_err::kTunnelNotFound);
    if (slash == std::string::npos) return Write(&t, req.body, rules);
    if (action == "enable") return SetEnabled(t, true, rules);
    if (action == "disable") return SetEnabled(t, false, rules);
    if (action == "delete") return Delete(t);
    return Err(404, ui_err::kNotFound);
}

UiResponse FrpApi::Write(const FrpTunnel* before, const std::string& body, const std::vector<Rule>& rules) {
    const json j = ParseJsonNoThrow(body);
    if (!j.is_object()) return Err(400, app_err::kBadBody);
    FrpTunnel after;
    std::string code = ParseFrpTunnel(j, &after);
    if (!code.empty()) return Err(400, code);
    Given g;
    code = g.Read(j);
    if (!code.empty()) return Err(400, code);
    after.id = before ? before->id : NewFrpTunnelId();  // the page never chooses ids
    if (after.id.empty()) return Err(500, store_err::kRngFailed);

    // Which refs stay. A placeholder stands for a secret given here: it is written only once
    // every check has passed.
    after.tokenRef = g.hasToken ? (g.token.empty() ? "" : kPlaceholderRef) : (before ? before->tokenRef : "");
    for (FrpProxy& p : after.proxies) {
        p.secretRef.clear();
        if (!NeedsSecret(p)) continue;
        p.secretRef = g.proxies.count(p.name) ? kPlaceholderRef : StoredRef(before ? &before->proxies : nullptr, p.name);
        if (p.secretRef.empty()) return Err(400, ssh_api_err::kSecretRequired);
    }
    for (FrpVisitor& v : after.visitors) {
        v.secretRef = g.visitors.count(v.name) ? kPlaceholderRef : StoredRef(before ? &before->visitors : nullptr, v.name);
        if (v.secretRef.empty()) return Err(400, ssh_api_err::kSecretRequired);
    }
    return Commit(before, std::move(after), g, rules, before ? "changed" : "added");
}

UiResponse FrpApi::SetEnabled(const FrpTunnel& before, bool enabled, const std::vector<Rule>& rules) {
    FrpTunnel after = before;
    after.enabled = enabled;
    return Commit(&before, std::move(after), Given(), rules, enabled ? "enabled" : "disabled");
}

UiResponse FrpApi::Commit(const FrpTunnel* before, FrpTunnel after, const Given& g, const std::vector<Rule>& rules,
                          const char* what) {
    const std::vector<std::string> addrs = opts_.localAddrs ? opts_.localAddrs() : std::vector<std::string>();
    std::string code = ValidateFrpTunnelChange(before, after, addrs);
    if (!code.empty()) return Err(400, code);
    TunnelSet next = opts_.book->Get();
    size_t at = next.frp.size();
    for (size_t i = 0; i < next.frp.size(); ++i) {
        if (next.frp[i].id == after.id) at = i;
    }
    if (at == next.frp.size()) next.frp.push_back(after);
    next.frp[at] = after;
    std::string who;
    code = ValidateTunnelSet(next, &who);
    if (code.empty()) code = ValidateListenAcross(rules, next, &who);
    if (!code.empty()) return Err(400, code, who);

    // The secrets, then the file.
    SecretStore& secrets = *opts_.book->secrets();
    std::vector<std::string> written;
    const auto undo = [&] {
        for (const std::string& ref : written) secrets.Delete(ref);
    };
    const auto put = [&](std::string* ref, const std::string& value) {
        *ref = secrets.Put(value, &code);
        if (ref->empty()) return false;
        written.push_back(*ref);
        return true;
    };
    bool ok = after.tokenRef != kPlaceholderRef || put(&after.tokenRef, g.token);
    for (FrpProxy& p : after.proxies) {
        if (ok && p.secretRef == kPlaceholderRef) ok = put(&p.secretRef, g.proxies.at(p.name));
    }
    for (FrpVisitor& v : after.visitors) {
        if (ok && v.secretRef == kPlaceholderRef) ok = put(&v.secretRef, g.visitors.at(v.name));
    }
    std::string detail;
    if (ok) {
        next.frp[at] = after;
        ok = opts_.book->Save(next, &code, &detail);
    }
    if (!ok) {
        undo();
        if (StatusForCode(code) != 400) {
            Log(LogLevel::Warn, "saving the FRP tunnels failed: " + code + (detail.empty() ? "" : " (" + detail + ")"),
                after.id);
        }
        return Err(StatusForCode(code), code);
    }

    // What this change replaced is gone now that the file no longer refers to it.
    if (before) {
        const std::set<std::string> kept = FrpSecretRefs(after);
        for (const std::string& ref : FrpSecretRefs(*before)) {
            if (kept.count(ref) == 0) secrets.Delete(ref);
        }
    }
    Log(LogLevel::Info, std::string("frp tunnel ") + what + ": " + after.name, after.id);
    std::set<std::string> restart;
    for (const FrpTunnelStatus& s : manager_->Snapshot()) {
        if (s.id == after.id && IsTerminalFrpCode(s.status)) restart.insert(s.id);
    }
    manager_->Apply(next.frp, restart);
    return Ok(after.id);
}

UiResponse FrpApi::Delete(const FrpTunnel& gone) {
    TunnelSet next = opts_.book->Get();
    next.frp.erase(std::remove_if(next.frp.begin(), next.frp.end(), [&](const FrpTunnel& t) { return t.id == gone.id; }),
                   next.frp.end());
    std::string code, detail;
    if (!opts_.book->Save(next, &code, &detail)) return Err(StatusForCode(code), code);
    for (const std::string& ref : FrpSecretRefs(gone)) opts_.book->secrets()->Delete(ref);
    Log(LogLevel::Info, "frp tunnel removed: " + gone.name, gone.id);
    manager_->Apply(next.frp);
    return Ok(gone.id);
}

json FrpApi::StateJson() const {
    const std::vector<FrpTunnelStatus> statuses = manager_->Snapshot();
    json list = json::array();
    for (const FrpTunnel& t : opts_.book->Get().frp) {
        const FrpTunnelStatus* s = nullptr;
        for (const FrpTunnelStatus& x : statuses) {
            if (x.id == t.id) s = &x;
        }
        json j = FrpTunnelToJson(t);
        j.erase("tokenRef");
        j["tokenSet"] = !t.tokenRef.empty();
        ShowItems(&j["proxies"], s ? &s->proxies : nullptr);
        ShowItems(&j["visitors"], s ? &s->visitors : nullptr);
        j["status"] = s ? s->status : std::string(ssh_status::kStopped);
        j["detail"] = s ? s->detail : std::string();
        j["note"] = s ? s->note : std::string();
        j["retryAt"] = s ? s->retryAtUnixMs : 0;
        j["bytesUp"] = s ? s->bytesUp : 0;
        j["bytesDown"] = s ? s->bytesDown : 0;
        list.push_back(std::move(j));
    }
    return json{{"tunnels", list}};
}

}  // namespace pf
