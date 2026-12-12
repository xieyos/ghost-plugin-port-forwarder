// The FRP part of the page's API: the routes under api/frp and the "frp" member of api/state.
//
//   POST api/frp                 a new tunnel: frp_tunnels.h's model, with secrets in the body
//   POST api/frp/<id>            the whole tunnel, replaced
//   POST api/frp/<id>/enable | disable | delete
//
// Secrets in a body: "token" beside "server", and "secret" in an stcp or xtcp proxy or visitor.
// Absent keeps the stored one (a proxy's and a visitor's is found by its name in its own list);
// an empty token clears it; a proxy or visitor that needs a secret and has none, here or
// stored, is secret_required. A ref in a body is ignored: the page never sees one. No answer
// carries a secret or a ref -- api/state shows "tokenSet" and "secretSet".
//
// Every write is judged here in the order ssh_api.h describes: all checks, then the secrets,
// then tunnels.json, then the secrets this change replaced are deleted, and only then is the
// manager re-applied. Saving a tunnel that stopped on a refusal is the user's "try again".
//
// Errors answer {"error":"<code>"} ("tunnelId" when a set check names a tunnel): 400 an
// frp_cfg_err / ssh_cfg_err / rule_err code, bad_body, secret_required; 404 tunnel_not_found,
// not_found; 405; 409 store_locked; 500 io_error, rng_failed, bad_data_dir.
#pragma once

#include "forward_common.h"
#include "frp_manager.h"
#include "frp_tunnels.h"
#include "tunnel_book.h"
#include "ui_server.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace pf {

struct FrpApiOptions {
    std::wstring dataDir;              // frpc's run directories
    std::shared_ptr<TunnelBook> book;  // tunnels.json and the secrets
    std::shared_ptr<TunnelSource> tunnel;  // null standalone
    bool egressPermitted = true;
    LogFn log;
    std::function<std::vector<std::string>()> localAddrs;
    // Timeouts, poll interval, backoff, stop budget. The rest is set by FrpApi itself.
    FrpManagerOptions manager;
};

class FrpApi {
public:
    explicit FrpApi(FrpApiOptions o);
    FrpApi(const FrpApi&) = delete;
    FrpApi& operator=(const FrpApi&) = delete;

    // FrpManager::Apply of the book's tunnels.
    void Start();
    // One api/frp request. The caller has checked the API may write, and holds the write lock;
    // `rules` are the current rules, for the listen check.
    UiResponse Handle(const UiRequest& req, const std::vector<Rule>& rules);
    json StateJson() const;  // {"tunnels":[...]}

    void SignalStop();
    void Stop();

private:
    struct Given;  // frp_api.cpp: the secrets a body carried
    UiResponse Write(const FrpTunnel* before, const std::string& body, const std::vector<Rule>& rules);
    UiResponse SetEnabled(const FrpTunnel& before, bool enabled, const std::vector<Rule>& rules);
    UiResponse Delete(const FrpTunnel& gone);
    // `after` carries the refs it keeps; `given` the secrets that get new ones.
    UiResponse Commit(const FrpTunnel* before, FrpTunnel after, const Given& given, const std::vector<Rule>& rules,
                      const char* what);
    bool Find(const std::string& id, FrpTunnel* out) const;
    void Log(LogLevel level, const std::string& text, const std::string& tunnelId) const;

    FrpApiOptions opts_;
    std::unique_ptr<FrpManager> manager_;
};

}  // namespace pf
