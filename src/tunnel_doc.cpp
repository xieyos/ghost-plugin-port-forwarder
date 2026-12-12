#include "tunnel_doc.h"

namespace pf {

namespace {

struct Listen {
    const std::string* tunnelId;
    const std::string* addr;
    int port;
};

// The TCP listeners of the enabled tunnels, -L forwards first.
void SshListens(const TunnelSet& set, std::vector<Listen>* out) {
    for (const SshTunnel& t : set.ssh) {
        if (!t.enabled) continue;
        for (const SshForward& f : t.forwards) {
            if (f.dir == SshForwardDir::Local) out->push_back({&t.id, &f.addr, f.port});
        }
    }
}

void VisitorListens(const TunnelSet& set, std::vector<Listen>* out) {
    for (const FrpTunnel& t : set.frp) {
        if (!t.enabled) continue;
        for (const FrpVisitor& v : t.visitors) out->push_back({&t.id, &v.listenAddr, v.listenPort});
    }
}

}  // namespace

std::string ValidateTunnelSet(const TunnelSet& set, std::string* offendingId) {
    std::string code = ValidateSshSet(set.ssh, offendingId);
    if (code.empty()) code = ValidateFrpSet(set.frp, offendingId);
    if (!code.empty()) return code;
    std::vector<Listen> all;
    SshListens(set, &all);  // conflicts among these are ValidateSshSet's
    const size_t firstVisitor = all.size();
    VisitorListens(set, &all);
    for (size_t i = firstVisitor; i < all.size(); ++i) {
        for (size_t k = 0; k < i; ++k) {
            if (!ListenEndpointsOverlap(*all[i].addr, all[i].port, *all[k].addr, all[k].port)) continue;
            if (offendingId) *offendingId = *all[i].tunnelId;
            return rule_err::kListenConflict;
        }
    }
    return std::string();
}

std::string ValidateListenAcross(const std::vector<Rule>& rules, const TunnelSet& set, std::string* offendingId) {
    std::vector<Listen> all;
    SshListens(set, &all);
    VisitorListens(set, &all);
    for (const Listen& l : all) {
        for (const Rule& r : rules) {
            if (!r.enabled || r.proto != Proto::Tcp) continue;
            if (!ListenEndpointsOverlap(r.listenAddr, r.listenPort, *l.addr, l.port)) continue;
            if (offendingId) *offendingId = *l.tunnelId;
            return rule_err::kListenConflict;
        }
    }
    return std::string();
}

std::string ParseTunnelDocument(const json& doc, TunnelSet* out) {
    if (!doc.is_object()) return rule_err::kBadDocument;
    long long v = 0;
    if (!JsonGetInt64(doc, "v", &v) || v != 1) return rule_err::kBadVersion;
    TunnelSet parsed;
    const auto ssh = doc.find("ssh");
    if (ssh != doc.end()) {
        if (!ssh->is_array()) return rule_err::kBadDocument;
        if (ssh->size() > kMaxSshTunnels) return ssh_cfg_err::kTooManyTunnels;
        for (const json& j : *ssh) {
            SshTunnel t;
            std::string code = ParseSshTunnel(j, &t);
            if (code.empty()) code = ValidateStoredSshTunnel(t);
            if (!code.empty()) return code;
            parsed.ssh.push_back(std::move(t));
        }
    }
    const auto frp = doc.find("frp");
    if (frp != doc.end()) {
        if (!frp->is_array()) return rule_err::kBadDocument;
        if (frp->size() > kMaxFrpTunnels) return frp_cfg_err::kTooManyFrp;
        for (const json& j : *frp) {
            FrpTunnel t;
            std::string code = ParseFrpTunnel(j, &t);
            if (code.empty()) code = ValidateStoredFrpTunnel(t);
            if (!code.empty()) return code;
            parsed.frp.push_back(std::move(t));
        }
    }
    const std::string code = ValidateTunnelSet(parsed);
    if (!code.empty()) return code;
    *out = std::move(parsed);
    return std::string();
}

json TunnelDocumentToJson(const TunnelSet& set) {
    json ssh = json::array();
    for (const SshTunnel& t : set.ssh) ssh.push_back(SshTunnelToJson(t));
    json frp = json::array();
    for (const FrpTunnel& t : set.frp) frp.push_back(FrpTunnelToJson(t));
    return json{{"v", 1}, {"ssh", ssh}, {"frp", frp}};
}

std::set<std::string> SecretRefsOf(const TunnelSet& set) {
    std::set<std::string> refs;
    const auto add = [&](const std::string& ref) {
        if (!ref.empty()) refs.insert(ref);
    };
    for (const SshTunnel& t : set.ssh) {
        add(t.secretRef);
        add(t.passphraseRef);
    }
    for (const FrpTunnel& t : set.frp) {
        add(t.tokenRef);
        for (const FrpProxy& p : t.proxies) add(p.secretRef);
        for (const FrpVisitor& v : t.visitors) add(v.secretRef);
    }
    return refs;
}

}  // namespace pf
