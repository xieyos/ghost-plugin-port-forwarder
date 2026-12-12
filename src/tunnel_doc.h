// tunnels.json as one document: {"v":1,"ssh":[...],"frp":[...]} (ssh_tunnels.h, frp_tunnels.h),
// and the checks that cross its sections. Pure logic.
//
// A local port is a local port, whichever section asked for it: the enabled -L forwards and
// the enabled frp visitors share one table, and ValidateListenAcross holds it against the TCP
// rules of rules.json.
#pragma once

#include "frp_tunnels.h"
#include "json_util.h"
#include "rules.h"
#include "ssh_tunnels.h"

#include <set>
#include <string>
#include <vector>

namespace pf {

struct TunnelSet {
    std::vector<SshTunnel> ssh;
    std::vector<FrpTunnel> frp;
};

// ValidateSshSet, ValidateFrpSet, then listen_conflict between a visitor and any other visitor
// or -L forward of an enabled tunnel. `offendingId` receives the tunnel id involved.
std::string ValidateTunnelSet(const TunnelSet& set, std::string* offendingId = nullptr);

// listen_conflict between an enabled TCP rule and an enabled tunnel's -L forward or visitor.
// `offendingId` receives the tunnel id.
std::string ValidateListenAcross(const std::vector<Rule>& rules, const TunnelSet& set,
                                 std::string* offendingId = nullptr);

// v == 1; each section absent (none) or an array of tunnels that each parse and pass their
// stored check; then ValidateTunnelSet. `out` untouched on failure.
std::string ParseTunnelDocument(const json& doc, TunnelSet* out);
json TunnelDocumentToJson(const TunnelSet& set);

// Every secret the set refers to: what SecretStore::Prune must keep.
std::set<std::string> SecretRefsOf(const TunnelSet& set);

}  // namespace pf
