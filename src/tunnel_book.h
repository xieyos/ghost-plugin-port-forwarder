// The tunnels as they are on disk: tunnels.json, the set it holds now, and the secrets it
// refers to. One owner for both sections, because a save writes the whole file: SshApi and
// FrpApi each take the current set, change their own part and save it here.
//
// Writers are serialized by the App's write lock (app.h); the lock in here only lets readers
// (api/state, a supervisor's start) copy the set while a save publishes the next one.
#pragma once

#include "json_util.h"
#include "secret_store.h"
#include "tunnel_doc.h"
#include "tunnel_store.h"

#include <memory>
#include <mutex>
#include <string>

namespace pf {

class TunnelBook {
public:
    explicit TunnelBook(const std::wstring& dataDir);
    TunnelBook(const TunnelBook&) = delete;
    TunnelBook& operator=(const TunnelBook&) = delete;

    // Reads tunnels.json, and prunes secrets nothing refers to -- only when the file loaded
    // cleanly (or is missing) and no tunnels.json.corrupt-* is left: the user may put that copy
    // back, refs and all.
    TunnelLoadResult Load();
    TunnelSet Get() const;
    // Writes the file, then publishes `next`. On failure nothing changed.
    bool Save(const TunnelSet& next, std::string* code, std::string* detail = nullptr);

    const std::shared_ptr<SecretStore>& secrets() const { return secrets_; }
    // {"status","code","corrupt","corruptFile","locked"}
    json StoreJson() const;

private:
    TunnelStore store_;
    const std::shared_ptr<SecretStore> secrets_;
    mutable std::mutex mu_;
    TunnelSet set_;
    TunnelLoadResult load_;  // without its set
};

}  // namespace pf
