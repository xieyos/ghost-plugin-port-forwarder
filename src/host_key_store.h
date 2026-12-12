// known_hosts.json: the SSH host keys the user confirmed, {"v":1,"hosts":{"<host>:<port>":
// "SHA256:<base64>"}}. Keyed by the server as written in the tunnel (ASCII lower-case host), the
// way known_hosts is: two tunnels to one server share a confirmation; a tunnel whose server
// changes is unconfirmed again.
//
// The safe direction is "unconfirmed": a missing, corrupt (renamed aside, read as empty) or
// unreadable (left alone; every Put/Forget refused with store_locked) file confirms nothing.
// A fingerprint is never logged.
#pragma once

#include "json_file_store.h"

#include <map>
#include <mutex>
#include <string>

namespace pf {

namespace hostkey_err {
constexpr const char* kBadFingerprint = "bad_fingerprint";
constexpr const char* kTooManyHosts = "too_many_hosts";
}  // namespace hostkey_err

constexpr size_t kMaxKnownHosts = 256;

std::string HostKeyName(const std::string& host, int port);
bool IsFingerprintShaped(const std::string& fp);

class HostKeyStore {
public:
    explicit HostKeyStore(std::wstring dataDir);
    HostKeyStore(const HostKeyStore&) = delete;
    HostKeyStore& operator=(const HostKeyStore&) = delete;

    LoadStatus Load(long long nowUnixSec);
    LoadStatus Load();
    std::string Get(const std::string& host, int port) const;
    // "" or bad_fingerprint, too_many_hosts, store_locked, io_error, rng_failed. The map changes
    // only when the file was written.
    std::string Put(const std::string& host, int port, const std::string& fingerprint);
    std::string Forget(const std::string& host, int port);

private:
    std::string SaveLocked(const std::map<std::string, std::string>& next);

    mutable std::mutex mu_;
    JsonFileStore file_;
    std::map<std::string, std::string> hosts_;
};

}  // namespace pf
