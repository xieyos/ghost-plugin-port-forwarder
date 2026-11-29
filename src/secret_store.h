// Secrets -- SSH passwords, private keys and their passphrases -- as DPAPI blobs in
// <dataDir>\secrets\<ref>.bin. tunnels.json holds only refs (k_<16 hex>).
//
// CryptProtectData with the current user's key and CRYPTPROTECT_UI_FORBIDDEN. The optional
// entropy is "pf-secret:" + ref, which binds a blob to its own name: a blob copied over another
// ref does not decrypt. What DPAPI protects against is someone copying .data and reading it
// elsewhere. It does not protect against processes of the same user, which could call
// CryptUnprotectData just as well.
//
// Write-only toward the page: nothing in the plugin ever sends a secret back. A ref is fresh
// on every Put (the old ref is deleted by the caller once the new one is saved), so a write
// never replaces a file another thread might be reading.
//
// The ref is checked (IsSecretRefShaped) before any path is formed from it: the check is the
// escaping layer. Nothing here logs.
#pragma once

#include <set>
#include <string>

namespace pf {

namespace secret_err {
constexpr const char* kBadRef = "bad_secret_ref";
constexpr const char* kMissing = "secret_missing";
constexpr const char* kUnreadable = "secret_unreadable";
}  // namespace secret_err

constexpr size_t kMaxSecretBytes = 16 * 1024;

void SecureWipe(std::string* s);

class SecretStore {
public:
    explicit SecretStore(std::wstring dataDir);
    SecretStore(const SecretStore&) = delete;
    SecretStore& operator=(const SecretStore&) = delete;

    // Encrypts `value` (at most kMaxSecretBytes; may contain any bytes, NUL included) under a new
    // ref. Creates <dataDir>\secrets\ if needed. The new ref; or "" and *code: too_large,
    // rng_failed, io_error.
    std::string Put(const std::string& value, std::string* code);
    // "" and the plaintext in *value; or bad_secret_ref, secret_missing, secret_unreadable.
    // *value is wiped on every failure.
    std::string Get(const std::string& ref, std::string* value) const;
    // True when <ref>.bin does not exist afterwards (a malformed ref: false, nothing touched).
    bool Delete(const std::string& ref);
    // Deletes every k_<16 hex>.bin whose ref is not in `keep`, and every
    // k_<16 hex>.bin.tmp-<16 hex>. Touches no other name, no directory, no reparse point.
    // (Those exclusions are about entries; the secrets directory itself is enumerated as-is.)
    // Returns how many files were removed.
    int Prune(const std::set<std::string>& keep);

private:
    std::wstring dir_;  // <dataDir>\secrets\ ; "" when dataDir is empty
};

}  // namespace pf
