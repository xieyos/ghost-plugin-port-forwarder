// The plugin's SSH client, as C++: pf_ssh (rust/pf_ssh, russh) behind src/ssh_ffi.h.
//
// SshSession::Open takes a socket that is already connected to the SSH server -- directly or
// through a Ghost node (DialTcp, dialer.h) -- and owns it from then on, on every path. It
// judges the host key BEFORE any credential is sent: with expectedFingerprint empty it
// refuses with hostkey_unconfirmed and reports the server's fingerprint, so the user can be
// asked; with another key it refuses with hostkey_mismatch. There is no "accept anyway".
//
// Nothing here logs. The caller must not log the options (they hold the secret) nor the
// fingerprint or the server's address: SSH and frps addresses stay out of log.write.
#pragma once

#include "ssh_ffi.h"
#include "unique_socket.h"

#include <cstdint>
#include <memory>
#include <string>

namespace pf {

namespace ssh_err {
constexpr const char* kHostkeyUnconfirmed = "hostkey_unconfirmed";
constexpr const char* kHostkeyMismatch = "hostkey_mismatch";
constexpr const char* kAuthFailed = "ssh_auth_failed";
constexpr const char* kBadKey = "ssh_bad_key";
constexpr const char* kProtocol = "ssh_protocol";
constexpr const char* kTimeout = "ssh_timeout";
constexpr const char* kChannelRefused = "ssh_channel_refused";
constexpr const char* kForwardRefused = "ssh_forward_refused";
constexpr const char* kClosed = "ssh_closed";
}  // namespace ssh_err

// "" for PF_SSH_OK; an ssh_err code; fwd_err::kInternal for PF_SSH_BAD_ARG (a caller bug),
// PF_SSH_INTERNAL and any number this build does not know.
const char* SshCodeName(int32_t code);

struct SshAuth {
    enum class Kind { Password, Key };
    Kind kind = Kind::Password;
    std::string secret;      // the password, or the private key's text
    std::string passphrase;  // Key only; empty = not encrypted
};

struct SshOpenOptions {
    std::string user;
    SshAuth auth;
    std::string expectedFingerprint;  // "SHA256:..."; "" = not confirmed yet
    uint32_t timeoutMs = 10000;
    uint32_t keepaliveSec = 30;
};

struct SshOpenResult {
    std::string code;         // "" on success
    std::string fingerprint;  // whenever the server showed its key
};

class SshSession {
public:
    static std::unique_ptr<SshSession> Open(UniqueSocket sock, const SshOpenOptions& opts, SshOpenResult* result);
    // pf_ssh_close: bounded, about 1 s. Destroying a session while another thread is inside one
    // of its methods is undefined: share it (std::shared_ptr) and let the last owner destroy it.
    ~SshSession();
    SshSession(const SshSession&) = delete;
    SshSession& operator=(const SshSession&) = delete;

    bool Alive() const;
    pf_ssh_stats Stats() const;

    // -L. "" once the server opened the channel (bytes then flow until either side ends);
    // otherwise a code, and `client` is already closed. `host` is sent as written: a name is
    // resolved by the server.
    std::string ForwardLocal(UniqueSocket client, const std::string& host, int port, uint32_t timeoutMs);

    // -R. Asks the server to listen on bindAddr:bindPort (0 = the server picks; *boundPort
    // receives it, and is 0 on any failure) and connects each forwarded connection to
    // targetIp:targetPort -- an IP literal, never a name. A forward the server grants after
    // timeoutMs is cancelled at once: the caller has its ssh_timeout and nothing stays listening.
    // An (address, port) this session already forwards, or is asking for, is refused with
    // ssh_forward_refused before anything is sent.
    std::string ForwardRemote(const std::string& bindAddr, int bindPort, const std::string& targetIp, int targetPort,
                              int* boundPort, uint32_t timeoutMs);

private:
    explicit SshSession(pf_ssh_session* s) : s_(s) {}
    pf_ssh_session* s_;
};

}  // namespace pf
