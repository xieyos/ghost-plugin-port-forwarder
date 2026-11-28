#include "ssh_client.h"

#include "forward_common.h"

namespace pf {

// The layouts Rust declares #[repr(C)] (rust/pf_ssh/src/lib.rs asserts the same sizes).
static_assert(sizeof(pf_ssh_config) == 64, "pf_ssh_config layout");
static_assert(sizeof(pf_ssh_stats) == 32, "pf_ssh_stats layout");

const char* SshCodeName(int32_t code) {
    switch (code) {
        case PF_SSH_OK: return "";
        case PF_SSH_TIMEOUT: return ssh_err::kTimeout;
        case PF_SSH_PROTOCOL: return ssh_err::kProtocol;
        case PF_SSH_HOSTKEY_UNCONFIRMED: return ssh_err::kHostkeyUnconfirmed;
        case PF_SSH_HOSTKEY_MISMATCH: return ssh_err::kHostkeyMismatch;
        case PF_SSH_AUTH_FAILED: return ssh_err::kAuthFailed;
        case PF_SSH_BAD_KEY: return ssh_err::kBadKey;
        case PF_SSH_CHANNEL_REFUSED: return ssh_err::kChannelRefused;
        case PF_SSH_FORWARD_REFUSED: return ssh_err::kForwardRefused;
        case PF_SSH_CLOSED: return ssh_err::kClosed;
        default: return fwd_err::kInternal;  // BAD_ARG, INTERNAL, unknown
    }
}

std::unique_ptr<SshSession> SshSession::Open(UniqueSocket sock, const SshOpenOptions& o, SshOpenResult* result) {
    pf_ssh_config c = {};
    c.user = o.user.c_str();
    c.auth_kind = o.auth.kind == SshAuth::Kind::Password ? PF_SSH_AUTH_PASSWORD : PF_SSH_AUTH_KEY;
    c.secret = reinterpret_cast<const uint8_t*>(o.auth.secret.data());
    c.secret_len = o.auth.secret.size();
    c.passphrase = reinterpret_cast<const uint8_t*>(o.auth.passphrase.data());
    c.passphrase_len = o.auth.passphrase.size();
    c.expected_fingerprint = o.expectedFingerprint.c_str();
    c.timeout_ms = o.timeoutMs;
    c.keepalive_sec = o.keepaliveSec;
    char fp[128] = {};
    pf_ssh_session* s = nullptr;
    // From here pf_ssh owns the socket, whatever it answers.
    const int32_t rc = pf_ssh_open(static_cast<uintptr_t>(sock.Release()), &c, &s, fp, sizeof(fp));
    if (result) {
        result->code = SshCodeName(rc);
        result->fingerprint = fp;
    }
    if (rc != PF_SSH_OK || !s) {
        if (s) pf_ssh_close(s);
        if (result && result->code.empty()) result->code = fwd_err::kInternal;
        return nullptr;
    }
    return std::unique_ptr<SshSession>(new SshSession(s));
}

SshSession::~SshSession() { pf_ssh_close(s_); }

bool SshSession::Alive() const { return pf_ssh_is_alive(s_) == 1; }

pf_ssh_stats SshSession::Stats() const {
    pf_ssh_stats st = {};
    pf_ssh_get_stats(s_, &st);
    return st;
}

std::string SshSession::ForwardLocal(UniqueSocket client, const std::string& host, int port, uint32_t timeoutMs) {
    if (port < 1 || port > 65535) return fwd_err::kInternal;  // `client` closes here
    const int32_t rc = pf_ssh_forward_local(s_, static_cast<uintptr_t>(client.Release()), host.c_str(),
                                            static_cast<uint16_t>(port), timeoutMs);
    return SshCodeName(rc);
}

std::string SshSession::ForwardRemote(const std::string& bindAddr, int bindPort, const std::string& targetIp,
                                      int targetPort, int* boundPort, uint32_t timeoutMs) {
    if (boundPort) *boundPort = 0;
    if (bindPort < 0 || bindPort > 65535 || targetPort < 1 || targetPort > 65535) return fwd_err::kInternal;
    uint16_t bound = 0;
    const int32_t rc = pf_ssh_forward_remote(s_, bindAddr.c_str(), static_cast<uint16_t>(bindPort), targetIp.c_str(),
                                             static_cast<uint16_t>(targetPort), &bound, timeoutMs);
    if (boundPort) *boundPort = bound;
    return SshCodeName(rc);
}

}  // namespace pf
