/* The C interface of pf_ssh (rust/pf_ssh), the plugin's SSH client over russh.
 *
 * Every function blocks the calling C++ thread while pf_ssh's own tokio runtime does the
 * work (two worker threads, created on first use, never torn down). Never call these from
 * a pf_ssh thread -- there is no way to, nothing calls back into C++.
 *
 * Ownership: a SOCKET passed in (`sock`, `client`) belongs to pf_ssh from the moment of the
 * call, on EVERY return -- success, failure, and a refusal of the arguments. The caller
 * must not use or close it afterwards.
 *
 * A panic inside pf_ssh never crosses this boundary: the function answers PF_SSH_INTERNAL.
 *
 * The numbers below are a contract with rust/pf_ssh/src/codes.rs; its unit test reads this
 * file and fails when they disagree. */
#ifndef PF_SSH_FFI_H
#define PF_SSH_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    PF_SSH_OK = 0,
    PF_SSH_BAD_ARG = 1,              /* a null pointer, an empty or overlong string, a zero target port or timeout */
    PF_SSH_TIMEOUT = 2,              /* the call's own time limit ran out */
    PF_SSH_PROTOCOL = 3,             /* not an SSH server, or the protocol failed */
    PF_SSH_HOSTKEY_UNCONFIRMED = 4,  /* no expected fingerprint: nothing was sent after the key */
    PF_SSH_HOSTKEY_MISMATCH = 5,     /* the server's key is not the confirmed one */
    PF_SSH_AUTH_FAILED = 6,          /* the server refused the password or the key */
    PF_SSH_BAD_KEY = 7,              /* the private key cannot be read: format or passphrase */
    PF_SSH_CHANNEL_REFUSED = 8,      /* the server refused a direct-tcpip channel */
    PF_SSH_FORWARD_REFUSED = 9,      /* the server refused tcpip-forward */
    PF_SSH_CLOSED = 10,              /* the session has ended */
    PF_SSH_INTERNAL = 11             /* a panic or an unexpected failure inside pf_ssh */
};

enum {
    PF_SSH_AUTH_PASSWORD = 1,
    PF_SSH_AUTH_KEY = 2
};

typedef struct pf_ssh_session pf_ssh_session;

typedef struct pf_ssh_config {
    const char* user;                 /* UTF-8, NUL-terminated, 1..255 bytes */
    int32_t auth_kind;                /* PF_SSH_AUTH_* */
    const uint8_t* secret;            /* the password, or the private key's text (OpenSSH/PEM/PPK), UTF-8 */
    size_t secret_len;
    const uint8_t* passphrase;        /* key only; passphrase_len 0 = the key is not encrypted */
    size_t passphrase_len;
    const char* expected_fingerprint; /* "SHA256:<base64>"; "" = the user has not confirmed one */
    uint32_t timeout_ms;              /* handshake + authentication, 1..60000 */
    uint32_t keepalive_sec;           /* 0 = no keepalive */
} pf_ssh_config;

typedef struct pf_ssh_stats {
    uint64_t bytes_up;        /* into the session (toward the server), counted when a channel ends */
    uint64_t bytes_down;      /* out of the session, counted when a channel ends */
    uint32_t channels_open;
    uint64_t channels_total;
} pf_ssh_stats;

/* Handshake, host-key check, authentication. On PF_SSH_OK *out is the session; otherwise
 * *out is NULL. `fp_out` (fp_cap bytes, NUL-terminated, may be truncated) receives the
 * server's SHA256 fingerprint whenever the server showed its key -- on success and on both
 * host-key failures -- and "" otherwise. fp_out NULL or fp_cap 0: nothing is written. */
int32_t pf_ssh_open(uintptr_t sock, const pf_ssh_config* cfg, pf_ssh_session** out,
                    char* fp_out, size_t fp_cap);

/* -L: opens a direct-tcpip channel to host:port (a name is sent as is and resolved by the
 * server) and moves bytes between it and `client` until either side ends; returns once the
 * server has answered the channel request, or after timeout_ms (0 = PF_SSH_BAD_ARG). */
int32_t pf_ssh_forward_local(pf_ssh_session* s, uintptr_t client, const char* host, uint16_t port,
                             uint32_t timeout_ms);

/* -R: asks the server to listen on bind_addr:bind_port (0 = the server picks; *bound_port
 * receives the port) and connects each forwarded connection to target_ip:target_port, an IP
 * literal. Returns once the server has answered, or after timeout_ms (0 = PF_SSH_BAD_ARG).
 * An (address, port) this session already forwards, or is asking for, is refused with
 * PF_SSH_FORWARD_REFUSED before anything is sent. */
int32_t pf_ssh_forward_remote(pf_ssh_session* s, const char* bind_addr, uint16_t bind_port,
                              const char* target_ip, uint16_t target_port, uint16_t* bound_port,
                              uint32_t timeout_ms);

/* 1 while the session is up, 0 once it has ended (or s is NULL). Never blocks. */
int32_t pf_ssh_is_alive(const pf_ssh_session* s);

/* Never blocks. Zeroes *out when s is NULL. */
void pf_ssh_get_stats(const pf_ssh_session* s, pf_ssh_stats* out);

/* Disconnects, ends every channel and frees the session. Returns within about 1 s.
 * Must not be called while another call on the same session is still in progress on another
 * thread; the caller orders them (after it returns, the session is freed). */
void pf_ssh_close(pf_ssh_session* s);

#ifdef __cplusplus
}
#endif

#endif /* PF_SSH_FFI_H */
