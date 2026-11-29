//! pf_ssh: the plugin's SSH client, a C interface (src/ssh_ffi.h) over russh.
//!
//! Every function is a blocking call from a C++ thread into one tokio runtime owned here (two
//! worker threads, created on first use, never torn down -- the process exits around it). A
//! panic never crosses the boundary: each entry point answers PF_SSH_INTERNAL instead. A
//! socket handed in is owned from the moment of the call, on every path, including a refusal
//! of the arguments. Nothing in this crate logs.
#![allow(non_camel_case_types)]

mod codes;
mod session;

use std::ffi::{c_char, CStr};
use std::net::{IpAddr, SocketAddr, TcpStream as StdTcp};
use std::os::windows::io::{FromRawSocket, RawSocket};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::OnceLock;
use std::time::Duration;

pub use codes::*;

const INVALID_SOCKET: usize = usize::MAX;

#[repr(C)]
pub struct pf_ssh_config {
    pub user: *const c_char,
    pub auth_kind: i32,
    pub secret: *const u8,
    pub secret_len: usize,
    pub passphrase: *const u8,
    pub passphrase_len: usize,
    pub expected_fingerprint: *const c_char,
    pub timeout_ms: u32,
    pub keepalive_sec: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct pf_ssh_stats {
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub channels_open: u32,
    pub channels_total: u64,
}

/// Opaque to C.
pub struct pf_ssh_session {
    inner: session::Session,
}

fn runtime() -> Option<&'static tokio::runtime::Runtime> {
    static RT: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("pf-ssh")
            .enable_all()
            .build()
            .ok()
    })
    .as_ref()
}

fn guard(f: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(PF_SSH_INTERNAL)
}

fn ms(v: u32) -> Duration {
    Duration::from_millis(u64::from(v))
}

unsafe fn adopt(sock: usize) -> Option<StdTcp> {
    if sock == INVALID_SOCKET {
        None
    } else {
        Some(StdTcp::from_raw_socket(sock as RawSocket))
    }
}

unsafe fn c_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        None
    } else {
        CStr::from_ptr(p).to_str().ok()
    }
}

unsafe fn utf8<'a>(p: *const u8, n: usize) -> Option<&'a str> {
    if n == 0 {
        return Some("");
    }
    if p.is_null() {
        return None;
    }
    std::str::from_utf8(std::slice::from_raw_parts(p, n)).ok()
}

unsafe fn write_fp(out: *mut c_char, cap: usize, fp: &str) {
    if out.is_null() || cap == 0 {
        return;
    }
    let n = fp.len().min(cap - 1);
    std::ptr::copy_nonoverlapping(fp.as_ptr() as *const c_char, out, n);
    *out.add(n) = 0;
}

unsafe fn parse_config(c: &pf_ssh_config) -> Option<session::OpenConfig> {
    let user = c_str(c.user)?;
    if user.is_empty() || user.len() > 255 {
        return None;
    }
    let secret = utf8(c.secret, c.secret_len)?.to_string();
    let auth = match c.auth_kind {
        PF_SSH_AUTH_PASSWORD => session::AuthInput::Password(secret),
        PF_SSH_AUTH_KEY => {
            let pass = utf8(c.passphrase, c.passphrase_len)?;
            session::AuthInput::Key {
                text: secret,
                passphrase: if pass.is_empty() { None } else { Some(pass.to_string()) },
            }
        }
        _ => return None,
    };
    let expected = c_str(c.expected_fingerprint)?.to_string();
    if c.timeout_ms == 0 || c.timeout_ms > 60_000 {
        return None;
    }
    Some(session::OpenConfig {
        user: user.to_string(),
        auth,
        expected_fingerprint: expected,
        timeout: ms(c.timeout_ms),
        keepalive: if c.keepalive_sec == 0 { None } else { Some(Duration::from_secs(u64::from(c.keepalive_sec))) },
    })
}

#[no_mangle]
pub unsafe extern "C" fn pf_ssh_open(
    sock: usize,
    cfg: *const pf_ssh_config,
    out: *mut *mut pf_ssh_session,
    fp_out: *mut c_char,
    fp_cap: usize,
) -> i32 {
    let stream = adopt(sock); // owned from here: dropped, and so closed, on every path below
    guard(move || {
        if !out.is_null() {
            *out = std::ptr::null_mut();
        }
        write_fp(fp_out, fp_cap, "");
        let (Some(stream), Some(cfg), false) = (stream, cfg.as_ref(), out.is_null()) else {
            return PF_SSH_BAD_ARG;
        };
        let Some(oc) = parse_config(cfg) else { return PF_SSH_BAD_ARG };
        let Some(rt) = runtime() else { return PF_SSH_INTERNAL };
        let opened = rt.block_on(session::Session::open(stream, oc));
        write_fp(fp_out, fp_cap, &opened.fingerprint);
        if let Some(s) = opened.session {
            *out = Box::into_raw(Box::new(pf_ssh_session { inner: s }));
        }
        opened.code
    })
}

#[no_mangle]
pub unsafe extern "C" fn pf_ssh_is_alive(s: *const pf_ssh_session) -> i32 {
    match s.as_ref() {
        Some(s) => i32::from(s.inner.alive()),
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn pf_ssh_get_stats(s: *const pf_ssh_session, out: *mut pf_ssh_stats) {
    if let Some(o) = out.as_mut() {
        *o = s.as_ref().map(|s| s.inner.stats()).unwrap_or_default();
    }
}

#[no_mangle]
pub unsafe extern "C" fn pf_ssh_forward_local(
    s: *mut pf_ssh_session,
    client: usize,
    host: *const c_char,
    port: u16,
    timeout_ms: u32,
) -> i32 {
    let client = adopt(client); // owned from here
    guard(move || {
        let (Some(s), Some(client), Some(host)) = (s.as_ref(), client, c_str(host)) else {
            return PF_SSH_BAD_ARG;
        };
        if host.is_empty() || host.len() > 253 || port == 0 || timeout_ms == 0 {
            return PF_SSH_BAD_ARG;
        }
        let Some(rt) = runtime() else { return PF_SSH_INTERNAL };
        // The timeout is applied inside the session's future: tokio's timers need the runtime's
        // context when they are created, not only when they are polled.
        rt.block_on(s.inner.forward_local(client, host.to_string(), port, ms(timeout_ms)))
    })
}

#[no_mangle]
pub unsafe extern "C" fn pf_ssh_forward_remote(
    s: *mut pf_ssh_session,
    bind_addr: *const c_char,
    bind_port: u16,
    target_ip: *const c_char,
    target_port: u16,
    bound_port: *mut u16,
    timeout_ms: u32,
) -> i32 {
    guard(move || {
        if !bound_port.is_null() {
            *bound_port = 0;
        }
        let (Some(s), Some(bind), Some(ip), false) =
            (s.as_ref(), c_str(bind_addr), c_str(target_ip), bound_port.is_null())
        else {
            return PF_SSH_BAD_ARG;
        };
        if bind.is_empty() || bind.len() > 253 || target_port == 0 || timeout_ms == 0 {
            return PF_SSH_BAD_ARG;
        }
        let Ok(ip) = ip.parse::<IpAddr>() else { return PF_SSH_BAD_ARG }; // a literal, never a name
        let Some(rt) = runtime() else { return PF_SSH_INTERNAL };
        // As in pf_ssh_forward_local, the timeout is created inside the runtime.
        let (code, port) =
            rt.block_on(s.inner.forward_remote(bind.to_string(), bind_port, SocketAddr::new(ip, target_port), ms(timeout_ms)));
        *bound_port = port;
        code
    })
}

#[no_mangle]
pub unsafe extern "C" fn pf_ssh_close(s: *mut pf_ssh_session) {
    if s.is_null() {
        return;
    }
    let session = Box::from_raw(s);
    let _ = guard(move || {
        if let Some(rt) = runtime() {
            rt.block_on(session.inner.close());
        }
        PF_SSH_OK
    });
}

#[cfg(test)]
mod layout_tests {
    // src/ssh_client.cpp static_asserts the same two sizes.
    #[test]
    fn layouts() {
        assert_eq!(std::mem::size_of::<super::pf_ssh_config>(), 64);
        assert_eq!(std::mem::size_of::<super::pf_ssh_stats>(), 32);
    }
}
