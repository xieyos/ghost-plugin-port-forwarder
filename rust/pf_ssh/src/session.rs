//! One SSH session: handshake, host key, authentication, then channels (-L and -R).
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client;
use russh::keys::{decode_secret_key, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::codes::*;
use crate::pf_ssh_stats;

pub enum AuthInput {
    Password(String),
    Key { text: String, passphrase: Option<String> },
}

pub struct OpenConfig {
    pub user: String,
    pub auth: AuthInput,
    pub expected_fingerprint: String,
    pub timeout: Duration,
    pub keepalive: Option<Duration>,
}

pub struct Opened {
    pub code: i32,
    pub fingerprint: String,
    pub session: Option<Session>,
}

enum Auth {
    Password(String),
    Key(Arc<PrivateKey>),
}

#[derive(Default)]
struct Stats {
    up: AtomicU64,
    down: AtomicU64,
    open: AtomicU32,
    total: AtomicU64,
}

/// What a session's tasks share with the handler (which russh owns).
struct Shared {
    stats: Stats,
    tasks: Mutex<JoinSet<()>>,
    /// -R: (address, port) as the server reports them -> where to connect.
    remotes: Mutex<HashMap<(String, u32), SocketAddr>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Verdict {
    NotSeen,
    Accepted,
    Unconfirmed,
    Mismatch,
}

struct HostKey {
    fingerprint: String,
    verdict: Verdict,
}

pub struct Handler {
    expected: String,
    hostkey: Arc<Mutex<HostKey>>,
    shared: Arc<Shared>,
}

impl client::Handler for Handler {
    type Error = russh::Error;

    // Runs before authentication: answering false ends the session there, so no credential is
    // ever sent to a server whose key the user has not confirmed.
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let fingerprint = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.fingerprint(HashAlg::Sha256).to_string(),
            _ => String::new(), // a certificate is not something the user confirmed
        };
        let verdict = if fingerprint.is_empty() || self.expected.is_empty() {
            Verdict::Unconfirmed
        } else if fingerprint == self.expected {
            Verdict::Accepted
        } else {
            Verdict::Mismatch
        };
        let mut st = self.hostkey.lock().unwrap();
        st.fingerprint = fingerprint;
        st.verdict = verdict;
        Ok(verdict == Verdict::Accepted)
    }

    // -R: a connection the server accepted on a port we asked it to listen on. Unknown
    // (address, port): refused (the reply is dropped unanswered, which russh sends as a
    // failure). The target is connected first; only then is the channel accepted, so a dead
    // target refuses the channel instead of opening one that goes nowhere.
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let key = (connected_address.to_string(), connected_port);
        let target = self.shared.remotes.lock().unwrap().get(&key).copied();
        let Some(target) = target else { return Ok(()) };
        let shared = self.shared.clone();
        let mut tasks = self.shared.tasks.lock().unwrap();
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(target)).await {
                Ok(Ok(tcp)) => {
                    let _ = tcp.set_nodelay(true);
                    reply.accept().await;
                    shared.stats.open.fetch_add(1, Relaxed);
                    shared.stats.total.fetch_add(1, Relaxed);
                    pump(shared, tcp, channel).await;
                }
                _ => drop(reply),
            }
        });
        Ok(())
    }

    // Every other channel the server may open toward us is refused: the plugin only accepts
    // the forwarded-tcpip channels it asked for. russh's defaults accept these; returning
    // without touching `reply` drops it unanswered, which russh sends as an open failure.
    // (RFC 4254 6.3.2: an X11 channel that was not requested MUST be refused.)
    async fn server_channel_open_session(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _socket_path: &str,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _socket_path: &str,
        _reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

pub struct Session {
    // Shared with the session's tasks: a channel open runs in one (see forward_local).
    handle: Arc<client::Handle<Handler>>,
    shared: Arc<Shared>,
}

fn failed(code: i32, fingerprint: String) -> Opened {
    Opened { code, fingerprint, session: None }
}

impl Session {
    pub async fn open(stream: std::net::TcpStream, cfg: OpenConfig) -> Opened {
        // The key is read before a byte goes out: a key that cannot be read costs no handshake.
        let auth = match cfg.auth {
            AuthInput::Password(p) => Auth::Password(p),
            AuthInput::Key { text, passphrase } => match decode_secret_key(&text, passphrase.as_deref()) {
                Ok(k) => Auth::Key(Arc::new(k)),
                Err(_) => return failed(PF_SSH_BAD_KEY, String::new()),
            },
        };
        // A second handle on the same socket, kept to shut the connection down on a failed open:
        // once the handshake has started, russh's session task holds the stream, and a server
        // that stalls mid-handshake would otherwise keep it open after the caller has its answer.
        let Ok(kill) = stream.try_clone() else { return failed(PF_SSH_INTERNAL, String::new()) };
        if stream.set_nonblocking(true).is_err() {
            return failed(PF_SSH_INTERNAL, String::new());
        }
        let Ok(tcp) = TcpStream::from_std(stream) else { return failed(PF_SSH_INTERNAL, String::new()) };
        let _ = tcp.set_nodelay(true);

        let hostkey = Arc::new(Mutex::new(HostKey { fingerprint: String::new(), verdict: Verdict::NotSeen }));
        let shared = Arc::new(Shared {
            stats: Stats::default(),
            tasks: Mutex::new(JoinSet::new()),
            remotes: Mutex::new(HashMap::new()),
        });
        let handler = Handler { expected: cfg.expected_fingerprint, hostkey: hostkey.clone(), shared: shared.clone() };
        let config = client::Config {
            inactivity_timeout: None,
            keepalive_interval: cfg.keepalive,
            keepalive_max: 3,
            nodelay: true,
            ..Default::default()
        };
        let user = cfg.user;

        // (handle if the handshake succeeded, whether authentication succeeded)
        let attempt = async move {
            let mut handle = match client::connect_stream(Arc::new(config), tcp, handler).await {
                Ok(h) => h,
                Err(_) => return (None, false),
            };
            let result = match auth {
                Auth::Password(p) => handle.authenticate_password(user, p).await,
                Auth::Key(k) => {
                    // Only an RSA key needs the server's hash choice (and asking can wait 1 s).
                    let hash = if k.algorithm().is_rsa() {
                        handle.best_supported_rsa_hash().await.ok().flatten().flatten()
                    } else {
                        None
                    };
                    handle.authenticate_publickey(user, PrivateKeyWithHashAlg::new(k, hash)).await
                }
            };
            match result {
                Ok(r) if r.success() => (Some(handle), true),
                Ok(_) => (Some(handle), false),
                Err(_) => (None, false),
            }
        };
        let outcome = tokio::time::timeout(cfg.timeout, attempt).await;
        let (fingerprint, verdict) = {
            let st = hostkey.lock().unwrap();
            (st.fingerprint.clone(), st.verdict)
        };
        let shut = || {
            let _ = kill.shutdown(std::net::Shutdown::Both);
        };
        match outcome {
            Err(_) => {
                shut();
                failed(PF_SSH_TIMEOUT, fingerprint)
            }
            Ok((Some(handle), true)) => Opened { code: PF_SSH_OK, fingerprint, session: Some(Session { handle: Arc::new(handle), shared }) },
            Ok((Some(handle), false)) => {
                let _ = tokio::time::timeout(
                    Duration::from_millis(500),
                    handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
                )
                .await;
                drop(handle);
                shut();
                failed(PF_SSH_AUTH_FAILED, fingerprint)
            }
            Ok((None, _)) => {
                shut();
                failed(
                    match verdict {
                        Verdict::Unconfirmed => PF_SSH_HOSTKEY_UNCONFIRMED,
                        Verdict::Mismatch => PF_SSH_HOSTKEY_MISMATCH,
                        Verdict::NotSeen | Verdict::Accepted => PF_SSH_PROTOCOL,
                    },
                    fingerprint,
                )
            }
        }
    }

    pub fn alive(&self) -> bool {
        !self.handle.is_closed()
    }

    pub fn stats(&self) -> pf_ssh_stats {
        let s = &self.shared.stats;
        pf_ssh_stats {
            bytes_up: s.up.load(Relaxed),
            bytes_down: s.down.load(Relaxed),
            channels_open: s.open.load(Relaxed),
            channels_total: s.total.load(Relaxed),
        }
    }

    /// -L. Returns once the server has answered the channel request, or after `timeout`; the
    /// bytes then move in a task of this session until either side ends (or the session closes).
    ///
    /// The request runs in a task of the session rather than in this call: russh ignores a
    /// confirmation that arrives after the waiting future was dropped, so a timed-out request
    /// would leave the server's channel -- and its connection to the target -- open until the
    /// session ends. The task outlives the timeout and closes a channel that opens too late.
    pub async fn forward_local(&self, client: std::net::TcpStream, host: String, port: u16, timeout: Duration) -> i32 {
        if client.set_nonblocking(true).is_err() {
            return PF_SSH_INTERNAL;
        }
        let Ok(tcp) = TcpStream::from_std(client) else { return PF_SSH_INTERNAL };
        let _ = tcp.set_nodelay(true);

        let (tx, mut rx) = oneshot::channel::<Result<russh::Channel<client::Msg>, i32>>();
        let handle = self.handle.clone();
        {
            let mut tasks = self.shared.tasks.lock().unwrap();
            while tasks.try_join_next().is_some() {}
            tasks.spawn(async move {
                // The originator is not the local client's address: the server learns nothing
                // about who connected to the plugin's listener.
                let answer = match handle.channel_open_direct_tcpip(host, u32::from(port), "127.0.0.1", 0).await {
                    Ok(channel) => Ok(channel),
                    Err(_) if handle.is_closed() => Err(PF_SSH_CLOSED),
                    Err(_) => Err(PF_SSH_CHANNEL_REFUSED),
                };
                // The caller gave up: a channel that opened late is closed at once.
                if let Err(Ok(late)) = tx.send(answer) {
                    let _ = late.close().await;
                }
            });
        }
        match tokio::time::timeout(timeout, &mut rx).await {
            Ok(Ok(Ok(channel))) => {
                spawn_pump(&self.shared, tcp, channel);
                PF_SSH_OK
            }
            Ok(Ok(Err(code))) => code,
            Ok(Err(_)) => PF_SSH_CLOSED, // the task was aborted: the session is closing
            Err(_) => {
                // From here the task's send fails, so it closes a late channel itself -- unless
                // the answer landed in the instant before: then it is closed here.
                rx.close();
                if let Ok(Ok(late)) = rx.try_recv() {
                    self.shared.tasks.lock().unwrap().spawn(async move {
                        let _ = late.close().await;
                    });
                }
                PF_SSH_TIMEOUT
            }
        }
    }

    /// -R. Returns (code, bound port) once the server has answered tcpip-forward, or
    /// (PF_SSH_TIMEOUT, 0) after `timeout`.
    ///
    /// Like forward_local, the request runs in a task of the session: a grant that arrives after
    /// the caller gave up would otherwise leave the server listening for the rest of the session.
    /// The task outlives the timeout, and withdraws a late grant (cancel-tcpip-forward) at once.
    pub async fn forward_remote(&self, bind_addr: String, bind_port: u16, target: SocketAddr, timeout: Duration) -> (i32, u16) {
        let (tx, mut rx) = oneshot::channel::<(i32, u16)>();
        let handle = self.handle.clone();
        let shared = self.shared.clone();
        let addr = bind_addr.clone();
        {
            let mut tasks = self.shared.tasks.lock().unwrap();
            while tasks.try_join_next().is_some() {}
            tasks.spawn(async move {
                let answer = request_forward(&handle, &shared, &addr, bind_port, target).await;
                // The caller gave up: a forward granted late is withdrawn at once.
                if let Err((PF_SSH_OK, port)) = tx.send(answer) {
                    withdraw_forward(&handle, &shared, addr, port, target).await;
                }
            });
        }
        match tokio::time::timeout(timeout, &mut rx).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(_)) => (PF_SSH_CLOSED, 0), // the task was aborted: the session is closing
            Err(_) => {
                // From here the task's send fails, so it withdraws a late grant itself -- unless
                // the answer landed in the instant before: then it is withdrawn here.
                rx.close();
                if let Ok((PF_SSH_OK, port)) = rx.try_recv() {
                    let handle = self.handle.clone();
                    let shared = self.shared.clone();
                    self.shared.tasks.lock().unwrap().spawn(async move {
                        withdraw_forward(&handle, &shared, bind_addr, port, target).await;
                    });
                }
                (PF_SSH_TIMEOUT, 0)
            }
        }
    }

    pub async fn close(self) {
        let _ = tokio::time::timeout(
            Duration::from_millis(500),
            self.handle.disconnect(russh::Disconnect::ByApplication, "", "en"),
        )
        .await;
        self.shared.tasks.lock().unwrap().abort_all();
    }
}

/// Moves bytes between a TCP socket and a channel until both directions end. copy_bidirectional
/// forwards each side's EOF to the other (half-close). Bytes are counted when the channel
/// ends; "up" is toward the server.
async fn pump(shared: Arc<Shared>, mut tcp: TcpStream, channel: russh::Channel<client::Msg>) {
    let mut stream = channel.into_stream();
    if let Ok((up, down)) = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await {
        shared.stats.up.fetch_add(up, Relaxed);
        shared.stats.down.fetch_add(down, Relaxed);
    }
    shared.stats.open.fetch_sub(1, Relaxed);
}

/// Asks the server for a -R forward and registers its target. A fixed port is registered
/// before asking, so no forwarded connection can arrive unknown; with port 0 it can only be
/// registered once the server named the port, and a connection racing that answer is refused.
/// On any failure nothing this call registered stays registered.
async fn request_forward(
    handle: &client::Handle<Handler>,
    shared: &Shared,
    bind_addr: &str,
    bind_port: u16,
    target: SocketAddr,
) -> (i32, u16) {
    let key = |p: u32| (bind_addr.to_string(), p);
    let fixed = u32::from(bind_port);
    // Only an entry this call inserted is removed on failure. A fixed (address, port) that is
    // already registered -- forwarded, or being asked for -- is refused here, before anything
    // is sent: a server that granted the duplicate would overwrite the first forward's target,
    // and withdrawing a late grant would cancel the first forward's listener.
    let inserted = if fixed == 0 {
        false
    } else {
        let mut remotes = shared.remotes.lock().unwrap();
        match remotes.entry(key(fixed)) {
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(target);
                true
            }
            std::collections::hash_map::Entry::Occupied(_) => return (PF_SSH_FORWARD_REFUSED, 0),
        }
    };
    let unregister = || {
        if inserted {
            shared.remotes.lock().unwrap().remove(&key(fixed));
        }
    };
    match handle.tcpip_forward(bind_addr.to_string(), fixed).await {
        Ok(answered) => {
            // russh reports 0 when a fixed port was granted (the reply carries no port).
            let port = if fixed == 0 { answered } else { fixed };
            if port == 0 || port > 65535 {
                unregister();
                return (PF_SSH_PROTOCOL, 0);
            }
            shared.remotes.lock().unwrap().insert(key(port), target);
            (PF_SSH_OK, port as u16)
        }
        Err(_) => {
            unregister();
            (if handle.is_closed() { PF_SSH_CLOSED } else { PF_SSH_FORWARD_REFUSED }, 0)
        }
    }
}

/// Undoes a granted forward nobody is waiting for: forgets its target (if it is still ours)
/// and asks the server to stop listening.
async fn withdraw_forward(handle: &client::Handle<Handler>, shared: &Shared, bind_addr: String, port: u16, target: SocketAddr) {
    {
        let key = (bind_addr.clone(), u32::from(port));
        let mut remotes = shared.remotes.lock().unwrap();
        if remotes.get(&key) == Some(&target) {
            remotes.remove(&key);
        }
    }
    let _ = handle.cancel_tcpip_forward(bind_addr, u32::from(port)).await;
}

fn spawn_pump(shared: &Arc<Shared>, tcp: TcpStream, channel: russh::Channel<client::Msg>) {
    shared.stats.open.fetch_add(1, Relaxed);
    shared.stats.total.fetch_add(1, Relaxed);
    let mut tasks = shared.tasks.lock().unwrap();
    while tasks.try_join_next().is_some() {} // reap finished ones: the set does not grow without bound
    tasks.spawn(pump(shared.clone(), tcp, channel));
}
