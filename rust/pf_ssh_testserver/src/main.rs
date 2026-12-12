//! A scriptable SSH server for pf_ssh's tests. Never shipped.
//!
//! It reports everything a test may want to assert about what reached it, one JSON line
//! per event on stdout. It generates a fresh host key and a fresh client key on every run, so
//! the repository never holds a private key. It exits when its stdin closes, so a test that
//! dies does not leave it running.
use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, Session};
use russh::Channel;
use tokio::net::{TcpListener, TcpStream};

fn emit(line: String) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

// A JSON string literal.
fn q(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

struct Opts {
    password: Option<String>,
    authorized: PublicKey,
    refuse_forward: bool,
    delay_direct: Duration,
    delay_forward: Duration,
    misreport_forwarded_port: bool,
    open_server_channels: bool,
    drop_after: Option<Duration>,
}

struct Srv {
    o: Arc<Opts>,
    /// (address, bound port) -> the task accepting on that listener, so a cancel can stop it.
    listeners: HashMap<(String, u32), tokio::task::AbortHandle>,
}

// A session's -R listeners close when it ends, as sshd's do: a client that reconnects can ask for
// the same port again.
impl Drop for Srv {
    fn drop(&mut self) {
        for (_, accepting) in self.listeners.drain() {
            accepting.abort();
        }
    }
}

impl server::Handler for Srv {
    type Error = russh::Error;

    // --open-server-channels: once a client is in, try to open every channel kind a client
    // never asked for (everything but forwarded-tcpip) and report whether the client accepted.
    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        // --drop-after-ms: end every session that long after it authenticated, the way a server
        // restart or a network drop would. The client sees the session end and must reconnect.
        if let Some(after) = self.o.drop_after {
            let handle = session.handle();
            tokio::spawn(async move {
                tokio::time::sleep(after).await;
                emit(r#"{"event":"dropped"}"#.to_string());
                let _ = handle.disconnect(russh::Disconnect::ByApplication, String::new(), "en".to_string()).await;
            });
        }
        if self.o.open_server_channels {
            let handle = session.handle();
            tokio::spawn(async move {
                let report = |kind: &str, accepted: bool| {
                    emit(format!(r#"{{"event":"server_channel","kind":{},"accepted":{accepted}}}"#, q(kind)));
                };
                report("session", handle.channel_open_session().await.is_ok());
                report("x11", handle.channel_open_x11("127.0.0.1", 6010).await.is_ok());
                report("agent_forward", handle.channel_open_agent().await.is_ok());
                report(
                    "direct_tcpip",
                    handle.channel_open_direct_tcpip("127.0.0.1", 9, "127.0.0.1", 1).await.is_ok(),
                );
                report("direct_streamlocal", handle.channel_open_direct_streamlocal("/tmp/pf.sock").await.is_ok());
                report(
                    "forwarded_streamlocal",
                    handle.channel_open_forwarded_streamlocal("/tmp/pf.sock").await.is_ok(),
                );
            });
        }
        Ok(())
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        let ok = self.o.password.as_deref() == Some(password);
        emit(format!(r#"{{"event":"auth","method":"password","ok":{ok}}}"#));
        Ok(if ok { Auth::Accept } else { Auth::reject() })
    }

    async fn auth_publickey(&mut self, _user: &str, key: server::VerifiedPublicKey<'_>) -> Result<Auth, Self::Error> {
        // russh has already checked the signature; this only decides whether the key is ours.
        let ok = key.public_key.key_data() == self.o.authorized.key_data();
        emit(format!(r#"{{"event":"auth","method":"publickey","ok":{ok}}}"#));
        Ok(if ok { Auth::Accept } else { Auth::reject() })
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        origin_host: &str,
        origin_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        emit(format!(
            r#"{{"event":"direct","host":{},"port":{port},"originHost":{},"originPort":{origin_port}}}"#,
            q(host),
            q(origin_host)
        ));
        // Like sshd: the server resolves and connects. A failure refuses the channel.
        let target = format!("{host}:{port}");
        let delay = self.o.delay_direct;
        tokio::spawn(async move {
            tokio::time::sleep(delay).await; // --delay-direct-ms: a slow answer
            match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target)).await {
                Ok(Ok(mut tcp)) => {
                    reply.accept().await;
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
                    emit(r#"{"event":"direct_closed"}"#.to_string());
                }
                _ => drop(reply), // dropped unanswered = refused
            }
        });
        Ok(())
    }

    async fn tcpip_forward(&mut self, address: &str, port: &mut u32, session: &mut Session) -> Result<bool, Self::Error> {
        emit(format!(r#"{{"event":"forward_request","address":{},"port":{}}}"#, q(address), *port));
        tokio::time::sleep(self.o.delay_forward).await; // --delay-forward-ms: a slow answer
        if self.o.refuse_forward {
            emit(format!(r#"{{"event":"forward","address":{},"port":{},"bound":0,"refused":true}}"#, q(address), *port));
            return Ok(false);
        }
        let asked = *port;
        let Ok(listener) = TcpListener::bind((address, asked as u16)).await else { return Ok(false) };
        let bound = listener.local_addr().map(|a| a.port() as u32).unwrap_or(0);
        *port = bound;
        emit(format!(r#"{{"event":"forward","address":{},"port":{asked},"bound":{bound},"refused":false}}"#, q(address)));
        let handle = session.handle();
        let address = address.to_string();
        let key = (address.clone(), bound);
        // --misreport-forwarded-port: name a port the client never asked for, as a confused or
        // hostile server could.
        let reported = if self.o.misreport_forwarded_port { bound.wrapping_add(1) } else { bound };
        let accepting = tokio::spawn(async move {
            while let Ok((mut tcp, peer)) = listener.accept().await {
                let handle = handle.clone();
                let address = address.clone();
                tokio::spawn(async move {
                    if let Ok(channel) = handle
                        .channel_open_forwarded_tcpip(address, reported, peer.ip().to_string(), peer.port() as u32)
                        .await
                    {
                        let mut stream = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut stream).await;
                    }
                });
            }
        });
        self.listeners.insert(key, accepting.abort_handle());
        Ok(true)
    }

    async fn cancel_tcpip_forward(&mut self, address: &str, port: u32, _session: &mut Session) -> Result<bool, Self::Error> {
        emit(format!(r#"{{"event":"forward_cancelled","address":{},"port":{port}}}"#, q(address)));
        // Stop listening (dropping the task drops the listener).
        Ok(match self.listeners.remove(&(address.to_string(), port)) {
            Some(accepting) => {
                accepting.abort();
                true
            }
            None => false,
        })
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let password = arg("--password");
    let passphrase = arg("--key-passphrase").unwrap_or_else(|| "pf-test-passphrase".to_string());
    let refuse_forward = args.iter().any(|a| a == "--refuse-forward");
    let delay_direct = Duration::from_millis(arg("--delay-direct-ms").and_then(|v| v.parse().ok()).unwrap_or(0));
    let misreport_forwarded_port = args.iter().any(|a| a == "--misreport-forwarded-port");
    let delay_forward = Duration::from_millis(arg("--delay-forward-ms").and_then(|v| v.parse().ok()).unwrap_or(0));
    let open_server_channels = args.iter().any(|a| a == "--open-server-channels");
    let drop_after = arg("--drop-after-ms").and_then(|v| v.parse().ok()).map(Duration::from_millis);

    let mut rng = rand::rng();
    let host_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("host key");
    let client_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("client key");
    let client_text = client_key.to_openssh(LineEnding::LF).expect("client key text").to_string();
    let client_encrypted = client_key
        .encrypt(&mut rng, &passphrase)
        .expect("encrypt client key")
        .to_openssh(LineEnding::LF)
        .expect("encrypted key text")
        .to_string();
    let fingerprint = host_key.public_key().fingerprint(HashAlg::Sha256).to_string();

    let mut config = server::Config::default();
    config.keys.push(host_key);
    config.auth_rejection_time = Duration::from_millis(10);
    config.inactivity_timeout = None;
    let config = Arc::new(config);
    let opts = Arc::new(Opts { password, authorized: client_key.public_key().clone(), refuse_forward,
        delay_direct,
        delay_forward,
        misreport_forwarded_port,
        open_server_channels,
        drop_after,
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    emit(format!(
        r#"{{"port":{port},"fingerprint":{},"clientKey":{},"clientKeyEncrypted":{},"passphrase":{}}}"#,
        q(&fingerprint),
        q(&client_text),
        q(&client_encrypted),
        q(&passphrase)
    ));

    // Exit when stdin closes.
    tokio::spawn(async {
        let _ = tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            while std::io::stdin().read_line(&mut line).map(|n| n > 0).unwrap_or(false) {
                line.clear();
            }
        })
        .await;
        std::process::exit(0);
    });

    loop {
        if let Ok((sock, _)) = listener.accept().await {
            emit(r#"{"event":"connection"}"#.to_string());
            let config = config.clone();
            let o = opts.clone();
            tokio::spawn(async move {
                let _ = server::run_stream(config, sock, Srv { o, listeners: HashMap::new() }).await;
            });
        }
    }
}
