//! The SSH side: settings shared by all sessions, the event stream, the
//! russh handler (password and keyboard-interactive auth, SFTP subsystem,
//! SCP exec), and the accept loop with session limits and clean shutdown.
//! No Tauri types, so the whole server runs in tests.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use russh::server::{Auth, ChannelOpenHandle, Msg, Response, Session};
use russh::{Channel, ChannelId, Disconnect, MethodKind, MethodSet};
use serde::Serialize;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use super::core::{self, AccessMode};
use super::{scp, sftp};

/// Wrong passwords allowed per connection before it is refused outright.
pub const MAX_AUTH_FAILURES: u32 = 3;
/// Session channels a client may hold open at once.
const MAX_CHANNELS: usize = 4;
/// Time allowed for the SSH handshake to start.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Time given to sessions to close after Stop before they are dropped.
const STOP_GRACE: Duration = Duration::from_secs(3);
/// Longest user name shown in the log.
const MAX_USER_SHOWN: usize = 64;

/// Settings fixed for one run of the server.
pub struct Settings {
    /// Canonical served folder.
    pub root: PathBuf,
    pub mode: AccessMode,
    pub max_file_size: u64,
    pub user: String,
    pub password: Zeroizing<String>,
    pub idle_timeout: Duration,
    /// Hard cap on a session's length.
    pub session_limit: Option<Duration>,
    pub max_sessions: usize,
}

pub type Emit = Arc<dyn Fn(SftpdEvent) + Send + Sync>;

/// State shared by every session of one server run.
pub struct Shared {
    pub settings: Settings,
    pub emit: Emit,
    next_session: AtomicU32,
    next_transfer: AtomicU32,
    active: AtomicUsize,
}

impl Shared {
    pub fn new(settings: Settings, emit: Emit) -> Self {
        Self {
            settings,
            emit,
            next_session: AtomicU32::new(1),
            next_transfer: AtomicU32::new(1),
            active: AtomicUsize::new(0),
        }
    }

    pub fn transfer_id(&self) -> u32 {
        self.next_transfer.fetch_add(1, Ordering::Relaxed)
    }
}

/// Events streamed to the UI.
#[derive(Clone, Debug, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum SftpdEvent {
    Started {
        listeners: Vec<String>,
        root: String,
        mode: String,
        fingerprint: String,
    },
    Connected {
        session: u32,
        client: String,
        listener: String,
    },
    /// A connection turned away before SSH started (session limit).
    Refused {
        client: String,
        message: String,
    },
    Auth {
        session: u32,
        user: String,
        method: String,
        ok: bool,
        message: String,
    },
    TransferStart {
        id: u32,
        session: u32,
        protocol: String,
        direction: String,
        file: String,
    },
    TransferProgress {
        id: u32,
        bytes: u64,
    },
    TransferEnd {
        id: u32,
        bytes: u64,
        ok: bool,
        millis: u64,
        message: String,
    },
    /// Folder operations and refused requests.
    Action {
        session: u32,
        ok: bool,
        message: String,
    },
    Disconnected {
        session: u32,
        reason: String,
    },
    Stopped,
}

/// The russh server config for these settings.
pub fn ssh_config(settings: &Settings, key: russh::keys::PrivateKey) -> russh::server::Config {
    russh::server::Config {
        server_id: russh::SshId::Standard("SSH-2.0-Net3PO".into()),
        methods: MethodSet::from(&[MethodKind::Password, MethodKind::KeyboardInteractive][..]),
        auth_rejection_time: Duration::from_secs(1),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![key],
        // "none" probes count too; our own counter caps wrong passwords.
        max_auth_attempts: (MAX_AUTH_FAILURES as usize) + 3,
        inactivity_timeout: Some(settings.idle_timeout),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    }
}

/// One SSH connection.
struct Conn {
    shared: Arc<Shared>,
    session: u32,
    failures: u32,
    channels: HashMap<ChannelId, Channel<Msg>>,
    in_use: Arc<AtomicUsize>,
}

impl Conn {
    fn check(&mut self, user: &str, password: &str, method: &str) -> Auth {
        let shown = core::truncate(user, MAX_USER_SHOWN);
        if self.failures >= MAX_AUTH_FAILURES {
            return Auth::Reject {
                proceed_with_methods: Some(MethodSet::empty()),
                partial_success: false,
            };
        }
        let s = &self.shared.settings;
        // Evaluate both so timing does not reveal which one was wrong.
        let user_ok = core::secrets_match(user, &s.user);
        let pass_ok = core::secrets_match(password, &s.password);
        let ok = user_ok & pass_ok;
        if !ok {
            self.failures += 1;
        }
        let message = if ok {
            "logged in".to_string()
        } else if self.failures >= MAX_AUTH_FAILURES {
            "wrong user name or password; no more attempts on this connection".to_string()
        } else {
            "wrong user name or password".to_string()
        };
        (self.shared.emit)(SftpdEvent::Auth {
            session: self.session,
            user: shown,
            method: method.into(),
            ok,
            message,
        });
        if ok { Auth::Accept } else { Auth::reject() }
    }

    fn action(&self, ok: bool, message: String) {
        (self.shared.emit)(SftpdEvent::Action {
            session: self.session,
            ok,
            message,
        });
    }
}

impl russh::server::Handler for Conn {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(self.check(user, password, "password"))
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("Password: ".into(), false)].into(),
            }),
            Some(mut r) => {
                let answer = r.next().map(|b| b.to_vec()).unwrap_or_default();
                let answer = Zeroizing::new(String::from_utf8_lossy(&answer).into_owned());
                Ok(self.check(user, &answer, "keyboard-interactive"))
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Drop channels whose work already finished, then cap the rest.
        if self.channels.len() + self.in_use.load(Ordering::Relaxed) >= MAX_CHANNELS {
            return Ok(()); // dropping the handle rejects the channel
        }
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(channel) = self.channels.remove(&id) else {
            return session.channel_failure(id);
        };
        if name != "sftp" {
            self.action(
                false,
                format!("subsystem {} refused", core::truncate(name, 40)),
            );
            return session.channel_failure(id);
        }
        session.channel_success(id)?;
        let fs = sftp::SftpFs::new(self.shared.clone(), self.session);
        let cfg = russh_sftp::server::Config {
            max_client_packet_len: 256 * 1024,
        };
        let guard = ChannelGuard::new(self.in_use.clone());
        let stream = GuardedStream {
            inner: channel.into_stream(),
            _guard: guard,
            finish: Some((session.handle(), id)),
        };
        russh_sftp::server::run_with_config(stream, fs, cfg).await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(mut channel) = self.channels.remove(&id) else {
            return session.channel_failure(id);
        };
        let cmd = String::from_utf8_lossy(&data[..data.len().min(core::MAX_COMMAND_LEN + 1)])
            .into_owned();
        let req = match core::parse_scp_command(&cmd) {
            Ok(r) => r,
            Err(e) => {
                self.action(
                    false,
                    format!("command \"{}\" refused: {e}", core::truncate(&cmd, 80)),
                );
                session.channel_success(id)?;
                let msg = format!("{e}\r\n");
                tokio::spawn(async move {
                    let _ = channel.extended_data_bytes(1, msg.into_bytes()).await;
                    let _ = channel.exit_status(1).await;
                    let _ = channel.eof().await;
                    let _ = channel.close().await;
                });
                return Ok(());
            }
        };
        session.channel_success(id)?;
        let shared = self.shared.clone();
        let sid = self.session;
        let guard = ChannelGuard::new(self.in_use.clone());
        tokio::spawn(async move {
            let _guard = guard;
            let code = {
                let mut wr = channel.make_writer();
                let mut rd = channel.make_reader();
                scp::run(&req, &mut rd, &mut wr, &shared, sid).await
            };
            let _ = channel.exit_status(code).await;
            let _ = channel.eof().await;
            let _ = channel.close().await;
        });
        Ok(())
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&id);
        self.action(
            false,
            "shell refused: this server only does SFTP and SCP".into(),
        );
        session.channel_failure(id)
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(id)
    }

    async fn channel_close(
        &mut self,
        id: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&id);
        Ok(())
    }
}

/// Counts a channel that is doing work until it is dropped.
struct ChannelGuard(Arc<AtomicUsize>);

impl ChannelGuard {
    fn new(c: Arc<AtomicUsize>) -> Self {
        c.fetch_add(1, Ordering::Relaxed);
        Self(c)
    }
}

impl Drop for ChannelGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// An SFTP channel stream that releases its slot when the SFTP task ends,
/// and then reports exit status 0 and closes the channel (OpenSSH `scp` in
/// SFTP mode fails without an exit status).
struct GuardedStream<S> {
    inner: S,
    _guard: ChannelGuard,
    finish: Option<(russh::server::Handle, ChannelId)>,
}

impl<S> Drop for GuardedStream<S> {
    fn drop(&mut self) {
        if let Some((h, id)) = self.finish.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(async move {
                let _ = h.exit_status_request(id, 0).await;
                let _ = h.eof(id).await;
                let _ = h.close(id).await;
            });
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for GuardedStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for GuardedStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Decrements the active session count when a connection task ends.
struct SessionSlot(Arc<Shared>);

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Serve on the given listeners until `shutdown` turns true, then close
/// every session and return.
pub async fn serve(
    listeners: Vec<TcpListener>,
    config: Arc<russh::server::Config>,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
) {
    let (tx, mut rx) = mpsc::channel::<(TcpStream, SocketAddr, String)>(16);
    let mut acceptors = JoinSet::new();
    for l in listeners {
        let tx = tx.clone();
        let local = l.local_addr().map(|a| a.to_string()).unwrap_or_default();
        acceptors.spawn(async move {
            loop {
                match l.accept().await {
                    Ok((s, peer)) => {
                        if tx.send((s, peer, local.clone())).await.is_err() {
                            break;
                        }
                    }
                    // Transient accept errors (fd exhaustion): back off.
                    Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
                }
            }
        });
    }
    drop(tx);

    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            Some((stream, peer, local)) = rx.recv() => {
                let max = shared.settings.max_sessions;
                if shared.active.load(Ordering::Relaxed) >= max {
                    (shared.emit)(SftpdEvent::Refused {
                        client: peer.to_string(),
                        message: format!("session limit ({max}) reached"),
                    });
                    drop(stream);
                    continue;
                }
                shared.active.fetch_add(1, Ordering::Relaxed);
                let slot = SessionSlot(shared.clone());
                let shared = shared.clone();
                let config = config.clone();
                let stop = shutdown.clone();
                conns.spawn(async move {
                    let _slot = slot;
                    connection(stream, peer, local, shared, config, stop).await;
                });
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
        }
    }
    // Stop accepting, then give sessions a moment to say goodbye.
    acceptors.abort_all();
    let _ = tokio::time::timeout(STOP_GRACE, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    conns.abort_all();
    while conns.join_next().await.is_some() {}
}

async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    local: String,
    shared: Arc<Shared>,
    config: Arc<russh::server::Config>,
    mut stop: watch::Receiver<bool>,
) {
    let sid = shared.next_session.fetch_add(1, Ordering::Relaxed);
    (shared.emit)(SftpdEvent::Connected {
        session: sid,
        client: peer.to_string(),
        listener: local,
    });
    let handler = Conn {
        shared: shared.clone(),
        session: sid,
        failures: 0,
        channels: HashMap::new(),
        in_use: Arc::new(AtomicUsize::new(0)),
    };
    let running = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        russh::server::run_stream(config, stream, handler),
    )
    .await;
    let mut session = match running {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            (shared.emit)(SftpdEvent::Disconnected {
                session: sid,
                reason: describe(&e),
            });
            return;
        }
        Err(_) => {
            (shared.emit)(SftpdEvent::Disconnected {
                session: sid,
                reason: "no SSH handshake".into(),
            });
            return;
        }
    };
    let handle = session.handle();
    let limit = shared.settings.session_limit;
    let reason = tokio::select! {
        r = &mut session => match r {
            Ok(()) => "closed".to_string(),
            Err(e) => describe(&e),
        },
        _ = stop.changed() => {
            let _ = handle
                .disconnect(Disconnect::ByApplication, "server stopped".into(), "".into())
                .await;
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut session).await;
            "server stopped".to_string()
        }
        _ = async {
            match limit {
                Some(d) => tokio::time::sleep(d).await,
                None => std::future::pending().await,
            }
        } => {
            let _ = handle
                .disconnect(Disconnect::ByApplication, "session time limit reached".into(), "".into())
                .await;
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut session).await;
            "session time limit reached".to_string()
        }
    };
    (shared.emit)(SftpdEvent::Disconnected {
        session: sid,
        reason,
    });
}

/// Short reason for a session end.
fn describe(e: &russh::Error) -> String {
    match e {
        russh::Error::InactivityTimeout => "idle timeout".into(),
        russh::Error::Disconnect => "closed by client".into(),
        russh::Error::HUP => "connection dropped".into(),
        russh::Error::NoCommonAlgo { .. } => {
            "no common algorithm with the client (very old SSH client?)".into()
        }
        other => core::truncate(&other.to_string(), 200),
    }
}
