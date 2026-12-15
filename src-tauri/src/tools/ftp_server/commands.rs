//! Tauri commands and socket loops for the FTP server. One accept loop per
//! control port, one task per session, and one task per data transfer so the
//! control channel stays responsive (ABOR, NOOP). All path resolution goes
//! through the confinement helpers in `core`. Every socket read and write has
//! a timeout, control lines are bounded, and uploads can be capped.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngExt;
use serde::{Deserialize, Serialize};
use tauri::State;
use tauri::ipc::Channel;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use zeroize::Zeroize;

use super::core::{self, Access, Command, Credentials, EntryInfo, FtpError};

/// Wait for a client to open a data connection, and for each data read/write.
const DATA_TIMEOUT: Duration = Duration::from_secs(30);
/// Each control reply must be written within this time.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const LOGIN_FAIL_DELAY: Duration = Duration::from_secs(1);
const MAX_LOGIN_ATTEMPTS: u32 = 3;
/// Entries listed per folder; a huge folder cannot exhaust memory.
const MAX_LIST_ENTRIES: usize = 10_000;
const PROGRESS_EVERY: Duration = Duration::from_millis(500);
const COPY_BUF: usize = 64 * 1024;
/// Passive ports tried per PASV before giving up.
const MAX_PASV_TRIES: u32 = 1000;
/// Longest user name kept and logged.
const MAX_USER_LEN: usize = 64;

#[derive(Default)]
pub struct FtpRegistry {
    inner: Arc<Mutex<HashMap<u32, watch::Sender<bool>>>>,
}

/// Settings from the panel. The password is hashed and wiped on receipt.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FtpConfig {
    /// Empty for all IPv4 interfaces, or one local address.
    pub bind: String,
    /// Control ports, e.g. "21, 2121".
    pub ports: String,
    pub root: String,
    pub username: String,
    pub password: String,
    pub anonymous: bool,
    pub access: Access,
    /// e.g. "50000-50100".
    pub passive_range: String,
    /// IPv4 address advertised in PASV replies (NAT); empty for the local one.
    pub passive_address: String,
    /// 0 for no limit.
    pub max_upload_mb: u64,
    pub max_sessions: u32,
    pub idle_timeout_secs: u64,
}

#[derive(Clone, Serialize, Debug)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum FtpEvent {
    Started {
        listening: Vec<String>,
        root: String,
        access: String,
        anonymous: bool,
        user: String,
        passive_range: String,
    },
    Connected {
        session: u32,
        client: String,
    },
    Disconnected {
        session: u32,
        client: String,
        reason: String,
    },
    Login {
        session: u32,
        client: String,
        user: String,
        ok: bool,
        message: String,
    },
    TransferStart {
        id: u32,
        session: u32,
        client: String,
        user: String,
        /// "download", "upload" or "append".
        direction: String,
        path: String,
    },
    TransferProgress {
        id: u32,
        bytes: u64,
    },
    TransferEnd {
        id: u32,
        bytes: u64,
        ok: bool,
        duration_ms: u64,
        message: String,
    },
    /// A file operation (delete, mkdir, rename, rmdir) or a refused request.
    Action {
        session: u32,
        client: String,
        user: String,
        action: String,
        path: String,
        ok: bool,
        message: String,
    },
    Warning {
        message: String,
    },
    Stopped,
}

#[derive(Serialize)]
pub struct LocalAddress {
    pub name: String,
    pub ip: String,
}

/// Local addresses the server can bind to (link-local IPv6 left out).
#[tauri::command]
pub fn ftp_local_addresses() -> Vec<LocalAddress> {
    let mut list: Vec<(bool, LocalAddress)> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| match i.ip() {
            IpAddr::V6(v6) => !v6.is_unicast_link_local(),
            IpAddr::V4(_) => true,
        })
        .map(|i| {
            (
                i.is_loopback(),
                LocalAddress {
                    ip: i.ip().to_string(),
                    name: i.name,
                },
            )
        })
        .collect();
    // Real interfaces first, IPv4 before IPv6, loopback last.
    list.sort_by_key(|(lo, a)| (*lo, a.ip.contains(':')));
    list.into_iter().map(|(_, a)| a).collect()
}

/// Stop a running server by id.
#[tauri::command]
pub fn ftp_stop(registry: State<'_, FtpRegistry>, server_id: u32) {
    if let Some(tx) = registry.inner.lock().unwrap().get(&server_id) {
        let _ = tx.send(true);
    }
}

/// Start the server. Runs until stopped; every listener is bound before any
/// client is accepted, and nothing starts if one port fails.
#[tauri::command]
pub async fn ftp_start(
    registry: State<'_, FtpRegistry>,
    server_id: u32,
    config: FtpConfig,
    on_event: Channel<FtpEvent>,
) -> Result<(), String> {
    let display_root = config.root.clone();
    let user = config.username.trim().to_string();
    let range = config.passive_range.trim().to_string();
    let (ip, ports, settings) = prepare(config)?;
    let listeners = bind_all(ip, &ports).await?;

    let (tx, rx) = watch::channel(false);
    let reg = registry.inner.clone();
    reg.lock().unwrap().insert(server_id, tx);

    let _ = on_event.send(FtpEvent::Started {
        listening: listeners
            .iter()
            .filter_map(|l| l.local_addr().ok())
            .map(|a| a.to_string())
            .collect(),
        root: display_root,
        access: settings.access.label().to_string(),
        anonymous: settings.anonymous,
        user,
        passive_range: range,
    });

    let events = on_event.clone();
    let emit: Emit = Arc::new(move |ev| {
        let _ = events.send(ev);
    });
    run(listeners, settings, emit, rx).await;

    reg.lock().unwrap().remove(&server_id);
    let _ = on_event.send(FtpEvent::Stopped);
    Ok(())
}

type Emit = Arc<dyn Fn(FtpEvent) + Send + Sync>;

/// Validated server settings shared by every session.
pub(crate) struct Settings {
    /// Canonical served folder.
    root: PathBuf,
    creds: Option<Credentials>,
    anonymous: bool,
    access: Access,
    pasv: (u16, u16),
    pasv_addr: Option<Ipv4Addr>,
    max_upload: Option<u64>,
    max_sessions: usize,
    idle: Duration,
    data_timeout: Duration,
    login_delay: Duration,
}

/// Validate the panel settings. The password is wiped whatever the result.
fn prepare(mut cfg: FtpConfig) -> Result<(IpAddr, Vec<u16>, Settings), String> {
    let result = prepare_inner(&cfg);
    cfg.password.zeroize();
    result
}

fn prepare_inner(cfg: &FtpConfig) -> Result<(IpAddr, Vec<u16>, Settings), String> {
    let root = PathBuf::from(cfg.root.trim());
    if cfg.root.trim().is_empty() || !root.is_dir() {
        return Err("choose a folder to serve".into());
    }
    let root = fs::canonicalize(&root).map_err(|e| format!("cannot open the folder: {e}"))?;

    let bind = cfg.bind.trim();
    let ip: IpAddr = if bind.is_empty() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        bind.parse()
            .map_err(|_| format!("invalid bind address \"{bind}\""))?
    };
    let ports = core::parse_port_list(&cfg.ports).map_err(|e| e.to_string())?;
    let pasv = core::parse_port_range(&cfg.passive_range).map_err(|e| e.to_string())?;
    let pasv_addr = match cfg.passive_address.trim() {
        "" => None,
        s => Some(
            s.parse::<Ipv4Addr>()
                .map_err(|_| "passive address must be an IPv4 address".to_string())?,
        ),
    };

    let user = cfg.username.trim();
    let creds = if user.is_empty() {
        None
    } else {
        if core::is_anonymous_name(user) {
            return Err(
                "\"anonymous\" and \"ftp\" are reserved; use the anonymous option instead".into(),
            );
        }
        if user.len() > MAX_USER_LEN {
            return Err(format!(
                "user name is longer than {MAX_USER_LEN} characters"
            ));
        }
        if cfg.password.is_empty() {
            return Err(format!("enter a password for {user}"));
        }
        let salt: [u8; 16] = rand::rng().random();
        Some(Credentials::new(user, &cfg.password, salt))
    };
    if creds.is_none() && !cfg.anonymous {
        return Err("set a user name and password, or allow anonymous login".into());
    }

    let max_upload = match cfg.max_upload_mb {
        0 => None,
        mb => Some(
            mb.checked_mul(1024 * 1024)
                .ok_or_else(|| "upload limit is too large".to_string())?,
        ),
    };
    if !(1..=200).contains(&cfg.max_sessions) {
        return Err("max sessions must be 1 to 200".into());
    }
    if !(30..=3600).contains(&cfg.idle_timeout_secs) {
        return Err("idle timeout must be 30 to 3600 seconds".into());
    }

    Ok((
        ip,
        ports,
        Settings {
            root,
            creds,
            anonymous: cfg.anonymous,
            access: cfg.access,
            pasv,
            pasv_addr,
            max_upload,
            max_sessions: cfg.max_sessions as usize,
            idle: Duration::from_secs(cfg.idle_timeout_secs),
            data_timeout: DATA_TIMEOUT,
            login_delay: LOGIN_FAIL_DELAY,
        },
    ))
}

/// Bind every control port, or none.
async fn bind_all(ip: IpAddr, ports: &[u16]) -> Result<Vec<TcpListener>, String> {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for &port in ports {
        match TcpListener::bind((ip, port)).await {
            Ok(l) => out.push(l),
            Err(e) => errors.push(bind_error(ip, port, e)),
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors.join("\n"))
    }
}

fn bind_error(ip: IpAddr, port: u16, e: io::Error) -> String {
    use io::ErrorKind::*;
    match e.kind() {
        PermissionDenied => format!(
            "cannot bind TCP port {port}: permission denied. Ports below 1024 need admin/root; use a high port such as 2121."
        ),
        AddrInUse => format!("cannot bind TCP port {port}: already in use (another FTP server?)."),
        AddrNotAvailable => format!("cannot bind {ip}: that address is not on this machine."),
        _ => format!("cannot bind TCP {ip} port {port}: {e}"),
    }
}

struct Server {
    settings: Settings,
    emit: Emit,
    sessions: AtomicUsize,
    session_ids: AtomicU32,
    transfer_ids: AtomicU32,
}

/// Resolves once `rx` is true or its sender is gone.
async fn stop_signal(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}

/// Serve until `shutdown` turns true. Sessions are told to close and given a
/// few seconds to finish.
pub(crate) async fn run(
    listeners: Vec<TcpListener>,
    settings: Settings,
    emit: Emit,
    shutdown: watch::Receiver<bool>,
) {
    let server = Arc::new(Server {
        settings,
        emit,
        sessions: AtomicUsize::new(0),
        session_ids: AtomicU32::new(1),
        transfer_ids: AtomicU32::new(1),
    });
    let mut loops = tokio::task::JoinSet::new();
    for l in listeners {
        loops.spawn(accept_loop(l, server.clone(), shutdown.clone()));
    }
    while loops.join_next().await.is_some() {}
    let deadline = Instant::now() + Duration::from_secs(3);
    while server.sessions.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
        sleep(Duration::from_millis(50)).await;
    }
}

/// Counts a live session; decrements on drop.
struct SessionGuard(Arc<Server>);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.sessions.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn accept_loop(l: TcpListener, server: Arc<Server>, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = stop_signal(&mut shutdown) => break,
            r = l.accept() => match r {
                Ok((mut stream, peer)) => {
                    let max = server.settings.max_sessions;
                    // Reserve a slot atomically; several accept loops share the count.
                    let reserved = server.sessions.fetch_add(1, Ordering::SeqCst) < max;
                    if !reserved {
                        server.sessions.fetch_sub(1, Ordering::SeqCst);
                        (server.emit)(FtpEvent::Warning {
                            message: format!("{peer}: refused, session limit ({max}) reached"),
                        });
                        tokio::spawn(async move {
                            let _ = timeout(
                                WRITE_TIMEOUT,
                                stream.write_all(b"421 Too many connections, try again later\r\n"),
                            )
                            .await;
                        });
                        continue;
                    }
                    let guard = SessionGuard(server.clone());
                    let id = server.session_ids.fetch_add(1, Ordering::Relaxed);
                    tokio::spawn(session(id, stream, peer, server.clone(), shutdown.clone(), guard));
                }
                // Out of file descriptors and the like: back off, do not spin.
                Err(_) => sleep(Duration::from_millis(100)).await,
            }
        }
    }
}

/// A control line from the reader task.
enum Incoming {
    Line(Vec<u8>),
    TooLong,
    Closed,
}

/// Read bounded control lines on their own task, so a select over the
/// channel never loses a partial line.
fn spawn_reader(rd: OwnedReadHalf) -> (mpsc::Receiver<Incoming>, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(4);
    let handle = tokio::spawn(async move {
        let mut rd = BufReader::new(rd);
        let mut buf = Vec::with_capacity(256);
        loop {
            buf.clear();
            let r = (&mut rd)
                .take(core::MAX_LINE as u64)
                .read_until(b'\n', &mut buf)
                .await;
            let msg = match r {
                Ok(0) | Err(_) => Incoming::Closed,
                Ok(_) if buf.last() == Some(&b'\n') => Incoming::Line(std::mem::take(&mut buf)),
                Ok(_) if buf.len() >= core::MAX_LINE => Incoming::TooLong,
                Ok(_) => Incoming::Closed,
            };
            let last = !matches!(msg, Incoming::Line(_));
            if tx.send(msg).await.is_err() || last {
                break;
            }
        }
    });
    (rx, handle)
}

/// Write one reply (CRLF added) with a timeout.
async fn send(wr: &mut OwnedWriteHalf, reply: &str) -> io::Result<()> {
    let mut msg = reply.to_string();
    msg.push_str("\r\n");
    match timeout(WRITE_TIMEOUT, wr.write_all(msg.as_bytes())).await {
        Ok(r) => r,
        Err(_) => Err(io::ErrorKind::TimedOut.into()),
    }
}

/// Make a client-supplied string safe to log: no control characters, bounded.
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

enum DataSetup {
    Passive(TcpListener),
    Active(SocketAddr),
}

#[derive(Clone, Copy)]
enum ListStyle {
    Long,
    Names,
    Mlsd,
}

enum JobKind {
    List {
        real: PathBuf,
        style: ListStyle,
    },
    Retr {
        real: PathBuf,
        offset: u64,
    },
    Stor {
        /// Entry to create or replace (via a temp file and rename).
        target: PathBuf,
        /// For APPE on an existing file: its resolved path.
        append_to: Option<PathBuf>,
    },
}

struct Job {
    kind: JobKind,
    vpath: String,
    data: DataSetup,
    opening: String,
}

/// What a command asks the session loop to do.
enum Step {
    Reply(String),
    Close(String, String),
    Start(Job),
}

/// Result of a data transfer: the final control reply and what to log.
struct Outcome {
    reply: String,
    bytes: u64,
    ok: bool,
    message: String,
}

impl Outcome {
    fn ok(reply: &str, bytes: u64, message: &str) -> Self {
        Self {
            reply: reply.into(),
            bytes,
            ok: true,
            message: message.into(),
        }
    }
    fn fail(reply: String, bytes: u64, message: String) -> Self {
        Self {
            reply,
            bytes,
            ok: false,
            message,
        }
    }
}

/// A transfer running on its own task.
struct Running {
    handle: JoinHandle<Outcome>,
    cancel: watch::Sender<bool>,
    /// Set for file transfers (logged); None for listings.
    id: Option<u32>,
    started: Instant,
}

impl Running {
    /// Ask the transfer to stop and wait briefly for it to clean up.
    async fn stop(mut self) -> (Option<u32>, Instant, Outcome) {
        let _ = self.cancel.send(true);
        let outcome = match timeout(Duration::from_secs(5), &mut self.handle).await {
            Ok(Ok(o)) => o,
            _ => {
                self.handle.abort();
                Outcome::fail("426 Transfer aborted".into(), 0, "aborted".into())
            }
        };
        (self.id, self.started, outcome)
    }
}

struct Session {
    id: u32,
    peer: SocketAddr,
    local: SocketAddr,
    client: String,
    server: Arc<Server>,
    pending_user: Option<String>,
    /// Logged-in name ("anonymous" for anonymous logins).
    user: Option<String>,
    attempts: u32,
    cwd: String,
    rest: u64,
    rename_from: Option<(String, PathBuf)>,
    data: Option<DataSetup>,
}

async fn session(
    id: u32,
    stream: TcpStream,
    peer: SocketAddr,
    server: Arc<Server>,
    mut shutdown: watch::Receiver<bool>,
    _guard: SessionGuard,
) {
    let Ok(local) = stream.local_addr() else {
        return;
    };
    let client = peer.to_string();
    (server.emit)(FtpEvent::Connected {
        session: id,
        client: client.clone(),
    });
    let (rd, mut wr) = stream.into_split();
    let (mut lines, reader) = spawn_reader(rd);
    let mut s = Session {
        id,
        peer,
        local,
        client: client.clone(),
        server: server.clone(),
        pending_user: None,
        user: None,
        attempts: 0,
        cwd: "/".into(),
        rest: 0,
        rename_from: None,
        data: None,
    };
    let mut transfer: Option<Running> = None;
    let reason = s
        .run(&mut wr, &mut lines, &mut shutdown, &mut transfer)
        .await;
    if let Some(t) = transfer.take() {
        let (tid, started, outcome) = t.stop().await;
        s.transfer_end(tid, started, &outcome);
    }
    reader.abort();
    let _ = timeout(Duration::from_secs(2), wr.shutdown()).await;
    (server.emit)(FtpEvent::Disconnected {
        session: id,
        client,
        reason,
    });
}

impl Session {
    fn emit(&self, ev: FtpEvent) {
        (self.server.emit)(ev);
    }

    fn user_label(&self) -> String {
        self.user.clone().unwrap_or_default()
    }

    fn action(&self, action: &str, path: &str, ok: bool, message: &str) {
        self.emit(FtpEvent::Action {
            session: self.id,
            client: self.client.clone(),
            user: self.user_label(),
            action: action.into(),
            path: clean(path, 512),
            ok,
            message: message.into(),
        });
    }

    /// Log a refused request and build its 550 reply.
    fn refuse(&self, action: &str, path: &str, message: &str) -> Step {
        self.action(action, path, false, message);
        Step::Reply(format!("550 {message}"))
    }

    fn transfer_end(&self, id: Option<u32>, started: Instant, o: &Outcome) {
        if let Some(id) = id {
            self.emit(FtpEvent::TransferEnd {
                id,
                bytes: o.bytes,
                ok: o.ok,
                duration_ms: started.elapsed().as_millis() as u64,
                message: o.message.clone(),
            });
        }
    }

    /// The control loop. Returns why the session ended.
    async fn run(
        &mut self,
        wr: &mut OwnedWriteHalf,
        lines: &mut mpsc::Receiver<Incoming>,
        shutdown: &mut watch::Receiver<bool>,
        transfer: &mut Option<Running>,
    ) -> String {
        if send(wr, "220 Net3PO FTP server ready").await.is_err() {
            return "write failed".into();
        }
        loop {
            let idle = sleep(self.server.settings.idle);
            tokio::select! {
                _ = stop_signal(shutdown) => {
                    if let Some(t) = transfer.take() {
                        let (tid, started, outcome) = t.stop().await;
                        self.transfer_end(tid, started, &outcome);
                    }
                    let _ = send(wr, "421 Server shutting down").await;
                    return "server stopped".into();
                }
                out = async { (&mut transfer.as_mut().expect("guarded").handle).await }, if transfer.is_some() => {
                    let t = transfer.take().expect("guarded");
                    let outcome = out.unwrap_or_else(|_| {
                        Outcome::fail("451 Internal error".into(), 0, "internal error".into())
                    });
                    self.transfer_end(t.id, t.started, &outcome);
                    if send(wr, &outcome.reply).await.is_err() {
                        return "write failed".into();
                    }
                }
                _ = idle, if transfer.is_none() => {
                    let _ = send(wr, "421 Idle timeout, closing control connection").await;
                    return "idle timeout".into();
                }
                msg = lines.recv() => match msg {
                    None | Some(Incoming::Closed) => return "client closed the connection".into(),
                    Some(Incoming::TooLong) => {
                        let _ = send(wr, "500 Command line too long").await;
                        return "command line too long".into();
                    }
                    Some(Incoming::Line(raw)) => {
                        if let Some(reason) = self.dispatch(&raw, wr, transfer).await {
                            return reason;
                        }
                    }
                }
            }
        }
    }

    /// Handle one line. Returns a reason when the session must close.
    async fn dispatch(
        &mut self,
        raw: &[u8],
        wr: &mut OwnedWriteHalf,
        transfer: &mut Option<Running>,
    ) -> Option<String> {
        let Ok(cmd) = core::parse_command(raw) else {
            return send(wr, "500 Syntax error, command unrecognized")
                .await
                .err()
                .map(|_| "write failed".into());
        };

        // While a transfer runs only a few commands make sense.
        if let Some(t) = transfer.take() {
            match cmd.verb.as_str() {
                "ABOR" | "QUIT" => {
                    let (tid, started, outcome) = t.stop().await;
                    self.transfer_end(tid, started, &outcome);
                    if cmd.verb == "QUIT" {
                        let _ = send(wr, "221 Goodbye").await;
                        return Some("client quit".into());
                    }
                    let r = if outcome.ok {
                        send(wr, &outcome.reply).await
                    } else {
                        match send(wr, "426 Transfer aborted").await {
                            Ok(()) => send(wr, "226 ABOR successful").await,
                            e => e,
                        }
                    };
                    return r.err().map(|_| "write failed".into());
                }
                "NOOP" => {
                    *transfer = Some(t);
                    return send(wr, "200 NOOP ok")
                        .await
                        .err()
                        .map(|_| "write failed".into());
                }
                _ => {
                    *transfer = Some(t);
                    return send(wr, "503 Transfer in progress; wait or send ABOR")
                        .await
                        .err()
                        .map(|_| "write failed".into());
                }
            }
        }

        let verb = cmd.verb.clone();
        let step = self.handle(&cmd).await;
        // A restart offset survives the data setup and info commands clients
        // send between REST and RETR, and is used up by anything else.
        const KEEPS_REST: &[&str] = &[
            "REST", "PASV", "EPSV", "PORT", "EPRT", "TYPE", "SIZE", "MDTM", "NOOP", "MODE",
        ];
        if !KEEPS_REST.contains(&verb.as_str()) {
            self.rest = 0;
        }
        if verb != "RNFR" {
            self.rename_from = None;
        }
        match step {
            Step::Reply(r) => send(wr, &r).await.err().map(|_| "write failed".into()),
            Step::Close(r, reason) => {
                let _ = send(wr, &r).await;
                Some(reason)
            }
            Step::Start(job) => {
                if send(wr, &job.opening).await.is_err() {
                    return Some("write failed".into());
                }
                *transfer = Some(self.start_job(job));
                None
            }
        }
    }

    fn start_job(&self, job: Job) -> Running {
        let id = match &job.kind {
            JobKind::List { .. } => None,
            JobKind::Retr { .. } | JobKind::Stor { .. } => {
                Some(self.server.transfer_ids.fetch_add(1, Ordering::Relaxed))
            }
        };
        if let Some(id) = id {
            let direction = match &job.kind {
                JobKind::Retr { .. } => "download",
                JobKind::Stor {
                    append_to: Some(_), ..
                } => "append",
                _ => "upload",
            };
            self.emit(FtpEvent::TransferStart {
                id,
                session: self.id,
                client: self.client.clone(),
                user: self.user_label(),
                direction: direction.into(),
                path: clean(&job.vpath, 512),
            });
        }
        let (cancel, cancel_rx) = watch::channel(false);
        let ctx = JobCtx {
            server: self.server.clone(),
            session: self.id,
            peer_ip: self.peer.ip(),
            local_ip: self.local.ip(),
            transfer_id: id,
        };
        Running {
            handle: tokio::spawn(run_job(job, ctx, cancel_rx)),
            cancel,
            id,
            started: Instant::now(),
        }
    }

    fn resolve(&self, arg: &str) -> Result<String, String> {
        core::virtual_path(&self.cwd, arg).map_err(|e| format!("550 {e}"))
    }

    fn root(&self) -> &Path {
        &self.server.settings.root
    }

    fn access(&self) -> Access {
        self.server.settings.access
    }

    async fn handle(&mut self, cmd: &Command) -> Step {
        let arg = cmd.arg.as_str();
        match cmd.verb.as_str() {
            "USER" => return self.user_cmd(arg),
            "PASS" => return self.login(arg).await,
            "QUIT" => return Step::Close("221 Goodbye".into(), "client quit".into()),
            "NOOP" => return Step::Reply("200 NOOP ok".into()),
            "SYST" => return Step::Reply("215 UNIX Type: L8".into()),
            "FEAT" => {
                let mut r = String::from("211-Features:\r\n");
                for f in core::FEATURES {
                    r.push_str(f);
                    r.push_str("\r\n");
                }
                r.push_str("211 End");
                return Step::Reply(r);
            }
            "OPTS" => {
                let a = arg.trim().to_ascii_uppercase();
                let r = if a == "UTF8 ON" || a == "UTF8" {
                    "200 Always in UTF8 mode"
                } else if a.starts_with("MLST") {
                    "200 MLST OPTS type;size;modify;perm;"
                } else {
                    "501 Option not understood"
                };
                return Step::Reply(r.into());
            }
            "AUTH" => {
                return Step::Reply("502 TLS is not available; this is a plain FTP server".into());
            }
            "HELP" => {
                return Step::Reply(
                    "214 Commands: USER PASS QUIT PWD CWD CDUP TYPE MODE STRU PASV EPSV PORT EPRT LIST NLST MLSD MLST SIZE MDTM RETR STOR APPE REST DELE MKD RMD RNFR RNTO ABOR NOOP FEAT OPTS SYST"
                        .into(),
                );
            }
            "ABOR" => return Step::Reply("225 No transfer to abort".into()),
            _ => {}
        }
        const KNOWN: &[&str] = &[
            "PWD", "XPWD", "CWD", "XCWD", "CDUP", "XCUP", "TYPE", "MODE", "STRU", "ALLO", "PASV",
            "EPSV", "PORT", "EPRT", "REST", "LIST", "NLST", "MLSD", "MLST", "SIZE", "MDTM", "RETR",
            "STOR", "APPE", "DELE", "MKD", "XMKD", "RMD", "XRMD", "RNFR", "RNTO",
        ];
        if !KNOWN.contains(&cmd.verb.as_str()) {
            return Step::Reply("502 Command not implemented".into());
        }
        if self.user.is_none() {
            return Step::Reply("530 Please log in with USER and PASS".into());
        }
        match self.handle_authed(cmd).await {
            Ok(step) => step,
            Err(reply) => Step::Reply(reply),
        }
    }

    fn user_cmd(&mut self, arg: &str) -> Step {
        if self.user.is_some() {
            return Step::Reply("503 Already logged in".into());
        }
        let name = arg.trim();
        if name.is_empty() {
            return Step::Reply("501 Send a user name".into());
        }
        self.pending_user = Some(name.chars().take(MAX_USER_LEN).collect());
        if self.server.settings.anonymous && core::is_anonymous_name(name) {
            Step::Reply("331 Anonymous login ok, send your email address as password".into())
        } else {
            Step::Reply("331 Password required".into())
        }
    }

    async fn login(&mut self, pass: &str) -> Step {
        if self.user.is_some() {
            return Step::Reply("503 Already logged in".into());
        }
        let Some(user) = self.pending_user.take() else {
            return Step::Reply("503 Send USER first".into());
        };
        let st = &self.server.settings;
        let anon = st.anonymous && core::is_anonymous_name(&user);
        let ok = anon
            || st
                .creds
                .as_ref()
                .map(|c| c.check(&user, pass))
                .unwrap_or(false);
        let shown = if anon {
            "anonymous".to_string()
        } else {
            clean(&user, MAX_USER_LEN)
        };
        if ok {
            self.user = Some(shown.clone());
            self.emit(FtpEvent::Login {
                session: self.id,
                client: self.client.clone(),
                user: shown,
                ok: true,
                message: format!("logged in ({})", self.access().label()),
            });
            return Step::Reply("230 Login successful".into());
        }
        self.attempts += 1;
        self.emit(FtpEvent::Login {
            session: self.id,
            client: self.client.clone(),
            user: shown,
            ok: false,
            message: format!(
                "login failed (attempt {} of {MAX_LOGIN_ATTEMPTS})",
                self.attempts
            ),
        });
        sleep(st.login_delay).await;
        if self.attempts >= MAX_LOGIN_ATTEMPTS {
            Step::Close(
                "421 Too many failed logins, closing".into(),
                "too many failed logins".into(),
            )
        } else {
            Step::Reply("530 Login incorrect".into())
        }
    }

    /// Commands that need a login. Err is a ready reply.
    async fn handle_authed(&mut self, cmd: &Command) -> Result<Step, String> {
        let arg = cmd.arg.as_str();
        let reply = |s: String| Ok(Step::Reply(s));
        match cmd.verb.as_str() {
            "PWD" | "XPWD" => reply(format!(
                "257 {} is the current directory",
                core::quote_path(&self.cwd)
            )),
            "CWD" | "XCWD" => {
                let vpath = self.resolve(arg.trim_end())?;
                let real =
                    core::real_existing(self.root(), &vpath).map_err(|e| format!("550 {e}"))?;
                if !real.is_dir() {
                    return reply("550 Not a folder".into());
                }
                self.cwd = vpath;
                reply(format!("250 Directory changed to {}", self.cwd))
            }
            "CDUP" | "XCUP" => {
                self.cwd = core::virtual_path(&self.cwd, "..").unwrap_or_else(|_| "/".into());
                reply(format!("250 Directory changed to {}", self.cwd))
            }
            "TYPE" => {
                let t = arg.trim().to_ascii_uppercase();
                reply(match t.as_str() {
                    "A" | "A N" => "200 Type set to A (files are sent unchanged)".into(),
                    "I" | "L 8" => "200 Type set to I".into(),
                    _ => "504 Type not supported".into(),
                })
            }
            "MODE" => reply(if arg.trim().eq_ignore_ascii_case("S") {
                "200 Mode set to S".into()
            } else {
                "504 Only stream mode is supported".into()
            }),
            "STRU" => reply(if arg.trim().eq_ignore_ascii_case("F") {
                "200 Structure set to F".into()
            } else {
                "504 Only file structure is supported".into()
            }),
            "ALLO" => reply("202 ALLO not needed".into()),
            "PASV" => self.pasv().await.map(Step::Reply),
            "EPSV" => self.epsv(arg).await.map(Step::Reply),
            "PORT" => {
                let target = core::parse_port_cmd(arg)
                    .map_err(|_| "501 Syntax error in PORT".to_string())?;
                self.active(target).map(Step::Reply)
            }
            "EPRT" => {
                let target = core::parse_eprt(arg).map_err(|e| match e {
                    FtpError::UnsupportedProtocol => {
                        "522 Network protocol not supported, use (1,2)".to_string()
                    }
                    _ => "501 Syntax error in EPRT".to_string(),
                })?;
                self.active(target).map(Step::Reply)
            }
            "REST" => {
                let n: u64 = arg
                    .trim()
                    .parse()
                    .map_err(|_| "501 REST needs a byte offset".to_string())?;
                self.rest = n;
                reply(format!("350 Restarting at {n}; send RETR"))
            }
            "LIST" | "NLST" | "MLSD" => self.list(cmd),
            "MLST" => {
                if !self.access().can_read() {
                    return reply("550 Listing is not allowed (write-only access)".into());
                }
                let vpath = self.resolve(arg.trim())?;
                let real =
                    core::real_existing(self.root(), &vpath).map_err(|e| format!("550 {e}"))?;
                let info = entry_info(&real, vpath.clone())
                    .ok_or_else(|| "550 Cannot read file information".to_string())?;
                reply(format!(
                    "250-Listing {vpath}\r\n {}\r\n250 End",
                    core::mlsx_line(&info, self.access())
                ))
            }
            "SIZE" | "MDTM" => {
                if !self.access().can_read() {
                    return reply("550 Not allowed (write-only access)".into());
                }
                let vpath = self.resolve(arg)?;
                let real =
                    core::real_existing(self.root(), &vpath).map_err(|e| format!("550 {e}"))?;
                let info = entry_info(&real, vpath)
                    .ok_or_else(|| "550 Cannot read file information".to_string())?;
                if info.is_dir {
                    return reply("550 Not a regular file".into());
                }
                reply(if cmd.verb == "SIZE" {
                    format!("213 {}", info.size)
                } else {
                    format!("213 {}", core::ftp_time(info.mtime))
                })
            }
            "RETR" => self.retr(arg),
            "STOR" | "APPE" => self.stor(arg, cmd.verb == "APPE"),
            "DELE" => {
                let vpath = self.resolve(arg)?;
                if !self.access().can_modify() {
                    return Ok(self.refuse(
                        "delete",
                        &vpath,
                        "Delete not allowed by the access setting",
                    ));
                }
                let entry =
                    core::real_entry(self.root(), &vpath).map_err(|e| format!("550 {e}"))?;
                match fs::symlink_metadata(&entry) {
                    Err(_) => return Ok(self.refuse("delete", &vpath, "No such file")),
                    Ok(m) if m.is_dir() => return reply("550 Is a folder; use RMD".into()),
                    Ok(_) => {}
                }
                match fs::remove_file(&entry) {
                    Ok(()) => {
                        self.action("delete", &vpath, true, "deleted");
                        reply(format!("250 Deleted {vpath}"))
                    }
                    Err(e) => Ok(self.refuse("delete", &vpath, &format!("Delete failed: {e}"))),
                }
            }
            "MKD" | "XMKD" => {
                let vpath = self.resolve(arg)?;
                if !self.access().can_write() {
                    return Ok(self.refuse("mkdir", &vpath, "Not allowed by the access setting"));
                }
                let entry =
                    core::real_entry(self.root(), &vpath).map_err(|e| format!("550 {e}"))?;
                match fs::create_dir(&entry) {
                    Ok(()) => {
                        self.action("mkdir", &vpath, true, "created");
                        reply(format!("257 {} created", core::quote_path(&vpath)))
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        reply("550 Already exists".into())
                    }
                    Err(e) => Ok(self.refuse("mkdir", &vpath, &format!("Cannot create: {e}"))),
                }
            }
            "RMD" | "XRMD" => {
                let vpath = self.resolve(arg)?;
                if !self.access().can_modify() {
                    return Ok(self.refuse("rmdir", &vpath, "Not allowed by the access setting"));
                }
                let entry =
                    core::real_entry(self.root(), &vpath).map_err(|e| format!("550 {e}"))?;
                match fs::symlink_metadata(&entry) {
                    Ok(m) if m.is_dir() => {}
                    _ => return reply("550 No such folder".into()),
                }
                match fs::remove_dir(&entry) {
                    Ok(()) => {
                        self.action("rmdir", &vpath, true, "removed");
                        reply(format!("250 Removed {vpath}"))
                    }
                    Err(_) => Ok(self.refuse("rmdir", &vpath, "Cannot remove (folder not empty?)")),
                }
            }
            "RNFR" => {
                let vpath = self.resolve(arg)?;
                if !self.access().can_modify() {
                    return Ok(self.refuse(
                        "rename",
                        &vpath,
                        "Rename not allowed by the access setting",
                    ));
                }
                let entry =
                    core::real_entry(self.root(), &vpath).map_err(|e| format!("550 {e}"))?;
                if fs::symlink_metadata(&entry).is_err() {
                    return reply("550 No such file or folder".into());
                }
                self.rename_from = Some((vpath, entry));
                reply("350 Ready for RNTO".into())
            }
            "RNTO" => {
                let Some((from_v, from)) = self.rename_from.take() else {
                    return reply("503 Send RNFR first".into());
                };
                let vpath = self.resolve(arg)?;
                let entry =
                    core::real_entry(self.root(), &vpath).map_err(|e| format!("550 {e}"))?;
                let label = format!("{from_v} -> {vpath}");
                if fs::symlink_metadata(&entry).is_ok() {
                    return Ok(self.refuse("rename", &label, "Target already exists"));
                }
                match fs::rename(&from, &entry) {
                    Ok(()) => {
                        self.action("rename", &label, true, "renamed");
                        reply("250 Renamed".into())
                    }
                    Err(e) => Ok(self.refuse("rename", &label, &format!("Rename failed: {e}"))),
                }
            }
            _ => reply("502 Command not implemented".into()),
        }
    }

    fn take_data(&mut self) -> Result<DataSetup, String> {
        self.data
            .take()
            .ok_or_else(|| "425 Use PASV, EPSV, PORT or EPRT first".to_string())
    }

    fn list(&mut self, cmd: &Command) -> Result<Step, String> {
        if !self.access().can_read() {
            return Err("550 Listing is not allowed (write-only access)".into());
        }
        let (style, arg) = match cmd.verb.as_str() {
            "MLSD" => (ListStyle::Mlsd, cmd.arg.trim()),
            "NLST" => (ListStyle::Names, core::strip_list_options(&cmd.arg)),
            _ => (ListStyle::Long, core::strip_list_options(&cmd.arg)),
        };
        let vpath = self.resolve(arg)?;
        let real = core::real_existing(self.root(), &vpath).map_err(|e| format!("550 {e}"))?;
        if matches!(style, ListStyle::Mlsd) && !real.is_dir() {
            return Err("501 Not a folder".into());
        }
        let data = self.take_data()?;
        Ok(Step::Start(Job {
            kind: JobKind::List { real, style },
            vpath,
            data,
            opening: "150 Here comes the directory listing".into(),
        }))
    }

    fn retr(&mut self, arg: &str) -> Result<Step, String> {
        let vpath = self.resolve(arg)?;
        if !self.access().can_read() {
            return Ok(self.refuse(
                "download",
                &vpath,
                "Download not allowed (write-only access)",
            ));
        }
        let real = match core::real_existing(self.root(), &vpath) {
            Ok(r) => r,
            Err(e) => return Ok(self.refuse("download", &vpath, &e.to_string())),
        };
        let len = match fs::metadata(&real) {
            Ok(m) if m.is_file() => m.len(),
            _ => return Ok(self.refuse("download", &vpath, "Not a regular file")),
        };
        let offset = self.rest;
        if offset > len {
            return Err("554 Restart offset is past the end of the file".into());
        }
        let data = self.take_data()?;
        Ok(Step::Start(Job {
            opening: format!(
                "150 Opening data connection for {vpath} ({} bytes)",
                len - offset
            ),
            kind: JobKind::Retr { real, offset },
            vpath,
            data,
        }))
    }

    fn stor(&mut self, arg: &str, append: bool) -> Result<Step, String> {
        let action = if append { "append" } else { "upload" };
        let vpath = self.resolve(arg)?;
        if !self.access().can_write() {
            return Ok(self.refuse(action, &vpath, "Upload not allowed (read-only access)"));
        }
        if self.rest > 0 {
            return Err("504 REST is supported for RETR only; use APPE to resume an upload".into());
        }
        let target = match core::real_entry(self.root(), &vpath) {
            Ok(t) => t,
            Err(e) => return Ok(self.refuse(action, &vpath, &e.to_string())),
        };
        let mut append_to = None;
        if let Ok(m) = fs::symlink_metadata(&target) {
            if m.is_dir() {
                return Ok(self.refuse(action, &vpath, "A folder has that name"));
            }
            if !self.access().can_modify() {
                return Ok(self.refuse(
                    action,
                    &vpath,
                    "File exists; write-only access cannot overwrite or append",
                ));
            }
            if append {
                // Follow a link only if it resolves inside the folder.
                match core::real_existing(self.root(), &vpath) {
                    Ok(real) if real.is_file() => append_to = Some(real),
                    Ok(_) => return Ok(self.refuse(action, &vpath, "Not a regular file")),
                    Err(e) => return Ok(self.refuse(action, &vpath, &e.to_string())),
                }
            }
        }
        let data = self.take_data()?;
        Ok(Step::Start(Job {
            kind: JobKind::Stor { target, append_to },
            vpath,
            data,
            opening: "150 Ok to send data".into(),
        }))
    }

    /// Bind a passive listener on the control connection's local address.
    async fn open_passive(&mut self) -> Result<u16, String> {
        self.data = None;
        let ip = core::normalize_ip(self.local.ip());
        let (lo, hi) = self.server.settings.pasv;
        let span = u32::from(hi - lo) + 1;
        let start: u32 = rand::rng().random::<u32>() % span;
        for i in 0..span.min(MAX_PASV_TRIES) {
            let port = lo + ((start + i) % span) as u16;
            if let Ok(l) = TcpListener::bind((ip, port)).await {
                self.data = Some(DataSetup::Passive(l));
                return Ok(port);
            }
        }
        Err(format!("425 No free passive port in {lo}-{hi}"))
    }

    async fn pasv(&mut self) -> Result<String, String> {
        let IpAddr::V4(local) = core::normalize_ip(self.local.ip()) else {
            return Err("425 PASV needs IPv4; use EPSV".into());
        };
        let port = self.open_passive().await?;
        let advertise = self.server.settings.pasv_addr.unwrap_or(local);
        Ok(core::format_pasv(advertise, port))
    }

    async fn epsv(&mut self, arg: &str) -> Result<String, String> {
        let a = arg.trim();
        if a.eq_ignore_ascii_case("ALL") {
            return Ok("200 EPSV ALL ok".into());
        }
        let family = if core::normalize_ip(self.local.ip()).is_ipv4() {
            "1"
        } else {
            "2"
        };
        if !a.is_empty() && a != family {
            return Err(format!(
                "522 Network protocol not supported, use ({family})"
            ));
        }
        let port = self.open_passive().await?;
        Ok(core::format_epsv(port))
    }

    fn active(&mut self, target: SocketAddr) -> Result<String, String> {
        if let Err(e) = core::check_active_target(target, self.peer.ip()) {
            self.emit(FtpEvent::Warning {
                message: format!(
                    "session {} ({}): active mode to {target} refused: {e}",
                    self.id, self.client
                ),
            });
            return Err(format!("504 Active mode refused: {e}"));
        }
        self.data = Some(DataSetup::Active(target));
        Ok("200 Active mode set".into())
    }
}

/// What a transfer task needs from its session.
struct JobCtx {
    server: Arc<Server>,
    session: u32,
    peer_ip: IpAddr,
    local_ip: IpAddr,
    transfer_id: Option<u32>,
}

/// Open the data connection: accept from the control peer only (passive), or
/// connect back to it (active).
async fn open_data(
    setup: DataSetup,
    ctx: &JobCtx,
    cancel: &mut watch::Receiver<bool>,
) -> Result<TcpStream, String> {
    let wait = ctx.server.settings.data_timeout;
    match setup {
        DataSetup::Passive(l) => {
            let deadline = Instant::now() + wait;
            loop {
                let accepted = tokio::select! {
                    _ = stop_signal(cancel) => return Err("aborted".into()),
                    r = timeout_at(deadline, l.accept()) => r,
                };
                match accepted {
                    Err(_) => {
                        return Err(format!("no data connection within {} s", wait.as_secs()));
                    }
                    Ok(Err(e)) => return Err(e.to_string()),
                    Ok(Ok((s, from))) => {
                        if core::normalize_ip(from.ip()) == core::normalize_ip(ctx.peer_ip) {
                            return Ok(s);
                        }
                        (ctx.server.emit)(FtpEvent::Warning {
                            message: format!(
                                "session {}: data connection from {from} refused (control connection is from {})",
                                ctx.session, ctx.peer_ip
                            ),
                        });
                    }
                }
            }
        }
        DataSetup::Active(target) => {
            let sock = if target.is_ipv4() {
                TcpSocket::new_v4()
            } else {
                TcpSocket::new_v6()
            }
            .map_err(|e| e.to_string())?;
            let local = core::normalize_ip(ctx.local_ip);
            if local.is_ipv4() == target.is_ipv4() {
                let _ = sock.bind(SocketAddr::new(local, 0));
            }
            tokio::select! {
                _ = stop_signal(cancel) => Err("aborted".into()),
                r = timeout(wait, sock.connect(target)) => match r {
                    Ok(Ok(s)) => Ok(s),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => Err(format!("connect to {target} timed out")),
                },
            }
        }
    }
}

enum PumpError {
    Aborted,
    Timeout,
    Net(io::Error),
    Local(io::Error),
    TooLarge,
}

/// Copy `src` to `dst` with per-operation timeouts, an optional size limit,
/// cancellation and throttled progress. `net_is_src` says which side is the
/// data connection, to tell network errors from local ones.
async fn pump<R, W, P>(
    src: &mut R,
    dst: &mut W,
    net_is_src: bool,
    limit: Option<u64>,
    wait: Duration,
    cancel: &mut watch::Receiver<bool>,
    mut progress: P,
) -> (u64, Result<(), PumpError>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    P: FnMut(u64),
{
    let side = |is_net: bool, e: io::Error| {
        if is_net {
            PumpError::Net(e)
        } else {
            PumpError::Local(e)
        }
    };
    let mut buf = vec![0u8; COPY_BUF];
    let mut total: u64 = 0;
    let mut last = Instant::now();
    loop {
        let n = tokio::select! {
            _ = stop_signal(cancel) => return (total, Err(PumpError::Aborted)),
            r = timeout(wait, src.read(&mut buf)) => match r {
                Err(_) => return (total, Err(PumpError::Timeout)),
                Ok(Err(e)) => return (total, Err(side(net_is_src, e))),
                Ok(Ok(n)) => n,
            },
        };
        if n == 0 {
            break;
        }
        if let Some(l) = limit
            && total + n as u64 > l
        {
            return (total, Err(PumpError::TooLarge));
        }
        tokio::select! {
            _ = stop_signal(cancel) => return (total, Err(PumpError::Aborted)),
            r = timeout(wait, dst.write_all(&buf[..n])) => match r {
                Err(_) => return (total, Err(PumpError::Timeout)),
                Ok(Err(e)) => return (total, Err(side(!net_is_src, e))),
                Ok(Ok(())) => {}
            },
        }
        total += n as u64;
        if last.elapsed() >= PROGRESS_EVERY {
            progress(total);
            last = Instant::now();
        }
    }
    match timeout(wait, dst.shutdown()).await {
        Ok(Ok(())) => (total, Ok(())),
        Ok(Err(e)) => (total, Err(side(!net_is_src, e))),
        Err(_) => (total, Err(PumpError::Timeout)),
    }
}

fn pump_outcome(
    bytes: u64,
    r: Result<(), PumpError>,
    ok_reply: &str,
    ok_msg: &str,
    limit: Option<u64>,
) -> Outcome {
    match r {
        Ok(()) => Outcome::ok(ok_reply, bytes, ok_msg),
        Err(PumpError::Aborted) => {
            Outcome::fail("426 Transfer aborted".into(), bytes, "aborted".into())
        }
        Err(PumpError::Timeout) => Outcome::fail(
            "426 Data connection timed out".into(),
            bytes,
            "data connection timed out".into(),
        ),
        Err(PumpError::Net(e)) => Outcome::fail(
            "426 Connection closed; transfer aborted".into(),
            bytes,
            format!("data connection: {e}"),
        ),
        Err(PumpError::Local(e)) => Outcome::fail(
            format!("451 Local error: {e}"),
            bytes,
            format!("local error: {e}"),
        ),
        Err(PumpError::TooLarge) => {
            let mb = limit.unwrap_or(0) / (1024 * 1024);
            Outcome::fail(
                format!("552 Upload exceeds the {mb} MB limit"),
                bytes,
                format!("upload over the {mb} MB limit, discarded"),
            )
        }
    }
}

/// Hidden temporary file an upload is received into, beside the target.
fn upload_temp_path(target: &Path, id: u32) -> PathBuf {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    target.with_file_name(format!(".{name}.{}.{id}.part", std::process::id()))
}

async fn run_job(job: Job, ctx: JobCtx, mut cancel: watch::Receiver<bool>) -> Outcome {
    let mut data = match open_data(job.data, &ctx, &mut cancel).await {
        Ok(s) => s,
        Err(m) => {
            return Outcome::fail(
                format!("425 Cannot open data connection: {m}"),
                0,
                format!("no data connection: {m}"),
            );
        }
    };
    let st = &ctx.server.settings;
    let wait = st.data_timeout;
    let emit = ctx.server.emit.clone();
    let progress = |bytes: u64| {
        if let Some(id) = ctx.transfer_id {
            emit(FtpEvent::TransferProgress { id, bytes });
        }
    };
    match job.kind {
        JobKind::List { real, style } => {
            let root = st.root.clone();
            let access = st.access;
            let body =
                tokio::task::spawn_blocking(move || build_listing(&root, &real, style, access))
                    .await
                    .unwrap_or_default();
            let mut src: &[u8] = &body;
            let (n, r) = pump(&mut src, &mut data, false, None, wait, &mut cancel, |_| {}).await;
            pump_outcome(n, r, "226 Directory send OK", "listed", None)
        }
        JobKind::Retr { real, offset } => {
            let mut file = match tokio::fs::File::open(&real).await {
                Ok(f) => f,
                Err(e) => {
                    return Outcome::fail(
                        format!("451 Cannot open file: {e}"),
                        0,
                        format!("cannot open: {e}"),
                    );
                }
            };
            if offset > 0
                && let Err(e) = file.seek(io::SeekFrom::Start(offset)).await
            {
                return Outcome::fail(format!("451 Seek failed: {e}"), 0, format!("seek: {e}"));
            }
            let (n, r) = pump(
                &mut file,
                &mut data,
                false,
                None,
                wait,
                &mut cancel,
                progress,
            )
            .await;
            let msg = if offset > 0 {
                format!("sent (resumed at {offset})")
            } else {
                "sent".into()
            };
            pump_outcome(n, r, "226 Transfer complete", &msg, None)
        }
        JobKind::Stor { target, append_to } => {
            let limit = st.max_upload;
            if let Some(existing) = append_to {
                let mut file = match tokio::fs::OpenOptions::new()
                    .append(true)
                    .open(&existing)
                    .await
                {
                    Ok(f) => f,
                    Err(e) => {
                        return Outcome::fail(
                            format!("451 Cannot open file: {e}"),
                            0,
                            format!("cannot open: {e}"),
                        );
                    }
                };
                let (n, r) = pump(
                    &mut data,
                    &mut file,
                    true,
                    limit,
                    wait,
                    &mut cancel,
                    progress,
                )
                .await;
                return pump_outcome(n, r, "226 Transfer complete", "appended", limit);
            }
            // Receive into a new temporary file, then rename it into place.
            // `create_new` never follows a link and the rename replaces the
            // directory entry itself, so a link at the target name is replaced
            // rather than written through. A failed upload leaves any existing
            // file untouched.
            let tmp = upload_temp_path(&target, ctx.transfer_id.unwrap_or(0));
            let mut file = match tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .await
            {
                Ok(f) => f,
                Err(e) => {
                    return Outcome::fail(
                        format!("451 Cannot create file: {e}"),
                        0,
                        format!("cannot create: {e}"),
                    );
                }
            };
            let (n, r) = pump(
                &mut data,
                &mut file,
                true,
                limit,
                wait,
                &mut cancel,
                progress,
            )
            .await;
            drop(file);
            if r.is_ok()
                && let Err(e) = tokio::fs::rename(&tmp, &target).await
            {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Outcome::fail(
                    format!("451 Cannot save file: {e}"),
                    n,
                    format!("cannot save: {e}"),
                );
            }
            if r.is_err() {
                let _ = tokio::fs::remove_file(&tmp).await;
            }
            pump_outcome(n, r, "226 Transfer complete", "received", limit)
        }
    }
}

fn entry_info(path: &Path, name: String) -> Option<EntryInfo> {
    let m = fs::metadata(path).ok()?;
    let mtime = m
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(m.permissions().mode())
    };
    #[cfg(not(unix))]
    let mode = None;
    Some(EntryInfo {
        name,
        is_dir: m.is_dir(),
        size: if m.is_dir() { 0 } else { m.len() },
        mtime,
        mode,
        readonly: m.permissions().readonly(),
    })
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Build a LIST, NLST or MLSD body. Symlinks that resolve outside the root and
/// names that would break the line format are left out.
fn build_listing(root: &Path, path: &Path, style: ListStyle, access: Access) -> Vec<u8> {
    let now = now_secs();
    let mut entries: Vec<EntryInfo> = Vec::new();
    if path.is_dir() {
        if let Ok(rd) = fs::read_dir(path) {
            for e in rd.flatten().take(MAX_LIST_ENTRIES) {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.contains(['\r', '\n']) {
                    continue;
                }
                let p = e.path();
                if e.file_type().map(|t| t.is_symlink()).unwrap_or(false) {
                    match fs::canonicalize(&p) {
                        Ok(c) if c.starts_with(root) => {}
                        _ => continue,
                    }
                }
                if let Some(info) = entry_info(&p, name) {
                    entries.push(info);
                }
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
    } else if let Some(info) = entry_info(
        path,
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    ) {
        entries.push(info);
    }
    let mut out = String::new();
    for e in &entries {
        match style {
            ListStyle::Long => out.push_str(&core::list_line(e, now)),
            ListStyle::Names => out.push_str(&e.name),
            ListStyle::Mlsd => out.push_str(&core::mlsx_line(e, access)),
        }
        out.push_str("\r\n");
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;

    fn temp_root(tag: &str) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("omnipacket_ftp_srv_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn settings(root: &Path, access: Access, max_upload: Option<u64>) -> Settings {
        Settings {
            root: fs::canonicalize(root).unwrap(),
            creds: Some(Credentials::new("tester", "letmein", [3; 16])),
            anonymous: false,
            access,
            pasv: (40000, 40999),
            pasv_addr: None,
            max_upload,
            max_sessions: 4,
            idle: Duration::from_secs(30),
            data_timeout: Duration::from_secs(5),
            login_delay: Duration::from_millis(10),
        }
    }

    /// Start a server on 127.0.0.1:0. Returns its address, the stop sender
    /// and the event stream.
    async fn start(
        settings: Settings,
    ) -> (
        SocketAddr,
        watch::Sender<bool>,
        mpsc::UnboundedReceiver<FtpEvent>,
    ) {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let (etx, erx) = mpsc::unbounded_channel();
        let emit: Emit = Arc::new(move |e| {
            let _ = etx.send(e);
        });
        tokio::spawn(run(vec![l], settings, emit, rx));
        (addr, tx, erx)
    }

    /// Minimal FTP control client.
    struct Client {
        rd: BufReader<OwnedReadHalf>,
        wr: OwnedWriteHalf,
    }

    impl Client {
        async fn connect(addr: SocketAddr) -> Self {
            let s = TcpStream::connect(addr).await.unwrap();
            let (rd, wr) = s.into_split();
            let mut c = Client {
                rd: BufReader::new(rd),
                wr,
            };
            assert!(c.reply().await.starts_with("220"));
            c
        }

        /// Read one (possibly multi-line) reply; returns all of it.
        async fn reply(&mut self) -> String {
            let mut all = String::new();
            loop {
                let mut line = String::new();
                let n = timeout(Duration::from_secs(5), self.rd.read_line(&mut line))
                    .await
                    .expect("reply timed out")
                    .unwrap();
                if n == 0 {
                    return all;
                }
                all.push_str(&line);
                let b = line.as_bytes();
                if b.len() >= 4 && b[..3].iter().all(u8::is_ascii_digit) && b[3] == b' ' {
                    return all;
                }
            }
        }

        async fn cmd(&mut self, line: &str) -> String {
            self.wr
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
            self.reply().await
        }

        async fn login(&mut self) {
            assert!(self.cmd("USER tester").await.starts_with("331"));
            assert!(self.cmd("PASS letmein").await.starts_with("230"));
        }

        /// PASV and connect the data socket.
        async fn pasv(&mut self) -> TcpStream {
            let r = self.cmd("PASV").await;
            assert!(r.starts_with("227"), "{r}");
            let inner = &r[r.find('(').unwrap() + 1..r.find(')').unwrap()];
            let n: Vec<u16> = inner.split(',').map(|x| x.parse().unwrap()).collect();
            let port = n[4] << 8 | n[5];
            TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .unwrap()
        }
    }

    #[tokio::test]
    async fn login_pasv_stor_retr_list() {
        let root = temp_root("e2e");
        let (addr, _stop, mut events) = start(settings(&root, Access::ReadWrite, None)).await;
        let mut c = Client::connect(addr).await;

        assert!(c.cmd("PWD").await.starts_with("530"), "commands need login");
        c.login().await;
        assert!(c.cmd("TYPE I").await.starts_with("200"));
        assert!(c.cmd("FEAT").await.contains(" MLST"));
        assert!(c.cmd("XYZZ").await.starts_with("502"));

        // Upload.
        let content: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut data = c.pasv().await;
        assert!(c.cmd("STOR fw.bin").await.starts_with("150"));
        data.write_all(&content).await.unwrap();
        data.shutdown().await.unwrap();
        drop(data);
        let r = c.reply().await;
        assert!(r.starts_with("226"), "{r}");
        assert_eq!(fs::read(root.join("fw.bin")).unwrap(), content);

        // Download.
        let mut data = c.pasv().await;
        assert!(c.cmd("RETR fw.bin").await.starts_with("150"));
        let mut got = Vec::new();
        data.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, content);
        assert!(c.reply().await.starts_with("226"));

        // Resume from an offset.
        assert!(c.cmd("REST 1000").await.starts_with("350"));
        let mut data = c.pasv().await;
        assert!(c.cmd("RETR fw.bin").await.starts_with("150"));
        let mut got = Vec::new();
        data.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, content[1000..]);
        assert!(c.reply().await.starts_with("226"));

        // Listings.
        assert!(c.cmd("MKD configs").await.starts_with("257"));
        let mut data = c.pasv().await;
        assert!(c.cmd("LIST -la").await.starts_with("150"));
        let mut list = String::new();
        data.read_to_string(&mut list).await.unwrap();
        assert!(c.reply().await.starts_with("226"));
        assert!(list.contains(" fw.bin\r\n"), "{list}");
        assert!(
            list.lines()
                .any(|l| l.starts_with('d') && l.ends_with(" configs"))
        );
        assert!(list.contains(" 200000 "));

        let mut data = c.pasv().await;
        assert!(c.cmd("MLSD").await.starts_with("150"));
        let mut list = String::new();
        data.read_to_string(&mut list).await.unwrap();
        assert!(c.reply().await.starts_with("226"));
        assert!(list.contains("type=file;size=200000;"), "{list}");

        assert_eq!(c.cmd("SIZE fw.bin").await.trim_end(), "213 200000");
        assert!(c.cmd("CWD configs").await.starts_with("250"));
        assert!(c.cmd("PWD").await.contains("\"/configs\""));
        assert!(c.cmd("CWD ../..").await.starts_with("550"));
        assert!(c.cmd("CDUP").await.starts_with("250"));
        assert!(c.cmd("RNFR fw.bin").await.starts_with("350"));
        assert!(c.cmd("RNTO configs/fw2.bin").await.starts_with("250"));
        assert!(root.join("configs/fw2.bin").exists());
        assert!(c.cmd("DELE configs/fw2.bin").await.starts_with("250"));
        assert!(c.cmd("RMD configs").await.starts_with("250"));
        assert!(c.cmd("QUIT").await.starts_with("221"));

        // The log saw the login and both transfers with byte counts.
        let mut seen = Vec::new();
        while let Ok(Some(e)) = timeout(Duration::from_millis(500), events.recv()).await {
            seen.push(e);
        }
        assert!(
            seen.iter()
                .any(|e| matches!(e, FtpEvent::Login { ok: true, .. }))
        );
        let ends: Vec<u64> = seen
            .iter()
            .filter_map(|e| match e {
                FtpEvent::TransferEnd {
                    ok: true, bytes, ..
                } => Some(*bytes),
                _ => None,
            })
            .collect();
        assert_eq!(ends, vec![200_000, 200_000, 199_000]);
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn bounce_and_bad_logins_are_refused() {
        let root = temp_root("bounce");
        let (addr, _stop, _events) = start(settings(&root, Access::ReadOnly, None)).await;
        let mut c = Client::connect(addr).await;
        assert!(c.cmd("USER tester").await.starts_with("331"));
        assert!(c.cmd("PASS wrong").await.starts_with("530"));
        c.login().await;
        // Active mode to a third party, and to a privileged port.
        assert!(c.cmd("PORT 203,0,113,5,195,80").await.starts_with("504"));
        assert!(c.cmd("EPRT |1|203.0.113.5|50000|").await.starts_with("504"));
        assert!(c.cmd("PORT 127,0,0,1,0,25").await.starts_with("504"));
        assert!(c.cmd("EPRT |3|x|1|").await.starts_with("522"));
        assert!(c.cmd("PORT 1,2,3").await.starts_with("501"));
        // Read-only refuses writes.
        assert!(c.cmd("MKD x").await.starts_with("550"));
        assert!(c.cmd("STOR x.bin").await.starts_with("550"));
        // A transfer with no data connection set up.
        fs::write(root.join("a.txt"), b"a").unwrap();
        assert!(c.cmd("RETR a.txt").await.starts_with("425"));
        assert!(c.cmd("RETR ../outside").await.starts_with("550"));

        // Too many failed logins close the session.
        let mut c2 = Client::connect(addr).await;
        for i in 0..3 {
            c2.cmd("USER tester").await;
            let r = c2.cmd("PASS nope").await;
            assert!(r.starts_with(if i < 2 { "530" } else { "421" }), "{r}");
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn active_mode_connects_back_to_the_client() {
        let root = temp_root("active");
        fs::write(root.join("a.txt"), b"hello").unwrap();
        let (addr, _stop, _events) = start(settings(&root, Access::ReadOnly, None)).await;
        let mut c = Client::connect(addr).await;
        c.login().await;
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        let r = c.cmd(&format!("EPRT |1|127.0.0.1|{port}|")).await;
        assert!(r.starts_with("200"), "{r}");
        assert!(c.cmd("RETR a.txt").await.starts_with("150"));
        let (mut data, _) = l.accept().await.unwrap();
        let mut got = Vec::new();
        data.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");
        assert!(c.reply().await.starts_with("226"));
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn upload_limit_and_write_only() {
        let root = temp_root("limit");
        fs::write(root.join("existing.txt"), b"keep").unwrap();
        let (addr, _stop, _events) = start(settings(&root, Access::WriteOnly, Some(1024))).await;
        let mut c = Client::connect(addr).await;
        c.login().await;
        // Write-only: no listing, no download, no overwrite.
        assert!(c.cmd("LIST").await.starts_with("550"));
        assert!(c.cmd("RETR existing.txt").await.starts_with("550"));
        assert!(c.cmd("STOR existing.txt").await.starts_with("550"));
        assert_eq!(fs::read(root.join("existing.txt")).unwrap(), b"keep");

        // Over the limit: refused with 552 and nothing left behind.
        let mut data = c.pasv().await;
        assert!(c.cmd("STOR big.bin").await.starts_with("150"));
        let _ = data.write_all(&vec![1u8; 4096]).await;
        let _ = data.shutdown().await;
        let r = c.reply().await;
        assert!(r.starts_with("552"), "{r}");
        let names: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn long_lines_close_the_session() {
        let root = temp_root("long");
        let (addr, _stop, _events) = start(settings(&root, Access::ReadOnly, None)).await;
        let mut c = Client::connect(addr).await;
        let long = format!("USER {}", "a".repeat(3000));
        let r = c.cmd(&long).await;
        assert!(r.starts_with("500"), "{r}");
        let mut rest = String::new();
        let n = c.rd.read_line(&mut rest).await.unwrap_or(0);
        assert_eq!(n, 0, "connection should close");
        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_closes_sessions() {
        let root = temp_root("stop");
        let (addr, stop, _events) = start(settings(&root, Access::ReadOnly, None)).await;
        let mut c = Client::connect(addr).await;
        stop.send(true).unwrap();
        assert!(c.reply().await.starts_with("421"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn config_validation() {
        let root = temp_root("cfg");
        let base = || FtpConfig {
            bind: String::new(),
            ports: "2121".into(),
            root: root.to_string_lossy().into_owned(),
            username: "netops".into(),
            password: "pw".into(),
            anonymous: false,
            access: Access::ReadOnly,
            passive_range: "50000-50100".into(),
            passive_address: String::new(),
            max_upload_mb: 0,
            max_sessions: 10,
            idle_timeout_secs: 300,
        };
        assert!(prepare(base()).is_ok());
        let mut c = base();
        c.username.clear();
        assert!(prepare(c).is_err(), "no login and no anonymous");
        let mut c = base();
        c.password.clear();
        assert!(prepare(c).is_err());
        let mut c = base();
        c.username = "anonymous".into();
        assert!(prepare(c).is_err());
        let mut c = base();
        c.passive_address = "example.com".into();
        assert!(prepare(c).is_err());
        let mut c = base();
        c.root = root.join("missing").to_string_lossy().into_owned();
        assert!(prepare(c).is_err());
        let mut c = base();
        c.ports = "21, 2121".into();
        assert_eq!(prepare(c).unwrap().1, vec![21, 2121]);
        let _ = fs::remove_dir_all(&root);
    }
}
