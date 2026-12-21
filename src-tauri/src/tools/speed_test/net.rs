//! Network side of the speed test: connections bound to an optional source
//! address, HTTP/1.1 downloads and uploads counted as they flow, TCP
//! connect-time latency probes, and M-Lab NDT7 over WebSocket.
//!
//! Every socket has connect and I/O timeouts; response headers and fetched
//! bodies are size-bounded; every loop checks the stop flag, the deadline
//! and the data budget.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::{ClientConfig, ClientConnection, StreamOwned};
use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};

use super::core::{self, Kind, RunRequest, Server, SpeedResult, Transfer};
use super::servers::{self, MlabTarget};
use crate::tools::http_client::url::{self, Url};
use crate::tools::tls_inspector::live::{self as tls, Recorder};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_HEADER: usize = 16 * 1024;
/// Largest body fetched whole (server lists, locate, trace).
pub const MAX_FETCH: usize = 1024 * 1024;
/// Bytes asked for per Cloudflare download request (their limit is under 100 MB).
const DOWN_CHUNK: u64 = 50_000_000;
const IDLE_PROBES: usize = 12;
const LOADED_EVERY: Duration = Duration::from_millis(400);
const SAMPLE_EVERY: Duration = Duration::from_millis(100);
const MB: u64 = 1_000_000;
const UA: &str = concat!("Net3PO/", env!("CARGO_PKG_VERSION"));
const NDT7_PROTO: &str = "net.measurementlab.ndt.v7";

/// Live progress for the panel.
#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum SpeedEvent {
    Status {
        message: String,
    },
    Picked {
        server: Server,
        rtt_ms: Option<f64>,
    },
    Phase {
        phase: String,
    },
    Ping {
        ms: Option<f64>,
    },
    Sample {
        phase: String,
        t: f64,
        mbps: f64,
        bytes: u64,
        latency_ms: Option<f64>,
    },
}

/// A plain or TLS connection.
pub enum Conn {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

fn tls_config(insecure: bool) -> Arc<ClientConfig> {
    static STRICT: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| build_tls(false));
    static ANY: LazyLock<Arc<ClientConfig>> = LazyLock::new(|| build_tls(true));
    if insecure {
        ANY.clone()
    } else {
        STRICT.clone()
    }
}

fn build_tls(insecure: bool) -> Arc<ClientConfig> {
    let provider = tls::provider();
    let algs = provider.signature_verification_algorithms;
    let builder = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("ring provider supports the default protocol versions");
    let mut cfg = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Recorder(algs)))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(tls::ROOTS.clone())
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

/// Explain an I/O error, unwrapping a TLS error inside it.
fn io_msg(e: &io::Error) -> String {
    if let Some(inner) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        return tls::explain(inner);
    }
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => "timed out".into(),
        _ => e.to_string(),
    }
}

fn resolve(host: &str, port: u16, source: Option<IpAddr>) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("could not resolve {host}: {e}"))?
        .filter(|a| source.is_none_or(|s| s.is_ipv4() == a.is_ipv4()))
        .take(4)
        .collect();
    if addrs.is_empty() {
        return Err(match source {
            Some(s) => format!(
                "{host} has no {} address to reach from {s}",
                if s.is_ipv4() { "IPv4" } else { "IPv6" }
            ),
            None => format!("{host} has no address"),
        });
    }
    Ok(addrs)
}

/// Connect over TCP, bound to `source` when given. Returns the socket and
/// the handshake time in ms (DNS not included).
pub fn tcp_connect(
    host: &str,
    port: u16,
    source: Option<IpAddr>,
) -> Result<(TcpStream, f64), String> {
    let mut last = String::new();
    for addr in resolve(host, port, source)? {
        let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))
            .map_err(|e| e.to_string())?;
        if let Some(src) = source {
            sock.bind(&SocketAddr::new(src, 0).into())
                .map_err(|e| format!("cannot send from {src}: {e}"))?;
        }
        let t = Instant::now();
        match sock.connect_timeout(&addr.into(), CONNECT_TIMEOUT) {
            Ok(()) => {
                let ms = t.elapsed().as_secs_f64() * 1000.0;
                let s: TcpStream = sock.into();
                let _ = s.set_nodelay(true);
                s.set_read_timeout(Some(IO_TIMEOUT))
                    .map_err(|e| e.to_string())?;
                s.set_write_timeout(Some(IO_TIMEOUT))
                    .map_err(|e| e.to_string())?;
                return Ok((s, ms));
            }
            Err(e) => last = format!("could not connect to {addr}: {}", io_msg(&e)),
        }
    }
    Err(last)
}

/// Open a connection for a URL (TLS for https).
pub fn open(u: &Url, insecure: bool, source: Option<IpAddr>) -> Result<Conn, String> {
    let (sock, _) = tcp_connect(&u.host, u.port, source)?;
    if !u.https {
        return Ok(Conn::Plain(sock));
    }
    let conn = ClientConnection::new(tls_config(insecure), tls::server_name(&u.host)?)
        .map_err(|e| tls::explain(&e))?;
    Ok(Conn::Tls(Box::new(StreamOwned::new(conn, sock))))
}

/// Host and port a URL connects to (latency probes go there).
pub fn endpoint(u: &str) -> Result<(String, u16), String> {
    let u = url::parse(&ws_as_http(u))?;
    Ok((u.host, u.port))
}

fn ws_as_http(u: &str) -> String {
    if let Some(r) = u.strip_prefix("wss://") {
        format!("https://{r}")
    } else if let Some(r) = u.strip_prefix("ws://") {
        format!("http://{r}")
    } else {
        u.to_string()
    }
}

fn request_head(method: &str, u: &Url, extra: &str) -> String {
    format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {UA}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nCache-Control: no-store\r\nConnection: close\r\n{extra}\r\n",
        u.target,
        u.host_header()
    )
}

/// Parsed response head.
#[derive(Debug, PartialEq)]
pub struct Head {
    pub status: u16,
    pub chunked: bool,
}

/// Parse a response head (everything before the blank line).
pub fn parse_head(raw: &[u8]) -> Result<Head, String> {
    let text = String::from_utf8_lossy(raw);
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    if !parts.next().unwrap_or_default().starts_with("HTTP/") {
        return Err("the server did not answer with HTTP".into());
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("bad HTTP status line")?;
    let chunked = lines.any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    Ok(Head { status, chunked })
}

/// Read the response head; returns it and any body bytes read past it.
fn read_head(c: &mut Conn) -> Result<(Head, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        let n = c.read(&mut tmp).map_err(|e| io_msg(&e))?;
        if n == 0 {
            return Err("the server closed the connection before answering".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = parse_head(&buf[..i])?;
            return Ok((head, buf[i + 4..].to_vec()));
        }
        if buf.len() > MAX_HEADER {
            return Err("response headers larger than 16 KB".into());
        }
    }
}

/// Decode a chunked body. Stops at the last chunk or at malformed input.
pub fn dechunk(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let Some(nl) = raw[i..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let line = String::from_utf8_lossy(&raw[i..i + nl]);
        let Ok(size) = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
        else {
            break;
        };
        i += nl + 2;
        if size == 0 || i + size > raw.len() {
            if size > 0 {
                out.extend_from_slice(&raw[i..]);
            }
            break;
        }
        out.extend_from_slice(&raw[i..i + size]);
        i += size + 2;
    }
    out
}

/// GET a small resource whole (at most `MAX_FETCH` bytes).
pub fn fetch(u: &str, insecure: bool, source: Option<IpAddr>) -> Result<String, String> {
    let parsed = url::parse(u)?;
    let mut c = open(&parsed, insecure, source)?;
    c.write_all(request_head("GET", &parsed, "").as_bytes())
        .map_err(|e| io_msg(&e))?;
    let (head, mut body) = read_head(&mut c)?;
    if !(200..300).contains(&head.status) {
        return Err(format!("{} answered HTTP {}", parsed.host, head.status));
    }
    let mut tmp = [0u8; 16 * 1024];
    while body.len() <= MAX_FETCH {
        match c.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            // Some servers end TLS without close_notify; keep what arrived.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(io_msg(&e)),
        }
    }
    if body.len() > MAX_FETCH {
        return Err(format!("reply from {} is larger than 1 MB", parsed.host));
    }
    let body = if head.chunked { dechunk(&body) } else { body };
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Shared limits for one transfer phase.
struct Limits<'a> {
    stop: &'a AtomicBool,
    phase_done: &'a AtomicBool,
    deadline: Instant,
    budget: u64,
    counter: &'a AtomicU64,
}

impl Limits<'_> {
    fn over(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
            || self.phase_done.load(Ordering::Relaxed)
            || Instant::now() >= self.deadline
            || self.counter.load(Ordering::Relaxed) >= self.budget
    }
}

fn download_once(
    u: &str,
    insecure: bool,
    source: Option<IpAddr>,
    lim: &Limits,
) -> Result<(), String> {
    let parsed = url::parse(u)?;
    let mut c = open(&parsed, insecure, source)?;
    c.write_all(request_head("GET", &parsed, "").as_bytes())
        .map_err(|e| io_msg(&e))?;
    let (head, rest) = read_head(&mut c)?;
    if !(200..300).contains(&head.status) {
        return Err(format!("{} answered HTTP {}", parsed.host, head.status));
    }
    lim.counter.fetch_add(rest.len() as u64, Ordering::Relaxed);
    let mut buf = vec![0u8; 256 * 1024];
    while !lim.over() {
        match c.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                lim.counter.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(io_msg(&e)),
        }
    }
    Ok(())
}

fn upload_once(
    u: &str,
    size: u64,
    insecure: bool,
    source: Option<IpAddr>,
    payload: &[u8],
    lim: &Limits,
) -> Result<(), String> {
    let parsed = url::parse(u)?;
    let mut c = open(&parsed, insecure, source)?;
    let extra = format!("Content-Type: application/octet-stream\r\nContent-Length: {size}\r\n");
    c.write_all(request_head("POST", &parsed, &extra).as_bytes())
        .map_err(|e| io_msg(&e))?;
    let mut sent = 0u64;
    while sent < size {
        if lim.over() {
            return Ok(());
        }
        let n = (size - sent).min(payload.len() as u64) as usize;
        c.write_all(&payload[..n]).map_err(|e| io_msg(&e))?;
        sent += n as u64;
        lim.counter.fetch_add(n as u64, Ordering::Relaxed);
    }
    let _ = c.flush();
    let (head, _) = read_head(&mut c)?;
    if !(200..300).contains(&head.status) {
        return Err(format!(
            "{} answered HTTP {} to the upload",
            parsed.host, head.status
        ));
    }
    Ok(())
}

type Ws = tungstenite::WebSocket<Conn>;

fn ws_connect(u: &str, source: Option<IpAddr>) -> Result<Ws, String> {
    let parsed = url::parse(&ws_as_http(u))?;
    let conn = open(&parsed, false, source)?;
    let uri: tungstenite::http::Uri = u.parse().map_err(|e| format!("bad M-Lab URL: {e}"))?;
    let req = tungstenite::ClientRequestBuilder::new(uri)
        .with_sub_protocol(NDT7_PROTO)
        .with_header("User-Agent", UA);
    match tungstenite::client(req, conn) {
        Ok((ws, _)) => Ok(ws),
        Err(tungstenite::HandshakeError::Failure(e)) => Err(format!("M-Lab handshake failed: {e}")),
        Err(tungstenite::HandshakeError::Interrupted(_)) => Err("M-Lab handshake timed out".into()),
    }
}

fn ndt7_download(u: &str, source: Option<IpAddr>, lim: &Limits) -> Result<(), String> {
    use tungstenite::Message;
    let mut ws = ws_connect(u, source)?;
    while !lim.over() {
        match ws.read() {
            Ok(Message::Binary(b)) => {
                lim.counter.fetch_add(b.len() as u64, Ordering::Relaxed);
            }
            Ok(Message::Text(t)) => {
                lim.counter.fetch_add(t.len() as u64, Ordering::Relaxed);
            }
            Ok(Message::Close(_)) => return Ok(()),
            Ok(_) => {}
            Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => {
                return Ok(());
            }
            Err(e) if lim.counter.load(Ordering::Relaxed) > 0 => {
                let _ = e;
                return Ok(());
            }
            Err(e) => return Err(format!("M-Lab download: {e}")),
        }
    }
    let _ = ws.close(None);
    Ok(())
}

fn ndt7_upload(
    u: &str,
    source: Option<IpAddr>,
    payload: &[u8],
    lim: &Limits,
) -> Result<(), String> {
    use tungstenite::{Bytes, Message};
    let mut ws = ws_connect(u, source)?;
    // NDT7 spec: start with 8 KB messages, grow while the link keeps up.
    let mut size = 8 * 1024;
    let mut msg = Bytes::copy_from_slice(&payload[..size]);
    while !lim.over() {
        if let Err(e) = ws.send(Message::Binary(msg.clone())) {
            if lim.counter.load(Ordering::Relaxed) > 0 {
                return Ok(());
            }
            return Err(format!("M-Lab upload: {e}"));
        }
        let total = lim.counter.fetch_add(size as u64, Ordering::Relaxed) + size as u64;
        if size < payload.len() && total >= 16 * size as u64 {
            size = (size * 2).min(payload.len());
            msg = Bytes::copy_from_slice(&payload[..size]);
        }
    }
    let _ = ws.close(None);
    Ok(())
}

/// Pseudo-random payload, so nothing on the path can compress it.
fn payload() -> Vec<u8> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15 ^ unix_ms();
    (0..1_048_576)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

fn probe(host: &str, port: u16, source: Option<IpAddr>) -> Option<f64> {
    tcp_connect(host, port, source).ok().map(|(_, ms)| ms)
}

/// Lowest connect time of two probes to each candidate, in parallel.
fn pick(cands: &[Server], source: Option<IpAddr>) -> Vec<(usize, Option<f64>)> {
    std::thread::scope(|sc| {
        let handles: Vec<_> = cands
            .iter()
            .enumerate()
            .map(|(i, s)| {
                sc.spawn(move || {
                    let Ok((h, p)) = endpoint(&s.download) else {
                        return (i, None);
                    };
                    let a = probe(&h, p, source);
                    let b = probe(&h, p, source);
                    let best = match (a, b) {
                        (Some(x), Some(y)) => Some(x.min(y)),
                        (x, y) => x.or(y),
                    };
                    (i, best)
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}

enum Dir {
    Down,
    Up,
}

#[allow(clippy::too_many_arguments)]
fn transfer(
    dir: Dir,
    s: &Server,
    mlab: Option<&MlabTarget>,
    req: &RunRequest,
    source: Option<IpAddr>,
    ping: (&str, u16),
    budget: u64,
    payload: &[u8],
    stop: &AtomicBool,
    emit: &dyn Fn(SpeedEvent),
) -> (Transfer, bool) {
    let phase = match dir {
        Dir::Down => "download",
        Dir::Up => "upload",
    };
    emit(SpeedEvent::Phase {
        phase: phase.into(),
    });
    let counter = AtomicU64::new(0);
    let phase_done = AtomicBool::new(false);
    let active = AtomicUsize::new(0);
    let first_error: Mutex<String> = Mutex::new(String::new());
    let loaded: Mutex<(Vec<f64>, usize)> = Mutex::new((Vec::new(), 0));
    let streams = match (mlab.is_some(), s.max_streams) {
        (true, _) => 1,
        (false, 0) => req.streams,
        (false, m) => req.streams.min(m),
    };
    let start = Instant::now();
    let lim = Limits {
        stop,
        phase_done: &phase_done,
        // M-Lab servers end their own test at about 10 s.
        deadline: start + Duration::from_secs(req.seconds as u64),
        budget,
        counter: &counter,
    };
    let seq = AtomicU64::new(0);
    let mut samples: Vec<(f64, u64)> = Vec::new();
    std::thread::scope(|sc| {
        for _ in 0..streams {
            active.fetch_add(1, Ordering::Relaxed);
            sc.spawn(|| {
                let mut errors = 0;
                while !lim.over() {
                    let n = seq.fetch_add(1, Ordering::Relaxed);
                    let r = match (&dir, mlab) {
                        (Dir::Down, Some(m)) => ndt7_download(&m.download, source, &lim),
                        (Dir::Up, Some(m)) => ndt7_upload(&m.upload, source, payload, &lim),
                        (Dir::Down, None) => download_once(
                            &core::download_url(s, DOWN_CHUNK, n),
                            s.insecure,
                            source,
                            &lim,
                        ),
                        (Dir::Up, None) => upload_once(
                            &core::upload_url(s, n),
                            core::upload_chunk(s.kind),
                            s.insecure,
                            source,
                            payload,
                            &lim,
                        ),
                    };
                    match r {
                        Ok(()) if mlab.is_some() => break,
                        Ok(()) => errors = 0,
                        Err(e) => {
                            errors += 1;
                            let mut fe = first_error.lock().unwrap_or_else(|p| p.into_inner());
                            if fe.is_empty() {
                                *fe = e;
                            }
                            drop(fe);
                            if errors >= 3 || mlab.is_some() {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(200));
                        }
                    }
                }
                active.fetch_sub(1, Ordering::Relaxed);
            });
        }
        sc.spawn(|| {
            while !lim.over() && active.load(Ordering::Relaxed) > 0 {
                let r = probe(ping.0, ping.1, source);
                let mut l = loaded.lock().unwrap_or_else(|p| p.into_inner());
                match r {
                    Some(ms) => l.0.push(ms),
                    None => l.1 += 1,
                }
                drop(l);
                std::thread::sleep(LOADED_EVERY);
            }
        });
        let mut last_emit = Instant::now();
        loop {
            std::thread::sleep(SAMPLE_EVERY);
            let t = start.elapsed().as_secs_f64();
            samples.push((t, counter.load(Ordering::Relaxed)));
            if last_emit.elapsed() >= Duration::from_millis(250) {
                last_emit = Instant::now();
                let lat = loaded.lock().map(|l| l.0.last().copied()).unwrap_or(None);
                emit(SpeedEvent::Sample {
                    phase: phase.into(),
                    t,
                    mbps: core::recent(&samples, 1.0),
                    bytes: samples.last().map(|s| s.1).unwrap_or(0),
                    latency_ms: lat,
                });
            }
            if lim.over() || active.load(Ordering::Relaxed) == 0 {
                break;
            }
        }
        phase_done.store(true, Ordering::Relaxed);
    });
    let bytes = counter.load(Ordering::Relaxed);
    let capped = bytes >= budget;
    let (lat, lost) = loaded.into_inner().unwrap_or_else(|p| p.into_inner());
    let error = first_error.into_inner().unwrap_or_else(|p| p.into_inner());
    let t = Transfer {
        mbps: core::throughput(&samples),
        peak_mbps: core::peak(&samples),
        bytes,
        seconds: samples.last().map(|s| s.0).unwrap_or(0.0),
        streams,
        loaded: (!lat.is_empty() || lost > 0).then(|| core::latency(&lat, lost)),
        error: match (bytes, error.is_empty()) {
            (0, true) => "no data moved".into(),
            (0, false) => error,
            (_, true) => String::new(),
            // Data moved, so the run stands; say what went wrong on the way.
            (_, false) => format!("part of the transfer failed: {error}"),
        },
    };
    (t, capped)
}

/// Run one speed test. `stop` cancels it at the next check.
pub fn run(
    req: &RunRequest,
    stop: &AtomicBool,
    emit: &dyn Fn(SpeedEvent),
) -> Result<SpeedResult, String> {
    core::validate(req)?;
    let started_ms = unix_ms();
    let t0 = Instant::now();
    let source: Option<IpAddr> = req.source_ip.trim().parse().ok();
    let mut out = SpeedResult {
        started_ms,
        source_ip: source.map(|s| s.to_string()).unwrap_or_default(),
        ..Default::default()
    };

    // Pick the server.
    let server = if req.servers.len() == 1 {
        req.servers[0].clone()
    } else {
        let cands: Vec<Server> = req
            .servers
            .iter()
            .filter(|s| s.kind != Kind::Mlab)
            .cloned()
            .collect();
        emit(SpeedEvent::Status {
            message: format!("Measuring latency to {} servers", cands.len()),
        });
        let mut rtts = pick(&cands, source);
        rtts.sort_by(|a, b| match (a.1, b.1) {
            (Some(x), Some(y)) => x.total_cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.0.cmp(&b.0),
        });
        out.picked_from = rtts
            .iter()
            .map(|(i, r)| (cands[*i].name.clone(), *r))
            .collect();
        let (best, rtt) = rtts.first().copied().ok_or("no servers to pick from")?;
        if rtt.is_none() {
            return Err("none of the servers answered".into());
        }
        let s = cands[best].clone();
        emit(SpeedEvent::Picked {
            server: s.clone(),
            rtt_ms: rtt,
        });
        s
    };
    if stop.load(Ordering::Relaxed) {
        out.cancelled = true;
        out.server = server;
        return Ok(out);
    }

    // M-Lab: locate the nearest machine first.
    let mlab = if server.kind == Kind::Mlab {
        emit(SpeedEvent::Status {
            message: "Asking M-Lab for the nearest server".into(),
        });
        let t = servers::parse_locate(&fetch(servers::MLAB_LOCATE, false, source)?)?;
        out.notes.push(format!(
            "M-Lab server {} ({}). The result is published as open data.",
            t.machine, t.place
        ));
        Some(t)
    } else {
        None
    };
    let (host, port) = match &mlab {
        Some(m) => endpoint(&m.download)?,
        None => endpoint(&server.download)?,
    };
    out.host = if port == 443 || port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    // Public IP where the server tells us.
    let ip_url = match server.kind {
        Kind::Cloudflare => Some(servers::CLOUDFLARE_TRACE.to_string()),
        Kind::Librespeed => Some(server.download.replace("garbage.php", "getIP.php")),
        _ => None,
    };
    if let Some(body) = ip_url.and_then(|u| fetch(&u, server.insecure, source).ok()) {
        out.public_ip = core::parse_public_ip(&body).unwrap_or_default();
    }

    // Idle latency.
    emit(SpeedEvent::Phase {
        phase: "latency".into(),
    });
    let mut idle = Vec::new();
    let mut lost = 0;
    for _ in 0..IDLE_PROBES {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let r = probe(&host, port, source);
        emit(SpeedEvent::Ping { ms: r });
        match r {
            Some(ms) => idle.push(ms),
            None => lost += 1,
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    out.idle = core::latency(&idle, lost);
    if idle.is_empty() && !stop.load(Ordering::Relaxed) {
        return Err(format!("{host} port {port} did not answer"));
    }

    let cap = req.cap_mb as u64 * MB;
    let can_upload = server.kind == Kind::Mlab || !server.upload.is_empty();
    let do_upload = can_upload && !req.skip_upload;
    let payload = payload();
    if !stop.load(Ordering::Relaxed) {
        let budget = if do_upload { cap * 7 / 10 } else { cap };
        let (t, capped) = transfer(
            Dir::Down,
            &server,
            mlab.as_ref(),
            req,
            source,
            (&host, port),
            budget,
            &payload,
            stop,
            emit,
        );
        out.capped |= capped;
        out.data_bytes += t.bytes;
        out.download = Some(t);
    }
    if do_upload && !stop.load(Ordering::Relaxed) {
        let budget = cap.saturating_sub(out.data_bytes).max(MB);
        let (t, capped) = transfer(
            Dir::Up,
            &server,
            mlab.as_ref(),
            req,
            source,
            (&host, port),
            budget,
            &payload,
            stop,
            emit,
        );
        out.capped |= capped;
        out.data_bytes += t.bytes;
        out.upload = Some(t);
    } else if !can_upload {
        out.notes.push("This server is download only.".into());
    }
    if server.max_streams > 0 && server.max_streams < req.streams && mlab.is_none() {
        out.notes.push(format!(
            "{} allows {} connection{} at a time, so the test used {}.",
            server.group.split(" (").next().unwrap_or("This server"),
            server.max_streams,
            if server.max_streams == 1 { "" } else { "s" },
            server.max_streams
        ));
    }
    if mlab.is_some() {
        out.notes.push("NDT7 uses one TCP stream by design, so a fast link can read lower than a multi-stream test.".into());
    }
    if out.capped {
        out.notes.push(format!(
            "The {} MB data cap ended a transfer early.",
            req.cap_mb
        ));
    }
    out.cancelled = stop.load(Ordering::Relaxed);
    out.server = server;
    out.took_ms = t0.elapsed().as_millis() as u64;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn heads_and_chunks() {
        let h = parse_head(b"HTTP/1.1 206 Partial\r\nTransfer-Encoding: chunked\r\nX: y").unwrap();
        assert_eq!(
            h,
            Head {
                status: 206,
                chunked: true
            }
        );
        assert!(!parse_head(b"HTTP/1.0 200 OK").unwrap().chunked);
        assert!(parse_head(b"SSH-2.0-x").is_err());
        assert!(parse_head(b"HTTP/1.1 abc").is_err());
        assert_eq!(
            dechunk(b"4\r\nWiki\r\n5;x=1\r\npedia\r\n0\r\n\r\n"),
            b"Wikipedia"
        );
        assert_eq!(dechunk(b"zz\r\n"), b"");
        assert_eq!(dechunk(b"10\r\nshort"), b"short");
    }

    #[test]
    fn endpoints() {
        assert_eq!(
            endpoint("wss://h.example/ndt/v7/download?x=1").unwrap(),
            ("h.example".into(), 443)
        );
        assert_eq!(
            endpoint("http://192.0.2.1:3000/downloading").unwrap(),
            ("192.0.2.1".into(), 3000)
        );
        assert!(endpoint("gopher://x").is_err());
    }

    /// A tiny HTTP server: answers GETs with `size` bytes and POSTs with 200.
    fn server(size: usize) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = s;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut head = Vec::new();
                    loop {
                        let Ok(n) = s.read(&mut buf) else { return };
                        if n == 0 {
                            return;
                        }
                        head.extend_from_slice(&buf[..n]);
                        if head.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let text = String::from_utf8_lossy(&head).to_string();
                    if text.starts_with("POST") {
                        let len: usize = text
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        let i = head.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                        let mut got = head.len() - i;
                        while got < len {
                            match s.read(&mut buf) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => got += n,
                            }
                        }
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    } else if text.starts_with("GET /trace") {
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nip=192.0.\r\n7\r\n2.55\nx=\r\n0\r\n\r\n");
                    } else if text.starts_with("GET /missing") {
                        let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                    } else {
                        let _ = s.write_all(
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n").as_bytes(),
                        );
                        let chunk = vec![7u8; 64 * 1024];
                        let mut left = size;
                        while left > 0 {
                            let n = left.min(chunk.len());
                            if s.write_all(&chunk[..n]).is_err() {
                                return;
                            }
                            left -= n;
                        }
                    }
                });
            }
        });
        port
    }

    #[test]
    fn fetch_decodes_chunked() {
        let port = server(10);
        let body = fetch(&format!("http://127.0.0.1:{port}/trace"), false, None).unwrap();
        assert_eq!(core::parse_public_ip(&body).as_deref(), Some("192.0.2.55"));
        let e = fetch(&format!("http://127.0.0.1:{port}/missing"), false, None).unwrap_err();
        assert!(e.contains("404"), "{e}");
    }

    #[test]
    fn local_run_moves_data_and_respects_cap() {
        let port = server(3_000_000);
        let s = Server {
            id: "t".into(),
            name: "local".into(),
            kind: Kind::Download,
            download: format!("http://127.0.0.1:{port}/file.bin"),
            upload: format!("http://127.0.0.1:{port}/up"),
            ..Default::default()
        };
        let req = RunRequest {
            servers: vec![s],
            seconds: 2,
            streams: 2,
            cap_mb: 20,
            source_ip: "127.0.0.1".into(),
            skip_upload: false,
        };
        let stop = AtomicBool::new(false);
        let events = Mutex::new(0usize);
        let r = run(&req, &stop, &|_| *events.lock().unwrap() += 1).unwrap();
        let d = r.download.unwrap();
        let u = r.upload.unwrap();
        assert!(d.bytes > 0 && u.bytes > 0, "{d:?} {u:?}");
        assert!(d.error.is_empty(), "{}", d.error);
        // Download gets 70 % of the cap; a little overshoot from the last read.
        assert!(d.bytes <= 14_000_000 + 1_000_000, "{}", d.bytes);
        assert!(r.data_bytes <= 20_000_000 + 26_000_000);
        assert_eq!(r.idle.samples, IDLE_PROBES);
        assert_eq!(r.source_ip, "127.0.0.1");
        assert!(*events.lock().unwrap() > 3);
    }

    #[test]
    fn cancel_and_bad_server() {
        let stop = AtomicBool::new(true);
        let s = Server {
            kind: Kind::Download,
            download: "http://127.0.0.1:9/x".into(),
            ..Default::default()
        };
        let req = RunRequest {
            servers: vec![s.clone()],
            ..Default::default()
        };
        assert!(run(&req, &stop, &|_| {}).unwrap().cancelled);
        let go = AtomicBool::new(false);
        assert!(run(&req, &go, &|_| {}).is_err());
        // A source of the wrong family has nothing to connect to.
        let req = RunRequest {
            servers: vec![s],
            source_ip: "::1".into(),
            ..Default::default()
        };
        let e = run(&req, &go, &|_| {}).unwrap_err();
        assert!(e.contains("IPv6") || e.contains("did not answer"), "{e}");
    }

    #[test]
    fn picks_lowest_latency() {
        let port = server(1000);
        let good = Server {
            name: "up".into(),
            kind: Kind::Download,
            download: format!("http://127.0.0.1:{port}/f"),
            ..Default::default()
        };
        let dead = Server {
            name: "down".into(),
            kind: Kind::Download,
            download: "http://127.0.0.1:9/f".into(),
            ..Default::default()
        };
        let r = pick(&[dead, good], None);
        let up = r.iter().find(|(i, _)| *i == 1).unwrap();
        assert!(up.1.is_some());
        assert!(r.iter().find(|(i, _)| *i == 0).unwrap().1.is_none());
    }

    #[test]
    #[ignore]
    fn live_public_servers() {
        let stop = AtomicBool::new(false);
        let mut list = servers::builtin();
        let ls = servers::parse_librespeed(&fetch(servers::LIBRESPEED_LIST, false, None).unwrap())
            .unwrap();
        list.push(ls[0].clone());
        for id in [
            "cloudflare",
            "ovh-proof.ovh.net",
            "vultr-ga-us",
            &ls[0].id.clone(),
        ] {
            let s = list.iter().find(|s| s.id == id).unwrap().clone();
            let req = RunRequest {
                servers: vec![s],
                seconds: 2,
                streams: 2,
                cap_mb: 30,
                ..Default::default()
            };
            match run(&req, &stop, &|_| {}) {
                Ok(r) => println!(
                    "LIVE {id}: idle {:.1} ms, down {:.1} Mbps ({} B, err '{}'), up {:?}, ip set {}",
                    r.idle.median_ms,
                    r.download.as_ref().map(|d| d.mbps).unwrap_or(0.0),
                    r.download.as_ref().map(|d| d.bytes).unwrap_or(0),
                    r.download
                        .as_ref()
                        .map(|d| d.error.clone())
                        .unwrap_or_default(),
                    r.upload
                        .as_ref()
                        .map(|u| (u.mbps.round(), u.bytes, u.error.clone())),
                    !r.public_ip.is_empty()
                ),
                Err(e) => println!("LIVE {id}: ERROR {e}"),
            }
        }
        let auto = RunRequest {
            servers: list
                .into_iter()
                .filter(|s| s.group != "LibreSpeed")
                .collect(),
            seconds: 2,
            streams: 2,
            cap_mb: 20,
            skip_upload: true,
            ..Default::default()
        };
        let r = run(&auto, &stop, &|_| {}).unwrap();
        println!(
            "LIVE auto picked {} of {}",
            r.server.name,
            r.picked_from.len()
        );
    }
}
