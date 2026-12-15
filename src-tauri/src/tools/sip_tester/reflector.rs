//! SIP echo reflector. Answers OPTIONS and INVITE with 200 OK whose body is
//! the exact request as it arrived, so the tester can diff what it sent
//! against what reached this end and spot ALG rewrites. It never forwards,
//! never sets up media, ignores every other method, and is bounded: message
//! size, per-source rate, TCP connection count and idle time.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};

use super::alg;
use super::client::REFLECTOR_HEADER;
use super::message::{self, SipMessage, StartLine, Transport, leading_crlf, random_hex, sent_by};

/// Largest request the reflector answers.
pub const MAX_REFLECT: usize = 16 * 1024;
/// Requests per second allowed per source address (token refill rate).
pub const RATE_PER_SEC: f64 = 5.0;
/// Burst allowance per source.
pub const RATE_BURST: f64 = 10.0;
/// Most sources tracked by the rate limiter.
const MAX_SOURCES: usize = 4096;
/// Most TCP clients at once.
const MAX_TCP: usize = 32;
/// Idle TCP connections are closed after this long.
const TCP_IDLE: Duration = Duration::from_secs(30);
/// Budget for writing one response.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Most ports in one reflector.
pub const MAX_PORTS: usize = 16;

/// Events for the UI.
#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ReflectorEvent {
    Started {
        bind: String,
        udp_ports: Vec<u16>,
        tcp_ports: Vec<u16>,
    },
    Hit {
        time_ms: i64,
        source: String,
        local_port: u16,
        transport: String,
        method: String,
        /// answered, ignored, rate-limited, too-large, bad-message.
        action: String,
        detail: String,
    },
    Stopped,
}

/// Callback that receives events.
pub type Emit = Arc<dyn Fn(ReflectorEvent) + Send + Sync>;

/// Token bucket per source address.
#[derive(Default)]
pub struct RateLimiter {
    buckets: HashMap<IpAddr, (f64, Instant, bool)>,
}

/// Outcome of a rate check.
#[derive(Debug, PartialEq, Eq)]
pub enum Rate {
    Allow,
    /// Over the limit; `first` is true only for the first drop in a run, so
    /// the log is not flooded.
    Drop {
        first: bool,
    },
}

impl RateLimiter {
    pub fn check(&mut self, ip: IpAddr, now: Instant) -> Rate {
        if self.buckets.len() >= MAX_SOURCES && !self.buckets.contains_key(&ip) {
            // Forget sources idle for a while; if all are busy, start over.
            self.buckets
                .retain(|_, (_, last, _)| now.duration_since(*last) < Duration::from_secs(10));
            if self.buckets.len() >= MAX_SOURCES {
                self.buckets.clear();
            }
        }
        let entry = self.buckets.entry(ip).or_insert((RATE_BURST, now, false));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * RATE_PER_SEC).min(RATE_BURST);
        entry.1 = now;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            entry.2 = false;
            Rate::Allow
        } else {
            let first = !entry.2;
            entry.2 = true;
            Rate::Drop { first }
        }
    }
}

/// Build the 200 OK that echoes `raw`. Returns None for anything other than
/// an OPTIONS or INVITE request.
pub fn echo_response(
    req: &SipMessage,
    raw: &[u8],
    src: SocketAddr,
    local: SocketAddr,
    transport: Transport,
) -> Option<Vec<u8>> {
    let StartLine::Request { method, .. } = &req.start else {
        return None;
    };
    let method = method.to_ascii_uppercase();
    if method != "OPTIONS" && method != "INVITE" {
        return None;
    }
    let mut vias = req.header_values("via");
    if vias.is_empty() {
        return None;
    }
    // RFC 3261 18.2.1 and RFC 3581: note the source address and port.
    if let Some(mut top) = alg::parse_via(&vias[0]) {
        let src_ip = src.ip().to_string().to_ascii_lowercase();
        if top.host != src_ip || top.param("received").is_some() {
            top.set_param("received", &src_ip);
        }
        if top.param("rport").is_some() {
            top.set_param("rport", &src.port().to_string());
        }
        vias[0] = top.to_string();
    }
    let mut out = String::with_capacity(raw.len() + 512);
    out.push_str("SIP/2.0 200 OK\r\n");
    for v in &vias {
        out.push_str(&format!("Via: {v}\r\n"));
    }
    for name in ["From", "Call-ID", "CSeq"] {
        out.push_str(&format!("{name}: {}\r\n", req.header(name)?));
    }
    let to = req.header("to")?;
    if to.contains(";tag=") {
        out.push_str(&format!("To: {to}\r\n"));
    } else {
        out.push_str(&format!("To: {to};tag={}\r\n", random_hex(6)));
    }
    if method == "INVITE" {
        out.push_str(&format!(
            "Contact: <sip:reflector@{}{}>\r\n",
            sent_by(local),
            transport.uri_param()
        ));
    }
    out.push_str("Server: Net3PO SIP reflector\r\n");
    out.push_str(&format!("{REFLECTOR_HEADER}: 1\r\n"));
    out.push_str("Allow: OPTIONS, INVITE\r\n");
    out.push_str("Content-Type: message/sipfrag\r\n");
    out.push_str(&format!("Content-Length: {}\r\n\r\n", raw.len()));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(raw);
    Some(bytes)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

/// Decide what to do with one inbound message; returns the reply, if any,
/// and reports a Hit event.
fn handle(
    raw: &[u8],
    src: SocketAddr,
    local: SocketAddr,
    transport: Transport,
    limiter: &Mutex<RateLimiter>,
    emit: &Emit,
) -> Option<Vec<u8>> {
    let hit = |method: &str, action: &str, detail: String| {
        emit(ReflectorEvent::Hit {
            time_ms: now_ms(),
            source: src.to_string(),
            local_port: local.port(),
            transport: transport.via_name().to_string(),
            method: method.to_string(),
            action: action.to_string(),
            detail,
        })
    };
    let rate = limiter
        .lock()
        .map(|mut l| l.check(src.ip(), Instant::now()))
        .unwrap_or(Rate::Allow);
    if let Rate::Drop { first } = rate {
        if first {
            hit(
                "",
                "rate-limited",
                format!("over {RATE_PER_SEC}/s from this source; dropping until it slows down"),
            );
        }
        return None;
    }
    if raw.len() > MAX_REFLECT {
        hit(
            "",
            "too-large",
            format!("{} bytes (limit {MAX_REFLECT})", raw.len()),
        );
        return None;
    }
    let msg = match message::parse(raw) {
        Ok(m) => m,
        Err(e) => {
            hit("", "bad-message", e.to_string());
            return None;
        }
    };
    let method = match &msg.start {
        StartLine::Request { method, .. } => method.clone(),
        StartLine::Response { code, .. } => {
            hit(
                &code.to_string(),
                "ignored",
                "a response; nothing to do".into(),
            );
            return None;
        }
    };
    match echo_response(&msg, raw, src, local, transport) {
        Some(reply) => {
            hit(
                &method,
                "answered",
                format!("200 OK, echoed {} bytes", raw.len()),
            );
            Some(reply)
        }
        None => {
            hit(
                &method,
                "ignored",
                "only OPTIONS and INVITE are answered".into(),
            );
            None
        }
    }
}

/// Bound sockets of a reflector.
pub struct Sockets {
    pub udp: Vec<UdpSocket>,
    pub tcp: Vec<TcpListener>,
}

/// Parse a port list such as "5060, 5080". Empty means none.
pub fn parse_ports(input: &str) -> Result<Vec<u16>, String> {
    let mut out: Vec<u16> = Vec::new();
    for tok in input.split([',', ' ', ';', '\t']).filter(|t| !t.is_empty()) {
        let p: u16 = tok
            .parse()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| format!("'{tok}' is not a valid port"))?;
        if !out.contains(&p) {
            out.push(p);
        }
    }
    if out.len() > MAX_PORTS {
        return Err(format!("at most {MAX_PORTS} ports"));
    }
    Ok(out)
}

fn bind_error(proto: &str, addr: SocketAddr, e: std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        PermissionDenied => format!(
            "cannot bind {proto} {addr}: permission denied. Ports below 1024 need admin/root; 5060 normally does not, but some systems reserve it. Try a port such as 5080."
        ),
        AddrInUse => format!(
            "cannot bind {proto} {addr}: already in use (a softphone or PBX on this machine?)"
        ),
        AddrNotAvailable => {
            format!("cannot bind {proto} {addr}: that address is not on this machine")
        }
        _ => format!("cannot bind {proto} {addr}: {e}"),
    }
}

/// Bind every requested socket up front so errors reach the caller.
pub async fn bind(ip: IpAddr, ports: &[u16], udp: bool, tcp: bool) -> Result<Sockets, String> {
    if ports.is_empty() {
        return Err("enter at least one port".into());
    }
    if !udp && !tcp {
        return Err("enable UDP, TCP or both".into());
    }
    let mut s = Sockets {
        udp: Vec::new(),
        tcp: Vec::new(),
    };
    for &p in ports {
        let addr = SocketAddr::new(ip, p);
        if udp {
            s.udp.push(
                UdpSocket::bind(addr)
                    .await
                    .map_err(|e| bind_error("UDP", addr, e))?,
            );
        }
        if tcp {
            s.tcp.push(
                TcpListener::bind(addr)
                    .await
                    .map_err(|e| bind_error("TCP", addr, e))?,
            );
        }
    }
    Ok(s)
}

/// Run until `stop` turns true. Emits Started first and Stopped last.
pub async fn run(sockets: Sockets, stop: watch::Receiver<bool>, emit: Emit) {
    let limiter = Arc::new(Mutex::new(RateLimiter::default()));
    let bind = sockets
        .udp
        .first()
        .and_then(|s| s.local_addr().ok())
        .or_else(|| sockets.tcp.first().and_then(|s| s.local_addr().ok()))
        .map(|a| a.ip().to_string())
        .unwrap_or_default();
    let port_of = |a: std::io::Result<SocketAddr>| a.map(|a| a.port()).unwrap_or_default();
    emit(ReflectorEvent::Started {
        bind,
        udp_ports: sockets
            .udp
            .iter()
            .map(|s| port_of(s.local_addr()))
            .collect(),
        tcp_ports: sockets
            .tcp
            .iter()
            .map(|s| port_of(s.local_addr()))
            .collect(),
    });

    let mut tasks = Vec::new();
    for sock in sockets.udp {
        tasks.push(tokio::spawn(udp_loop(
            sock,
            stop.clone(),
            limiter.clone(),
            emit.clone(),
        )));
    }
    let slots = Arc::new(Semaphore::new(MAX_TCP));
    for l in sockets.tcp {
        tasks.push(tokio::spawn(tcp_loop(
            l,
            stop.clone(),
            limiter.clone(),
            emit.clone(),
            slots.clone(),
        )));
    }
    let mut stop_rx = stop.clone();
    let _ = stop_rx.wait_for(|s| *s).await;
    for t in tasks {
        t.abort();
    }
    emit(ReflectorEvent::Stopped);
}

async fn udp_loop(
    sock: UdpSocket,
    mut stop: watch::Receiver<bool>,
    limiter: Arc<Mutex<RateLimiter>>,
    emit: Emit,
) {
    let Ok(local) = sock.local_addr() else {
        return;
    };
    let mut buf = vec![0u8; 65_535];
    loop {
        tokio::select! {
            r = sock.recv_from(&mut buf) => {
                // Errors such as ICMP resets on Windows are not fatal.
                let Ok((n, src)) = r else { continue };
                let data = &buf[..n];
                if data.iter().all(|b| b.is_ascii_whitespace()) {
                    continue; // CRLF keepalive
                }
                if let Some(reply) = handle(data, src, local, Transport::Udp, &limiter, &emit) {
                    let _ = tokio::time::timeout(WRITE_TIMEOUT, sock.send_to(&reply, src)).await;
                }
            }
            _ = stop.changed() => break,
        }
    }
}

async fn tcp_loop(
    listener: TcpListener,
    mut stop: watch::Receiver<bool>,
    limiter: Arc<Mutex<RateLimiter>>,
    emit: Emit,
    slots: Arc<Semaphore>,
) {
    loop {
        tokio::select! {
            a = listener.accept() => {
                let Ok((stream, src)) = a else { continue };
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    continue; // over the cap: dropping closes it
                };
                let (stop, limiter, emit) = (stop.clone(), limiter.clone(), emit.clone());
                tokio::spawn(async move {
                    tcp_conn(stream, src, stop, limiter, emit).await;
                    drop(permit);
                });
            }
            _ = stop.changed() => break,
        }
    }
}

async fn tcp_conn(
    mut stream: TcpStream,
    src: SocketAddr,
    mut stop: watch::Receiver<bool>,
    limiter: Arc<Mutex<RateLimiter>>,
    emit: Emit,
) {
    let Ok(local) = stream.local_addr() else {
        return;
    };
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 8192];
    loop {
        // Answer every complete message already buffered.
        loop {
            let skip = leading_crlf(&buf);
            if skip > 0 {
                buf.drain(..skip);
            }
            match message::framed_len(&buf) {
                Ok(Some(n)) => {
                    let raw: Vec<u8> = buf.drain(..n).collect();
                    if let Some(reply) = handle(&raw, src, local, Transport::Tcp, &limiter, &emit) {
                        let w = tokio::time::timeout(WRITE_TIMEOUT, stream.write_all(&reply)).await;
                        if !matches!(w, Ok(Ok(()))) {
                            return;
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => return, // oversized or malformed framing: drop the client
            }
        }
        if buf.len() > MAX_REFLECT * 2 {
            return;
        }
        tokio::select! {
            r = tokio::time::timeout(TCP_IDLE, stream.read(&mut chunk)) => {
                match r {
                    Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                    _ => return,
                }
            }
            _ = stop.changed() => return,
        }
    }
}
