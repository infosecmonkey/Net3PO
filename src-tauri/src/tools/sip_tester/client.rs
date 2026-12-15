//! SIP client side: connections over UDP, TCP and TLS, single transactions
//! with RFC 3261 retransmission on UDP, and the OPTIONS ping, REGISTER and
//! ALG check flows built on them. No Tauri types here so the flows can be
//! tested against the reflector on loopback.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::{CertificateError, ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::{Instant as TokioInstant, timeout, timeout_at};

use super::alg::{self, EchoDiff, ViaCheck};
use super::digest::{self, Challenge, DigestInfo, DigestParams};
use super::message::{
    self, MAX_MESSAGE, RequestSpec, SipMessage, Transport, display_escape, host_for_uri, host_text,
    leading_crlf, random_hex, sent_by,
};
use crate::tools::tls_inspector::{cert, live};

/// RFC 3261 T1: initial UDP retransmit interval.
pub const T1: Duration = Duration::from_millis(500);
/// RFC 3261 T2: cap on the non-INVITE retransmit interval.
pub const T2: Duration = Duration::from_secs(4);
/// Most pings in one run.
pub const MAX_COUNT: u32 = 100;
/// Shortest interval between pings.
pub const MIN_INTERVAL_MS: u64 = 1000;
/// Longest interval between pings.
pub const MAX_INTERVAL_MS: u64 = 60_000;
/// Per-try timeout bounds (Timer F is 64*T1 = 32 s).
pub const MIN_TIMEOUT_MS: u64 = 500;
pub const MAX_TIMEOUT_MS: u64 = 32_000;
/// Connect and TLS handshake budget.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// Provisional responses kept per transaction.
const MAX_PROVISIONAL: usize = 10;

/// Clamp a user timeout into the allowed range.
pub fn clamp_timeout(ms: u64) -> Duration {
    Duration::from_millis(ms.clamp(MIN_TIMEOUT_MS, MAX_TIMEOUT_MS))
}

/// TLS details for the UI.
#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TlsInfo {
    pub protocol: String,
    pub cipher_suite: String,
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub not_after_ms: i64,
    pub days_left: i64,
    /// The chain verified against the trust store and covers the host.
    pub verified: bool,
    pub verify_error: String,
    /// Verification was turned off by the user; the session continued anyway.
    pub verification_skipped: bool,
    pub store: String,
}

/// Root store from the operating system, loaded once. Falls back to the
/// bundled Mozilla roots when the system store is empty or unreadable.
fn system_roots() -> &'static (Arc<RootCertStore>, String) {
    static ROOTS: OnceLock<(Arc<RootCertStore>, String)> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let res = rustls_native_certs::load_native_certs();
        let mut store = RootCertStore::empty();
        let (added, _) = store.add_parsable_certificates(res.certs);
        if added > 0 {
            (
                Arc::new(store),
                format!("system trust store ({added} roots)"),
            )
        } else {
            (
                live::ROOTS.clone(),
                format!(
                    "bundled Mozilla roots ({}); the system store was empty",
                    live::ROOTS.len()
                ),
            )
        }
    })
}

/// Evaluate trust for a presented chain: (verified, error).
fn verify_chain(
    chain: &[CertificateDer<'static>],
    host: &str,
    roots: Arc<RootCertStore>,
) -> (bool, String) {
    let Some((leaf, rest)) = chain.split_first() else {
        return (false, "no certificate presented".into());
    };
    let verifier = match WebPkiServerVerifier::builder_with_provider(
        roots,
        Arc::new(live::provider()),
    )
    .build()
    {
        Ok(v) => v,
        Err(e) => return (false, e.to_string()),
    };
    let name = match live::server_name(host) {
        Ok(n) => n,
        Err(e) => return (false, e),
    };
    match verifier.verify_server_cert(leaf, rest, &name, &[], UnixTime::now()) {
        Ok(_) => (true, String::new()),
        Err(rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        )) => (false, format!("the certificate does not cover {host}")),
        Err(e) => (false, live::explain(&e)),
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or_default()
}

/// A connection failure, with TLS details when the handshake got that far.
#[derive(Debug, Clone)]
pub struct OpenError {
    pub message: String,
    pub tls: Option<Box<TlsInfo>>,
}

impl From<String> for OpenError {
    fn from(message: String) -> Self {
        OpenError { message, tls: None }
    }
}

enum Stream {
    Udp(UdpSocket),
    Tcp(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

/// An open path to a SIP server.
pub struct Conn {
    stream: Stream,
    pub transport: Transport,
    pub local: SocketAddr,
    rbuf: Vec<u8>,
    pub tls: Option<TlsInfo>,
}

/// One message received, with its raw bytes.
#[derive(Debug, Clone)]
pub struct Received {
    pub msg: SipMessage,
    pub raw: Vec<u8>,
}

/// Outcome of one transaction.
#[derive(Debug, Clone)]
pub struct Exchange {
    pub response: Option<Received>,
    pub provisional: Vec<u16>,
    /// From the first send to the final response.
    pub rtt_ms: f64,
    /// Times the request was sent (more than 1 means UDP retransmits).
    pub sends: u32,
}

/// Resolve a host to one address, IPv4 preferred.
pub async fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| format!("resolving {host} timed out"))?
        .map_err(|e| format!("could not resolve {host}: {e}"))?
        .take(16)
        .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or(addrs.first())
        .copied()
        .ok_or_else(|| format!("{host} has no addresses"))
}

fn io_hint(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => "connection refused (nothing listening, or rejected)".into(),
        ConnectionReset => "connection reset by the server or a firewall".into(),
        TimedOut => "timed out".into(),
        _ => e.to_string(),
    }
}

impl Conn {
    /// Connect to `remote`. For TLS, `host` is the SNI and verification name.
    pub async fn open(
        transport: Transport,
        host: &str,
        remote: SocketAddr,
        verify_tls: bool,
    ) -> Result<Conn, OpenError> {
        match transport {
            Transport::Udp => {
                let any = if remote.is_ipv4() {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                };
                let sock = UdpSocket::bind(any)
                    .await
                    .map_err(|e| format!("could not open a UDP socket: {e}"))?;
                sock.connect(remote)
                    .await
                    .map_err(|e| format!("no route to {remote}: {e}"))?;
                let local = sock.local_addr().map_err(|e| e.to_string())?;
                Ok(Conn {
                    stream: Stream::Udp(sock),
                    transport,
                    local,
                    rbuf: Vec::new(),
                    tls: None,
                })
            }
            Transport::Tcp | Transport::Tls => {
                let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(remote))
                    .await
                    .map_err(|_| {
                        format!(
                            "TCP connect to {remote} timed out after {} s (filtered?)",
                            CONNECT_TIMEOUT.as_secs()
                        )
                    })?
                    .map_err(|e| format!("TCP connect to {remote}: {}", io_hint(&e)))?;
                tcp.set_nodelay(true).ok();
                let local = tcp.local_addr().map_err(|e| e.to_string())?;
                if transport == Transport::Tcp {
                    return Ok(Conn {
                        stream: Stream::Tcp(tcp),
                        transport,
                        local,
                        rbuf: Vec::new(),
                        tls: None,
                    });
                }
                let (tls, info) = tls_connect(tcp, host, verify_tls).await?;
                Ok(Conn {
                    stream: Stream::Tls(Box::new(tls)),
                    transport,
                    local,
                    rbuf: Vec::new(),
                    tls: Some(info),
                })
            }
        }
    }

    /// Send a request and wait for its final response, up to `limit`.
    /// Responses for other branches and stray requests are ignored.
    pub async fn transact(
        &mut self,
        req: &[u8],
        branch: &str,
        limit: Duration,
    ) -> Result<Exchange, String> {
        let start = Instant::now();
        let deadline = TokioInstant::now() + limit;
        match &mut self.stream {
            Stream::Udp(sock) => udp_transact(sock, req, branch, start, deadline).await,
            Stream::Tcp(s) => {
                stream_transact(s, &mut self.rbuf, req, branch, start, deadline).await
            }
            Stream::Tls(s) => {
                stream_transact(s.as_mut(), &mut self.rbuf, req, branch, start, deadline).await
            }
        }
    }

    /// Close a stream politely; errors do not matter.
    pub async fn close(self) {
        match self.stream {
            Stream::Udp(_) => {}
            Stream::Tcp(mut s) => {
                let _ = timeout(Duration::from_secs(1), s.shutdown()).await;
            }
            Stream::Tls(mut s) => {
                let _ = timeout(Duration::from_secs(1), s.shutdown()).await;
            }
        }
    }
}

async fn tls_connect(
    tcp: TcpStream,
    host: &str,
    verify: bool,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, TlsInfo), OpenError> {
    let provider = live::provider();
    let algs = provider.signature_verification_algorithms;
    let cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(live::Recorder(algs)))
        .with_no_client_auth();
    let name = live::server_name(host)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let tls = timeout(CONNECT_TIMEOUT, connector.connect(name, tcp))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| {
            let msg = match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
                Some(r) => live::explain(r),
                None => io_hint(&e),
            };
            format!("TLS handshake failed: {msg}")
        })?;

    let conn = tls.get_ref().1;
    let chain: Vec<CertificateDer<'static>> = conn
        .peer_certificates()
        .unwrap_or_default()
        .iter()
        .take(10)
        .cloned()
        .collect();
    let mut info = TlsInfo {
        protocol: conn
            .protocol_version()
            .map(|v| format!("{v:?}").replace("TLSv1_", "TLS 1."))
            .unwrap_or_default(),
        cipher_suite: conn
            .negotiated_cipher_suite()
            .map(|s| format!("{:?}", s.suite()))
            .unwrap_or_default(),
        ..Default::default()
    };
    if let Some(leaf) = chain
        .first()
        .and_then(|d| cert::decode_cert(d.as_ref(), now_ms()).ok())
    {
        info.subject = leaf.subject;
        info.issuer = leaf.issuer;
        info.sans = leaf.sans.dns.into_iter().chain(leaf.sans.ip).collect();
        info.not_after_ms = leaf.not_after_ms;
        info.days_left = leaf.days_left;
    }
    let host_owned = host.to_string();
    let (roots, store) = tokio::task::spawn_blocking(|| {
        let (r, s) = system_roots();
        (r.clone(), s.clone())
    })
    .await
    .map_err(|e| e.to_string())?;
    let (ok, err) = verify_chain(&chain, &host_owned, roots);
    info.verified = ok;
    info.verify_error = err;
    info.store = store;
    info.verification_skipped = !verify && !ok;
    if verify && !ok {
        return Err(OpenError {
            message: format!(
                "certificate verification failed: {}. Turn on \"Ignore certificate errors\" to test anyway.",
                info.verify_error
            ),
            tls: Some(Box::new(info)),
        });
    }
    Ok((tls, info))
}

fn matches_branch(msg: &SipMessage, branch: &str) -> bool {
    msg.status().is_some() && msg.top_branch().as_deref() == Some(branch)
}

async fn udp_transact(
    sock: &UdpSocket,
    req: &[u8],
    branch: &str,
    start: Instant,
    deadline: TokioInstant,
) -> Result<Exchange, String> {
    let unreachable = |e: &std::io::Error| {
        matches!(
            e.kind(),
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset
        )
    };
    let port_closed = || "ICMP port unreachable: nothing listening on that UDP port".to_string();
    if let Err(e) = sock.send(req).await {
        return Err(if unreachable(&e) {
            port_closed()
        } else {
            format!("send failed: {e}")
        });
    }
    let mut sends = 1u32;
    let mut interval = T1;
    let mut next = TokioInstant::now() + interval;
    let mut provisional = Vec::new();
    let mut buf = vec![0u8; 65_535];
    loop {
        let now = TokioInstant::now();
        if now >= deadline {
            return Ok(Exchange {
                response: None,
                provisional,
                rtt_ms: start.elapsed().as_secs_f64() * 1000.0,
                sends,
            });
        }
        let wake = next.min(deadline);
        match timeout_at(wake, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                if n > MAX_MESSAGE {
                    continue;
                }
                let Ok(msg) = message::parse(&buf[..n]) else {
                    continue;
                };
                if !matches_branch(&msg, branch) {
                    continue;
                }
                let code = msg.status().unwrap_or_default();
                if code < 200 {
                    if provisional.len() < MAX_PROVISIONAL {
                        provisional.push(code);
                    }
                    // RFC 3261 17.1.2.2: after a provisional, retransmit at T2.
                    interval = T2;
                    continue;
                }
                return Ok(Exchange {
                    response: Some(Received {
                        msg,
                        raw: buf[..n].to_vec(),
                    }),
                    provisional,
                    rtt_ms: start.elapsed().as_secs_f64() * 1000.0,
                    sends,
                });
            }
            Ok(Err(e)) if unreachable(&e) => return Err(port_closed()),
            Ok(Err(e)) => return Err(format!("receive failed: {e}")),
            Err(_) => {
                if TokioInstant::now() >= next && TokioInstant::now() < deadline {
                    if let Err(e) = sock.send(req).await {
                        return Err(if unreachable(&e) {
                            port_closed()
                        } else {
                            format!("send failed: {e}")
                        });
                    }
                    sends += 1;
                    interval = (interval * 2).min(T2);
                    next = TokioInstant::now() + interval;
                }
            }
        }
    }
}

/// Take the first complete message off a stream buffer, if there is one.
fn take_framed(rbuf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, String> {
    let skip = leading_crlf(rbuf);
    if skip > 0 {
        rbuf.drain(..skip);
    }
    match message::framed_len(rbuf).map_err(|e| format!("bad message from server: {e}"))? {
        Some(n) => Ok(Some(rbuf.drain(..n).collect())),
        None => Ok(None),
    }
}

async fn stream_transact<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    rbuf: &mut Vec<u8>,
    req: &[u8],
    branch: &str,
    start: Instant,
    deadline: TokioInstant,
) -> Result<Exchange, String> {
    timeout_at(deadline, s.write_all(req))
        .await
        .map_err(|_| "send timed out".to_string())?
        .map_err(|e| format!("send failed: {}", io_hint(&e)))?;
    let mut provisional = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        while let Some(raw) = take_framed(rbuf)? {
            let Ok(msg) = message::parse(&raw) else {
                continue;
            };
            if !matches_branch(&msg, branch) {
                continue;
            }
            let code = msg.status().unwrap_or_default();
            if code < 200 {
                if provisional.len() < MAX_PROVISIONAL {
                    provisional.push(code);
                }
                continue;
            }
            return Ok(Exchange {
                response: Some(Received { msg, raw }),
                provisional,
                rtt_ms: start.elapsed().as_secs_f64() * 1000.0,
                sends: 1,
            });
        }
        match timeout_at(deadline, s.read(&mut chunk)).await {
            Err(_) => {
                return Ok(Exchange {
                    response: None,
                    provisional,
                    rtt_ms: start.elapsed().as_secs_f64() * 1000.0,
                    sends: 1,
                });
            }
            Ok(Ok(0)) => return Err("the server closed the connection".into()),
            Ok(Ok(n)) => {
                if rbuf.len() + n > MAX_MESSAGE * 2 {
                    return Err("server sent more data than a SIP message allows".into());
                }
                rbuf.extend_from_slice(&chunk[..n]);
            }
            Ok(Err(e)) => return Err(format!("receive failed: {}", io_hint(&e))),
        }
    }
}

/// Where to send: the parsed target with its effective port.
#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

/// A port typed in the target wins over the port field, which wins over the
/// transport default.
pub fn target(input: &str, port: Option<u16>, transport: Transport) -> Result<Target, String> {
    let (host, typed) = message::parse_target(input)?;
    Ok(Target {
        host,
        port: typed.or(port).unwrap_or(transport.default_port()),
    })
}

fn request_uri(user: Option<&str>, host: &str, port: Option<u16>, t: Transport) -> String {
    let u = user.map(|u| format!("{u}@")).unwrap_or_default();
    let p = port.map(|p| format!(":{p}")).unwrap_or_default();
    format!("sip:{u}{}{p}{}", host_text(host), t.uri_param())
}

/// An OPTIONS request from this connection.
fn options_spec(conn: &Conn, t: &Target) -> RequestSpec {
    let mut spec = RequestSpec::new(
        "OPTIONS",
        &request_uri(None, &t.host, Some(t.port), conn.transport),
        conn.transport,
        conn.local,
    );
    spec.from = format!("sip:net3po@{}", host_for_uri(conn.local.ip()));
    spec.to = request_uri(None, &t.host, None, Transport::Udp);
    spec.contact = Some(format!(
        "sip:net3po@{}{}",
        sent_by(conn.local),
        conn.transport.uri_param()
    ));
    spec.extra.push(("Accept".into(), "application/sdp".into()));
    spec
}

// ---------------------------------------------------------------- ping

/// OPTIONS ping settings from the panel.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PingOptions {
    pub target: String,
    pub transport: Transport,
    pub port: Option<u16>,
    pub count: u32,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub ignore_tls_errors: bool,
}

/// One ping attempt.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TryResult {
    pub seq: u32,
    pub status: Option<u16>,
    pub reason: String,
    pub rtt_ms: Option<f64>,
    pub sends: u32,
    pub provisional: Vec<u16>,
    pub error: Option<String>,
}

/// Summary over all tries.
#[derive(Debug, Clone, Serialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PingStats {
    pub sent: u32,
    pub answered: u32,
    pub loss_pct: f64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    /// Mean absolute difference between consecutive RTTs.
    pub jitter_ms: Option<f64>,
}

/// min/avg/max/jitter and loss over the tries.
pub fn stats(tries: &[TryResult]) -> PingStats {
    let rtts: Vec<f64> = tries
        .iter()
        .filter(|t| t.status.is_some())
        .filter_map(|t| t.rtt_ms)
        .collect();
    let sent = tries.len() as u32;
    let answered = rtts.len() as u32;
    let mut s = PingStats {
        sent,
        answered,
        loss_pct: if sent == 0 {
            0.0
        } else {
            100.0 * f64::from(sent - answered) / f64::from(sent)
        },
        ..Default::default()
    };
    if !rtts.is_empty() {
        s.min_ms = rtts.iter().copied().reduce(f64::min);
        s.max_ms = rtts.iter().copied().reduce(f64::max);
        s.avg_ms = Some(rtts.iter().sum::<f64>() / rtts.len() as f64);
    }
    if rtts.len() > 1 {
        let d: f64 = rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        s.jitter_ms = Some(d / (rtts.len() - 1) as f64);
    }
    s
}

/// Everything the ping tab shows.
#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PingReport {
    pub host: String,
    pub address: String,
    pub local: String,
    pub tls: Option<TlsInfo>,
    pub tries: Vec<TryResult>,
    pub stats: PingStats,
    pub server: Option<String>,
    pub user_agent: Option<String>,
    pub allow: Vec<String>,
    pub supported: Vec<String>,
    pub accept: Vec<String>,
    pub raw_request: String,
    pub raw_response: String,
    pub error: Option<String>,
    pub cancelled: bool,
}

fn fill_server_info(report: &mut PingReport, msg: &SipMessage) {
    report.server = msg.header("server").map(str::to_string);
    report.user_agent = msg.header("user-agent").map(str::to_string);
    report.allow = msg.header_values("allow");
    report.supported = msg.header_values("supported");
    report.accept = msg.header_values("accept");
}

/// Run an OPTIONS ping. `on_try` sees each attempt as it completes; `stop`
/// set to true ends the run early.
pub async fn ping(
    opts: &PingOptions,
    mut stop: watch::Receiver<bool>,
    mut on_try: impl FnMut(&TryResult),
) -> Result<PingReport, String> {
    let t = target(&opts.target, opts.port, opts.transport)?;
    let count = opts.count.clamp(1, MAX_COUNT);
    let interval = Duration::from_millis(opts.interval_ms.clamp(MIN_INTERVAL_MS, MAX_INTERVAL_MS));
    let limit = clamp_timeout(opts.timeout_ms);
    let remote = resolve(&t.host, t.port).await?;
    let mut report = PingReport {
        host: t.host.clone(),
        address: remote.to_string(),
        ..Default::default()
    };

    let mut conn: Option<Conn> = None;
    let mut cseq = 0u32;
    let (call_id, from_tag) = (format!("{}@net3po", random_hex(12)), random_hex(6));
    for seq in 1..=count {
        if *stop.borrow() {
            report.cancelled = true;
            break;
        }
        if conn.is_none() {
            match Conn::open(opts.transport, &t.host, remote, !opts.ignore_tls_errors).await {
                Ok(c) => {
                    report.local = c.local.to_string();
                    if c.tls.is_some() {
                        report.tls = c.tls.clone();
                    }
                    conn = Some(c);
                }
                Err(e) => {
                    if e.tls.is_some() {
                        report.tls = e.tls.map(|b| *b);
                    }
                    if report.tries.is_empty() {
                        report.error = Some(e.message);
                        return Ok(report);
                    }
                    let r = TryResult {
                        seq,
                        status: None,
                        reason: String::new(),
                        rtt_ms: None,
                        sends: 0,
                        provisional: Vec::new(),
                        error: Some(e.message),
                    };
                    on_try(&r);
                    report.tries.push(r);
                    if wait_or_stop(&mut stop, interval, seq < count).await {
                        report.cancelled = true;
                        break;
                    }
                    continue;
                }
            }
        }
        let Some(c) = conn.as_mut() else {
            continue;
        };
        cseq += 1;
        let mut spec = options_spec(c, &t);
        spec.call_id = call_id.clone();
        spec.from_tag = from_tag.clone();
        spec.cseq = cseq;
        let text = spec.build();
        if report.raw_request.is_empty() || seq == 1 {
            report.raw_request = display_escape(text.as_bytes());
        }
        let res = tokio::select! {
            r = c.transact(text.as_bytes(), &spec.branch, limit) => Some(r),
            _ = stop.wait_for(|s| *s) => None,
        };
        let Some(res) = res else {
            report.cancelled = true;
            break;
        };
        let r = match res {
            Ok(ex) => {
                let (status, reason) = match &ex.response {
                    Some(rcv) => {
                        report.raw_response = display_escape(&rcv.raw);
                        fill_server_info(&mut report, &rcv.msg);
                        (rcv.msg.status(), rcv.msg.reason().to_string())
                    }
                    None => (None, String::new()),
                };
                TryResult {
                    seq,
                    status,
                    reason,
                    rtt_ms: status.map(|_| ex.rtt_ms),
                    sends: ex.sends,
                    provisional: ex.provisional,
                    error: status
                        .is_none()
                        .then(|| format!("no response within {} ms", limit.as_millis())),
                }
            }
            Err(e) => {
                // A broken stream is reopened on the next try.
                if opts.transport != Transport::Udp
                    && let Some(old) = conn.take()
                {
                    old.close().await;
                }
                TryResult {
                    seq,
                    status: None,
                    reason: String::new(),
                    rtt_ms: None,
                    sends: 1,
                    provisional: Vec::new(),
                    error: Some(e),
                }
            }
        };
        on_try(&r);
        report.tries.push(r);
        if wait_or_stop(&mut stop, interval, seq < count).await {
            report.cancelled = true;
            break;
        }
    }
    if let Some(c) = conn {
        c.close().await;
    }
    report.stats = stats(&report.tries);
    Ok(report)
}

/// Sleep for the interval unless stopped. True when stopped.
async fn wait_or_stop(stop: &mut watch::Receiver<bool>, interval: Duration, more: bool) -> bool {
    if !more {
        return *stop.borrow();
    }
    tokio::select! {
        _ = tokio::time::sleep(interval) => false,
        _ = stop.wait_for(|s| *s) => true,
    }
}

// ---------------------------------------------------------------- register

/// REGISTER settings from the panel. The password is never logged: Debug
/// leaves it out.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterOptions {
    pub registrar: String,
    pub transport: Transport,
    pub port: Option<u16>,
    pub user: String,
    pub domain: String,
    pub auth_user: String,
    pub password: String,
    pub expires: u32,
    pub unregister: bool,
    pub timeout_ms: u64,
    pub ignore_tls_errors: bool,
}

impl fmt::Debug for RegisterOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisterOptions")
            .field("registrar", &self.registrar)
            .field("transport", &self.transport)
            .field("user", &self.user)
            .field("domain", &self.domain)
            .field("auth_user", &self.auth_user)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// One request/response pair of the REGISTER flow.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterStep {
    pub label: String,
    pub request: String,
    pub response: String,
    pub status: Option<u16>,
    pub reason: String,
    pub rtt_ms: Option<f64>,
    pub sends: u32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RegisterReport {
    pub address: String,
    pub local: String,
    pub tls: Option<TlsInfo>,
    pub steps: Vec<RegisterStep>,
    pub challenges: Vec<Challenge>,
    pub digest: Option<DigestInfo>,
    pub success: bool,
    pub diagnosis: String,
    /// Contact bindings the registrar returned in the 200.
    pub contacts: Vec<String>,
    pub granted_expires: Option<String>,
    pub unregistered: Option<bool>,
}

/// Explain a final REGISTER status. `authenticated` is true when the request
/// carried credentials.
pub fn diagnose(status: Option<u16>, authenticated: bool) -> (bool, String) {
    let s = match status {
        None => {
            return (
                false,
                "no response: the registrar is down, the port or transport is wrong, or a firewall is dropping SIP".into(),
            );
        }
        Some(s) => s,
    };
    let msg = match (s, authenticated) {
        (200..=299, true) => "registered: credentials accepted".to_string(),
        (200..=299, false) => {
            "registered without a challenge: the registrar trusts this source (IP auth) or does not authenticate".to_string()
        }
        (401 | 407, true) => {
            "challenged again after sending credentials: wrong password, or wrong auth username or realm".to_string()
        }
        (401 | 407, false) => "challenged; enter a password to answer it".to_string(),
        (403, true) => {
            "403 after authentication: credentials rejected, account disabled, or the source IP is blocked by an ACL".to_string()
        }
        (403, false) => {
            "403 without a challenge: the source IP or user agent is refused (ACL, geo block or fail2ban)".to_string()
        }
        (404, _) => "404: unknown user or domain on this registrar (check the AOR user and domain)".to_string(),
        (423, _) => "423 Interval Too Brief: raise Expires to the Min-Expires value".to_string(),
        (480, _) | (503, _) => format!("{s}: the registrar is unavailable right now"),
        (300..=399, _) => format!("{s}: redirected; register to the server in the Contact header"),
        _ => format!("{s}: registration failed"),
    };
    ((200..=299).contains(&s), msg)
}

struct RegCtx<'a> {
    conn: Conn,
    opts: &'a RegisterOptions,
    call_id: String,
    from_tag: String,
    cseq: u32,
    limit: Duration,
}

impl RegCtx<'_> {
    fn uri(&self) -> String {
        format!(
            "sip:{}{}",
            host_text(self.opts.domain.trim()),
            self.conn.transport.uri_param()
        )
    }

    async fn send(
        &mut self,
        label: &str,
        expires: u32,
        auth: Option<&DigestInfo>,
    ) -> (RegisterStep, Option<SipMessage>) {
        self.cseq += 1;
        let domain = host_text(self.opts.domain.trim());
        let user = self.opts.user.trim();
        let mut spec = RequestSpec::new(
            "REGISTER",
            &self.uri(),
            self.conn.transport,
            self.conn.local,
        );
        spec.call_id = self.call_id.clone();
        spec.from_tag = self.from_tag.clone();
        spec.cseq = self.cseq;
        spec.from = format!("sip:{user}@{domain}");
        spec.to = spec.from.clone();
        spec.contact = Some(format!(
            "sip:{user}@{}{}",
            sent_by(self.conn.local),
            self.conn.transport.uri_param()
        ));
        spec.extra.push(("Expires".into(), expires.to_string()));
        spec.extra
            .push(("Allow".into(), "INVITE, ACK, CANCEL, BYE, OPTIONS".into()));
        if let Some(d) = auth {
            spec.extra
                .push((d.header_name.clone(), d.header_value.clone()));
        }
        let text = spec.build();
        let mut step = RegisterStep {
            label: label.to_string(),
            request: display_escape(text.as_bytes()),
            response: String::new(),
            status: None,
            reason: String::new(),
            rtt_ms: None,
            sends: 0,
            error: None,
        };
        match self
            .conn
            .transact(text.as_bytes(), &spec.branch, self.limit)
            .await
        {
            Ok(ex) => {
                step.sends = ex.sends;
                if let Some(r) = ex.response {
                    step.response = display_escape(&r.raw);
                    step.status = r.msg.status();
                    step.reason = r.msg.reason().to_string();
                    step.rtt_ms = Some(ex.rtt_ms);
                    return (step, Some(r.msg));
                }
                step.error = Some(format!("no response within {} ms", self.limit.as_millis()));
            }
            Err(e) => step.error = Some(e),
        }
        (step, None)
    }

    fn answer(
        &self,
        msg: &SipMessage,
        nc: u32,
        report: &mut RegisterReport,
    ) -> Result<DigestInfo, String> {
        let mut challenges = Vec::new();
        for h in ["WWW-Authenticate", "Proxy-Authenticate"] {
            for v in msg.header_all(h) {
                if let Some(c) = digest::parse_challenge(h, v) {
                    challenges.push(c);
                }
            }
        }
        report.challenges = challenges.clone();
        let ch = digest::pick(&challenges)
            .ok_or("the challenge has no Digest scheme with a supported algorithm")?;
        let auth_user = if self.opts.auth_user.trim().is_empty() {
            self.opts.user.trim()
        } else {
            self.opts.auth_user.trim()
        };
        let uri = self.uri();
        let cnonce = random_hex(8);
        digest::compute(
            ch,
            &DigestParams {
                username: auth_user,
                password: &self.opts.password,
                method: "REGISTER",
                uri: &uri,
                cnonce: &cnonce,
                nc,
            },
        )
    }
}

fn is_challenge(s: Option<u16>) -> bool {
    matches!(s, Some(401 | 407))
}

/// Run the REGISTER test: register, answer one challenge (two if the nonce
/// was stale), report, and optionally unregister.
pub async fn register(opts: &RegisterOptions) -> Result<RegisterReport, String> {
    if opts.user.trim().is_empty() || opts.domain.trim().is_empty() {
        return Err("enter the AOR user and domain".into());
    }
    if opts.user.trim().contains(['@', ':', ' ', '<', '>']) {
        return Err("the AOR user should be just the user part (no @domain)".into());
    }
    let t = target(&opts.registrar, opts.port, opts.transport)?;
    let remote = resolve(&t.host, t.port).await?;
    let mut report = RegisterReport {
        address: remote.to_string(),
        ..Default::default()
    };
    let conn = match Conn::open(opts.transport, &t.host, remote, !opts.ignore_tls_errors).await {
        Ok(c) => c,
        Err(e) => {
            report.tls = e.tls.map(|b| *b);
            report.diagnosis = e.message;
            return Ok(report);
        }
    };
    report.local = conn.local.to_string();
    report.tls = conn.tls.clone();
    let expires = opts.expires.min(86_400);
    let mut ctx = RegCtx {
        conn,
        opts,
        call_id: format!("{}@net3po", random_hex(12)),
        from_tag: random_hex(6),
        cseq: 0,
        limit: clamp_timeout(opts.timeout_ms),
    };

    let (step, mut resp) = ctx.send("REGISTER", expires, None).await;
    let mut status = step.status;
    report.steps.push(step);
    let mut authenticated = false;
    let mut rounds = 0;
    while is_challenge(status) && rounds < 2 {
        let Some(msg) = resp.as_ref() else {
            break;
        };
        // A second round only for a stale nonce; otherwise the answer stands.
        if rounds == 1 && !stale(msg) {
            break;
        }
        if opts.password.is_empty() {
            let _ = ctx.answer(msg, 1, &mut report);
            report.diagnosis = "challenged; enter a password to answer it".into();
            ctx.conn.close().await;
            return Ok(report);
        }
        let d = match ctx.answer(msg, 1, &mut report) {
            Ok(d) => d,
            Err(e) => {
                report.diagnosis = e;
                ctx.conn.close().await;
                return Ok(report);
            }
        };
        let (step, r) = ctx
            .send("REGISTER with credentials", expires, Some(&d))
            .await;
        status = step.status;
        report.steps.push(step);
        report.digest = Some(d);
        authenticated = true;
        resp = r;
        rounds += 1;
    }

    let (ok, why) = diagnose(status, authenticated);
    report.success = ok;
    report.diagnosis = why;
    if let Some(m) = resp.as_ref().filter(|_| ok) {
        report.contacts = m.header_values("contact");
        report.granted_expires = m.header("expires").map(str::to_string).or_else(|| {
            report.contacts.iter().find_map(|c| {
                c.split(';')
                    .find_map(|p| p.trim().strip_prefix("expires=").map(str::to_string))
            })
        });
    }
    if status == Some(423)
        && let Some(min) = resp.as_ref().and_then(|m| m.header("min-expires"))
    {
        report.diagnosis = format!("{} (Min-Expires: {min})", report.diagnosis);
    }

    if ok && opts.unregister && expires > 0 {
        let auth = if authenticated {
            last_challenge_answer(&ctx, &report, 2)
        } else {
            None
        };
        let (step, r) = ctx.send("Unregister (Expires: 0)", 0, auth.as_ref()).await;
        let mut st = step.status;
        report.steps.push(step);
        if is_challenge(st)
            && let Some(m) = r
        {
            let mut scratch = RegisterReport::default();
            if let Ok(d) = ctx.answer(&m, 1, &mut scratch) {
                let (step, _) = ctx.send("Unregister with credentials", 0, Some(&d)).await;
                st = step.status;
                report.steps.push(step);
            }
        }
        report.unregistered = Some(matches!(st, Some(200..=299)));
    }
    ctx.conn.close().await;
    Ok(report)
}

fn stale(msg: &SipMessage) -> bool {
    ["WWW-Authenticate", "Proxy-Authenticate"].iter().any(|h| {
        msg.header_all(h)
            .iter()
            .filter_map(|v| digest::parse_challenge(h, v))
            .any(|c| c.stale)
    })
}

/// Reuse the last challenge with the next nonce count, so an unregister can
/// go through without another round trip when the registrar allows it.
fn last_challenge_answer(ctx: &RegCtx<'_>, report: &RegisterReport, nc: u32) -> Option<DigestInfo> {
    let ch = digest::pick(&report.challenges)?;
    let auth_user = if ctx.opts.auth_user.trim().is_empty() {
        ctx.opts.user.trim()
    } else {
        ctx.opts.auth_user.trim()
    };
    let uri = ctx.uri();
    let cnonce = random_hex(8);
    digest::compute(
        ch,
        &DigestParams {
            username: auth_user,
            password: &ctx.opts.password,
            method: "REGISTER",
            uri: &uri,
            cnonce: &cnonce,
            nc,
        },
    )
    .ok()
}

// ---------------------------------------------------------------- ALG check

/// ALG / NAT check settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlgOptions {
    pub target: String,
    pub transport: Transport,
    pub port: Option<u16>,
    pub timeout_ms: u64,
    pub ignore_tls_errors: bool,
    /// Send an SDP body with the local address (for the reflector diff).
    pub sdp: bool,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AlgReport {
    pub address: String,
    pub local: String,
    pub tls: Option<TlsInfo>,
    pub status: Option<u16>,
    pub reason: String,
    pub rtt_ms: Option<f64>,
    pub via: Option<ViaCheck>,
    /// The target identified itself as a Net3PO reflector.
    pub reflector: bool,
    pub echo: Option<EchoDiff>,
    pub raw_request: String,
    pub raw_response: String,
    pub error: Option<String>,
}

/// SDP offer that carries the local address, so an ALG has something to
/// rewrite.
pub fn test_sdp(local: IpAddr) -> String {
    let (fam, ip) = match local {
        IpAddr::V4(v) => ("IP4", v.to_string()),
        IpAddr::V6(v) => ("IP6", v.to_string()),
    };
    format!(
        "v=0\r\no=net3po 1 1 IN {fam} {ip}\r\ns=Net3PO ALG test\r\nc=IN {fam} {ip}\r\nt=0 0\r\nm=audio 49170 RTP/AVP 0 8 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"
    )
}

/// Header a Net3PO reflector adds to its answers.
pub const REFLECTOR_HEADER: &str = "X-Net3PO-Reflector";

/// The Via in a response that carries our branch, else the top one.
pub fn echoed_via(msg: &SipMessage, branch: &str) -> Option<String> {
    let vias = msg.header_values("via");
    vias.iter()
        .find(|v| {
            alg::parse_via(v)
                .and_then(|p| p.param("branch").map(|b| b == branch))
                .unwrap_or(false)
        })
        .or(vias.first())
        .cloned()
}

/// Send one OPTIONS with a known Via (and optional SDP) and compare what
/// comes back.
pub async fn alg_check(opts: &AlgOptions) -> Result<AlgReport, String> {
    let t = target(&opts.target, opts.port, opts.transport)?;
    let remote = resolve(&t.host, t.port).await?;
    let mut report = AlgReport {
        address: remote.to_string(),
        ..Default::default()
    };
    let mut conn = match Conn::open(opts.transport, &t.host, remote, !opts.ignore_tls_errors).await
    {
        Ok(c) => c,
        Err(e) => {
            report.tls = e.tls.map(|b| *b);
            report.error = Some(e.message);
            return Ok(report);
        }
    };
    report.local = conn.local.to_string();
    report.tls = conn.tls.clone();
    let mut spec = options_spec(&conn, &t);
    if opts.sdp {
        spec.body = Some(("application/sdp".into(), test_sdp(conn.local.ip())));
    }
    let text = spec.build();
    report.raw_request = display_escape(text.as_bytes());
    let res = conn
        .transact(
            text.as_bytes(),
            &spec.branch,
            clamp_timeout(opts.timeout_ms),
        )
        .await;
    conn.close().await;
    let ex = match res {
        Ok(ex) => ex,
        Err(e) => {
            report.error = Some(e);
            return Ok(report);
        }
    };
    let Some(rcv) = ex.response else {
        report.error = Some("no response: nothing to compare".into());
        return Ok(report);
    };
    report.status = rcv.msg.status();
    report.reason = rcv.msg.reason().to_string();
    report.rtt_ms = Some(ex.rtt_ms);
    report.raw_response = display_escape(&rcv.raw);
    let echoed = echoed_via(&rcv.msg, &spec.branch);
    report.via = Some(alg::compare_via(&spec.via(), echoed.as_deref()));

    let ct = rcv
        .msg
        .header("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    report.reflector = rcv.msg.header(REFLECTOR_HEADER).is_some()
        || (ct.starts_with("message/sipfrag") && rcv.msg.body.starts_with(b"OPTIONS "));
    if report.reflector {
        let echoed_text = String::from_utf8_lossy(&rcv.msg.body).into_owned();
        report.echo = Some(alg::diff_echo(&text, &echoed_text));
    }
    Ok(report)
}
