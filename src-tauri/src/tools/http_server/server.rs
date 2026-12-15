//! The HTTP and HTTPS server runtime on hyper (HTTP/1.1) and tokio-rustls.
//! No Tauri types: `serve` takes bound listeners, a config and an event sink,
//! so the integration tests below drive it directly on 127.0.0.1.
//!
//! Limits on hostile clients: a connection cap, a header read timeout and
//! header buffer cap (hyper), a TLS handshake timeout, an idle timeout on
//! every socket (no bytes either way), bounded paths, upload size caps and a
//! bounded multipart parser. Access log entries are batched to the UI a few
//! times a second so a load test cannot flood it.

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use http_body_util::BodyExt;
use hyper::body::{Bytes, Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncSeekExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::time::Sleep;

use super::core::{self, Credentials, HttpError, ListEntry, MpEvent, Multipart, RangeSpec};

/// Time allowed to send the request line and headers.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(15);
/// A connection with no bytes moving either way for this long is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Time allowed for the TLS handshake.
pub const TLS_TIMEOUT: Duration = Duration::from_secs(10);
/// hyper read buffer cap, which bounds the request head.
const MAX_HEAD_BUF: usize = 64 * 1024;
/// Most request headers.
const MAX_HEADERS: usize = 100;
/// File read chunk.
const CHUNK: usize = 64 * 1024;
/// How often log batches go to the UI.
const FLUSH_EVERY: Duration = Duration::from_millis(300);
/// Log entries kept between flushes; the rest are counted as dropped.
const MAX_PENDING: usize = 1000;
/// Notices kept between flushes.
const MAX_NOTICES: usize = 100;
/// Longest path shown in the log.
const MAX_LOG_PATH: usize = 300;
/// Multipart framing allowance on top of the upload cap.
const FORM_OVERHEAD: u64 = 1024 * 1024;

/// Server settings.
pub struct Config {
    /// Canonical root folder.
    pub root: PathBuf,
    pub upload: bool,
    /// Largest upload in bytes.
    pub max_upload: u64,
    pub auth: Option<Credentials>,
    pub max_connections: usize,
    pub tls: Option<Arc<rustls::ServerConfig>>,
}

/// A bound listener and whether it speaks TLS.
pub struct Listener {
    pub listener: TcpListener,
    pub tls: bool,
}

/// One access log line.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub id: u64,
    /// Unix milliseconds when the request arrived.
    pub time_ms: i64,
    pub client: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    /// Bytes received for uploads, else bytes of response body sent.
    pub bytes: u64,
    pub duration_ms: u64,
    pub tls: bool,
    /// Basic auth user name, when auth is on (never the password).
    pub user: String,
    pub note: String,
}

/// A connection-level event (TLS failure, connection cap).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Notice {
    pub time_ms: i64,
    pub client: String,
    pub message: String,
}

/// Running totals.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Stats {
    pub requests: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub active: u64,
    pub refused: u64,
}

/// A listening port, for the UI.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ListenerInfo {
    pub port: u16,
    pub tls: bool,
}

/// Events streamed to the UI.
#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum HttpEvent {
    Started {
        bind: String,
        listeners: Vec<ListenerInfo>,
        root: String,
        upload: bool,
        auth: bool,
    },
    Batch {
        entries: Vec<LogEntry>,
        notices: Vec<Notice>,
        dropped: u64,
        stats: Stats,
    },
    Stopped,
}

type Sink = Box<dyn Fn(HttpEvent) + Send + Sync>;

#[derive(Default)]
struct Pending {
    entries: Vec<LogEntry>,
    notices: Vec<Notice>,
    dropped: u64,
}

struct Shared {
    cfg: Config,
    sink: Sink,
    pending: Mutex<Pending>,
    last_stats: Mutex<Stats>,
    requests: AtomicU64,
    bytes_out: AtomicU64,
    bytes_in: AtomicU64,
    active: AtomicU64,
    refused: AtomicU64,
    next_id: AtomicU64,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl Shared {
    fn stats(&self) -> Stats {
        Stats {
            requests: self.requests.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
        }
    }

    fn log(&self, e: LogEntry) {
        let mut p = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        if p.entries.len() < MAX_PENDING {
            p.entries.push(e);
        } else {
            p.dropped += 1;
        }
    }

    fn notice(&self, client: SocketAddr, message: String) {
        let mut p = self.pending.lock().unwrap_or_else(|p| p.into_inner());
        if p.notices.len() < MAX_NOTICES {
            p.notices.push(Notice {
                time_ms: now_ms(),
                client: client.to_string(),
                message,
            });
        } else {
            p.dropped += 1;
        }
    }

    /// Send pending entries and current totals, if anything changed.
    fn flush(&self) {
        let (entries, notices, dropped) = {
            let mut p = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            (
                std::mem::take(&mut p.entries),
                std::mem::take(&mut p.notices),
                std::mem::take(&mut p.dropped),
            )
        };
        let stats = self.stats();
        {
            let mut last = self.last_stats.lock().unwrap_or_else(|p| p.into_inner());
            if entries.is_empty() && notices.is_empty() && dropped == 0 && *last == stats {
                return;
            }
            *last = stats;
        }
        (self.sink)(HttpEvent::Batch {
            entries,
            notices,
            dropped,
            stats,
        });
    }
}

/// Serve on every listener until `shutdown` turns true (or its sender is
/// dropped). Returns after a final log flush.
pub async fn serve<F>(
    listeners: Vec<Listener>,
    cfg: Config,
    mut shutdown: watch::Receiver<bool>,
    sink: F,
) where
    F: Fn(HttpEvent) + Send + Sync + 'static,
{
    let sem = Arc::new(Semaphore::new(cfg.max_connections.max(1)));
    let shared = Arc::new(Shared {
        cfg,
        sink: Box::new(sink),
        pending: Mutex::new(Pending::default()),
        last_stats: Mutex::new(Stats::default()),
        requests: AtomicU64::new(0),
        bytes_out: AtomicU64::new(0),
        bytes_in: AtomicU64::new(0),
        active: AtomicU64::new(0),
        refused: AtomicU64::new(0),
        next_id: AtomicU64::new(1),
    });
    let mut accepts = tokio::task::JoinSet::new();
    for l in listeners {
        accepts.spawn(accept_loop(
            l,
            shared.clone(),
            sem.clone(),
            shutdown.clone(),
        ));
    }
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    loop {
        tokio::select! {
            _ = tick.tick() => shared.flush(),
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
    accepts.abort_all();
    // Connection tasks watch the same signal; let them log their last lines.
    tokio::time::sleep(Duration::from_millis(100)).await;
    shared.flush();
}

/// Decrements the active connection count when a connection ends.
struct ActiveGuard(Arc<Shared>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn accept_loop(
    l: Listener,
    shared: Arc<Shared>,
    sem: Arc<Semaphore>,
    shutdown: watch::Receiver<bool>,
) {
    let tls = if l.tls { shared.cfg.tls.clone() } else { None };
    if l.tls && tls.is_none() {
        return;
    }
    loop {
        let (stream, peer) = match l.listener.accept().await {
            Ok(x) => x,
            Err(_) => {
                // Out of file descriptors and similar: back off briefly.
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            shared.refused.fetch_add(1, Ordering::Relaxed);
            shared.notice(
                peer,
                format!(
                    "refused: connection limit ({}) reached",
                    shared.cfg.max_connections
                ),
            );
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let shared = shared.clone();
        let tls = tls.clone();
        let mut stop = shutdown.clone();
        tokio::spawn(async move {
            let _permit = permit;
            shared.active.fetch_add(1, Ordering::Relaxed);
            let _guard = ActiveGuard(shared.clone());
            tokio::select! {
                _ = connection(stream, peer, tls, shared.clone()) => {}
                _ = stop.changed() => {}
            }
        });
    }
}

async fn connection(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    tls: Option<Arc<rustls::ServerConfig>>,
    shared: Arc<Shared>,
) {
    let io = IdleIo::new(stream, IDLE_TIMEOUT);
    match tls {
        Some(cfg) => {
            let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
            match tokio::time::timeout(TLS_TIMEOUT, acceptor.accept(io)).await {
                Ok(Ok(s)) => serve_http(s, peer, true, shared).await,
                Ok(Err(e)) => shared.notice(peer, format!("TLS handshake failed: {e}")),
                Err(_) => shared.notice(peer, "TLS handshake timed out".into()),
            }
        }
        None => serve_http(io, peer, false, shared).await,
    }
}

async fn serve_http<I>(io: I, peer: SocketAddr, tls: bool, shared: Arc<Shared>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req| {
        let shared = shared.clone();
        async move { Ok::<_, Infallible>(handle(req, peer, tls, shared).await) }
    });
    let mut b = http1::Builder::new();
    b.timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(MAX_HEAD_BUF)
        .max_headers(MAX_HEADERS)
        .keep_alive(true);
    let _ = b.serve_connection(TokioIo::new(io), svc).await;
}

// ---------------------------------------------------------------------------
// Idle timeout wrapper
// ---------------------------------------------------------------------------

/// Wraps a socket and fails reads and writes once no bytes have moved for
/// `timeout`. Covers slow clients on headers, bodies and downloads alike.
struct IdleIo<T> {
    inner: T,
    timeout: Duration,
    sleep: Pin<Box<Sleep>>,
}

impl<T> IdleIo<T> {
    fn new(inner: T, timeout: Duration) -> Self {
        IdleIo {
            inner,
            timeout,
            sleep: Box::pin(tokio::time::sleep(timeout)),
        }
    }

    fn touch(&mut self) {
        let at = tokio::time::Instant::now() + self.timeout;
        self.sleep.as_mut().reset(at);
    }

    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        self.sleep.as_mut().poll(cx).is_ready()
    }
}

fn idle_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "idle timeout")
}

impl<T: AsyncRead + Unpin> AsyncRead for IdleIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(r) => {
                this.touch();
                Poll::Ready(r)
            }
            Poll::Pending if this.expired(cx) => Poll::Ready(Err(idle_error())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for IdleIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(r) => {
                this.touch();
                Poll::Ready(r)
            }
            Poll::Pending if this.expired(cx) => Poll::Ready(Err(idle_error())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(r) => {
                this.touch();
                Poll::Ready(r)
            }
            Poll::Pending if this.expired(cx) => Poll::Ready(Err(idle_error())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Response body with access logging
// ---------------------------------------------------------------------------

/// A log line waiting for its response body to finish (or be dropped).
struct PendingLog {
    shared: Arc<Shared>,
    entry: LogEntry,
    start: Instant,
    bytes_in: Option<u64>,
    expected: u64,
}

impl PendingLog {
    fn finish(mut self, sent: u64) {
        self.shared.bytes_out.fetch_add(sent, Ordering::Relaxed);
        if let Some(n) = self.bytes_in {
            self.shared.bytes_in.fetch_add(n, Ordering::Relaxed);
        }
        self.entry.bytes = self.bytes_in.unwrap_or(sent);
        if sent < self.expected {
            let note = format!("incomplete: client stopped after {sent} bytes");
            self.entry.note = if self.entry.note.is_empty() {
                note
            } else {
                format!("{}; {note}", self.entry.note)
            };
        }
        self.entry.duration_ms = self.start.elapsed().as_millis() as u64;
        self.shared.log(self.entry);
    }
}

enum Kind {
    Empty,
    Bytes(Option<Bytes>),
    File {
        file: tokio::fs::File,
        remaining: u64,
    },
}

/// Response body: empty, in-memory bytes, or a file region streamed in
/// chunks. Logs the request when it ends.
pub struct Body {
    kind: Kind,
    sent: u64,
    log: Option<PendingLog>,
}

impl Body {
    fn empty() -> Self {
        Body {
            kind: Kind::Empty,
            sent: 0,
            log: None,
        }
    }

    fn bytes(b: impl Into<Bytes>) -> Self {
        Body {
            kind: Kind::Bytes(Some(b.into())),
            sent: 0,
            log: None,
        }
    }

    fn file(file: tokio::fs::File, len: u64) -> Self {
        Body {
            kind: Kind::File {
                file,
                remaining: len,
            },
            sent: 0,
            log: None,
        }
    }

    fn len(&self) -> u64 {
        match &self.kind {
            Kind::Empty => 0,
            Kind::Bytes(b) => b.as_ref().map_or(0, |b| b.len() as u64),
            Kind::File { remaining, .. } => *remaining,
        }
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        if let Some(log) = self.log.take() {
            log.finish(self.sent);
        }
    }
}

impl hyper::body::Body for Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = &mut *self;
        match &mut this.kind {
            Kind::Empty => Poll::Ready(None),
            Kind::Bytes(b) => match b.take() {
                Some(b) => {
                    this.sent += b.len() as u64;
                    Poll::Ready(Some(Ok(Frame::data(b))))
                }
                None => Poll::Ready(None),
            },
            Kind::File { file, remaining } => {
                if *remaining == 0 {
                    return Poll::Ready(None);
                }
                let want = (*remaining).min(CHUNK as u64) as usize;
                let mut buf = vec![0u8; want];
                let mut rb = ReadBuf::new(&mut buf);
                match Pin::new(file).poll_read(cx, &mut rb) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Some(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "file shrank while being sent",
                            ))));
                        }
                        buf.truncate(n);
                        *remaining -= n as u64;
                        this.sent += n as u64;
                        Poll::Ready(Some(Ok(Frame::data(Bytes::from(buf)))))
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.kind {
            Kind::Empty => true,
            Kind::Bytes(b) => b.is_none(),
            Kind::File { remaining, .. } => *remaining == 0,
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.len())
    }
}

// ---------------------------------------------------------------------------
// Request handling
// ---------------------------------------------------------------------------

/// A response plus what the log line should say about it.
struct Outcome {
    resp: Response<Body>,
    note: String,
    bytes_in: Option<u64>,
}

impl Outcome {
    fn new(resp: Response<Body>, note: impl Into<String>) -> Self {
        Outcome {
            resp,
            note: note.into(),
            bytes_in: None,
        }
    }
}

fn base(status: StatusCode, body: Body) -> Response<Body> {
    let len = body.len();
    let mut r = Response::new(body);
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(header::SERVER, HeaderValue::from_static("Net3PO"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    r
}

/// A short plain text response.
fn text(status: StatusCode, msg: &str) -> Response<Body> {
    let mut r = base(status, Body::bytes(format!("{msg}\n")));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

fn status_of(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

fn err(e: HttpError) -> Outcome {
    let msg = e.to_string();
    Outcome::new(text(status_of(e.status()), &msg), msg)
}

fn header_str(req: &Request<Incoming>, name: header::HeaderName) -> Option<&str> {
    req.headers().get(name).and_then(|v| v.to_str().ok())
}

fn content_length(req: &Request<Incoming>) -> Option<u64> {
    header_str(req, header::CONTENT_LENGTH).and_then(|v| v.trim().parse().ok())
}

/// The decoded path for the log: printable, bounded.
fn log_path(raw: &str) -> String {
    let decoded = core::percent_decode(raw)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|_| raw.to_string());
    let mut s: String = decoded
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(MAX_LOG_PATH)
        .collect();
    if decoded.chars().count() > MAX_LOG_PATH {
        s.push_str("...");
    }
    s
}

async fn handle(
    req: Request<Incoming>,
    peer: SocketAddr,
    tls: bool,
    shared: Arc<Shared>,
) -> Response<Body> {
    let start = Instant::now();
    shared.requests.fetch_add(1, Ordering::Relaxed);
    let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
    let method = req.method().as_str().chars().take(16).collect::<String>();
    let path = log_path(req.uri().path());
    let user = if shared.cfg.auth.is_some() {
        core::basic_user(header_str(&req, header::AUTHORIZATION))
    } else {
        String::new()
    };
    let time_ms = now_ms();

    let out = route(req, &shared, id).await;
    let Outcome {
        mut resp,
        note,
        bytes_in,
    } = out;
    let expected = resp.body().len();
    resp.body_mut().log = Some(PendingLog {
        shared: shared.clone(),
        entry: LogEntry {
            id,
            time_ms,
            client: peer.to_string(),
            method,
            path,
            status: resp.status().as_u16(),
            bytes: 0,
            duration_ms: 0,
            tls,
            user,
            note,
        },
        start,
        bytes_in,
        expected,
    });
    resp
}

async fn route(req: Request<Incoming>, s: &Shared, id: u64) -> Outcome {
    if let Some(creds) = &s.cfg.auth {
        let given = header_str(&req, header::AUTHORIZATION);
        if !creds.check(given) {
            let mut r = text(StatusCode::UNAUTHORIZED, "authentication required");
            r.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"Net3PO\", charset=\"UTF-8\""),
            );
            let note = if given.is_some() {
                "wrong credentials"
            } else {
                "no credentials"
            };
            return Outcome::new(r, note);
        }
    }
    let segs = match core::decode_path(req.uri().path()) {
        Ok(v) => v,
        Err(e) => return err(e),
    };
    let allow = if s.cfg.upload {
        "GET, HEAD, PUT, POST, OPTIONS"
    } else {
        "GET, HEAD, OPTIONS"
    };
    match *req.method() {
        Method::GET | Method::HEAD => get(req, s, segs).await,
        Method::PUT => put(req, s, segs, id).await,
        Method::POST => post(req, s, segs, id).await,
        Method::OPTIONS => {
            let mut r = base(StatusCode::NO_CONTENT, Body::empty());
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static(allow));
            Outcome::new(r, "")
        }
        _ => {
            let mut r = text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static(allow));
            Outcome::new(r, "method not allowed")
        }
    }
}

/// RFC 9110 HTTP date.
fn http_date(t: SystemTime) -> Option<String> {
    let ts = jiff::Timestamp::try_from(t).ok()?;
    Some(ts.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string())
}

/// Local time for the listing.
fn listing_time(t: SystemTime) -> String {
    jiff::Timestamp::try_from(t)
        .map(|ts| {
            ts.to_zoned(jiff::tz::TimeZone::system())
                .strftime("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

async fn get(req: Request<Incoming>, s: &Shared, segs: Vec<String>) -> Outcome {
    let head = req.method() == Method::HEAD;
    let path = match core::resolve_existing(&s.cfg.root, &segs) {
        Ok(p) => p,
        Err(e) => return err(e),
    };
    let Ok(meta) = tokio::fs::metadata(&path).await else {
        return err(HttpError::NotFound);
    };
    if meta.is_dir() {
        if !req.uri().path().ends_with('/') {
            // Built from the decoded segments, so the target is always a
            // local path (never `//host`).
            let loc = core::url_path(&segs, true);
            let mut r = text(StatusCode::MOVED_PERMANENTLY, "moved");
            if let Ok(v) = HeaderValue::from_str(&loc) {
                r.headers_mut().insert(header::LOCATION, v);
            }
            return Outcome::new(r, "");
        }
        let mut idx = segs.clone();
        idx.push("index.html".into());
        if let Ok(p) = core::resolve_existing(&s.cfg.root, &idx)
            && let Ok(m) = tokio::fs::metadata(&p).await
            && m.is_file()
        {
            return send_file(&req, &p, &m, head).await;
        }
        return listing(&path, &segs, s.cfg.upload, head).await;
    }
    if !meta.is_file() {
        return Outcome::new(
            text(StatusCode::FORBIDDEN, "not a regular file"),
            "not a regular file",
        );
    }
    send_file(&req, &path, &meta, head).await
}

async fn listing(dir: &Path, segs: &[String], upload: bool, head: bool) -> Outcome {
    let dir = dir.to_path_buf();
    let read = tokio::task::spawn_blocking(move || -> io::Result<(Vec<ListEntry>, bool)> {
        let mut out = Vec::new();
        let mut truncated = false;
        for e in std::fs::read_dir(&dir)? {
            let Ok(e) = e else { continue };
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with(core::TEMP_PREFIX) {
                continue;
            }
            if out.len() >= core::MAX_LISTING {
                truncated = true;
                break;
            }
            let meta = std::fs::metadata(e.path()).or_else(|_| e.metadata());
            let (is_dir, size, modified) = match meta {
                Ok(m) => (
                    m.is_dir(),
                    m.len(),
                    m.modified().map(listing_time).unwrap_or_default(),
                ),
                Err(_) => (false, 0, String::new()),
            };
            out.push(ListEntry {
                name,
                is_dir,
                size,
                modified,
            });
        }
        core::sort_entries(&mut out);
        Ok((out, truncated))
    })
    .await;
    let Ok(Ok((entries, truncated))) = read else {
        return Outcome::new(
            text(StatusCode::FORBIDDEN, "cannot read the folder"),
            "cannot read the folder",
        );
    };
    let html = core::listing_html(segs, &entries, upload, truncated);
    let len = html.len() as u64;
    let mut r = base(
        StatusCode::OK,
        if head {
            Body::empty()
        } else {
            Body::bytes(html)
        },
    );
    let h = r.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
        ),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Outcome::new(r, "listing")
}

async fn send_file(
    req: &Request<Incoming>,
    path: &Path,
    meta: &std::fs::Metadata,
    head: bool,
) -> Outcome {
    let len = meta.len();
    let last_modified = meta.modified().ok().and_then(http_date);
    let mut range = header_str(req, header::RANGE)
        .map(|h| core::parse_range(h, len))
        .unwrap_or(RangeSpec::Full);
    // If-Range: only honor the range when the validator still matches.
    if let Some(ir) = header_str(req, header::IF_RANGE)
        && last_modified.as_deref() != Some(ir.trim())
    {
        range = RangeSpec::Full;
    }
    let (status, start, count, note) = match range {
        RangeSpec::Full => (StatusCode::OK, 0, len, String::new()),
        RangeSpec::Partial { start, end } => (
            StatusCode::PARTIAL_CONTENT,
            start,
            end - start + 1,
            format!("range {start}-{end}"),
        ),
        RangeSpec::Unsatisfiable => {
            let mut r = text(StatusCode::RANGE_NOT_SATISFIABLE, "range not satisfiable");
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{len}")) {
                r.headers_mut().insert(header::CONTENT_RANGE, v);
            }
            return Outcome::new(r, "range not satisfiable");
        }
    };
    let body = if head {
        Body::empty()
    } else {
        let mut f = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(_) => {
                return Outcome::new(
                    text(StatusCode::FORBIDDEN, "cannot open the file"),
                    "cannot open the file",
                );
            }
        };
        if start > 0 && f.seek(io::SeekFrom::Start(start)).await.is_err() {
            return Outcome::new(
                text(StatusCode::INTERNAL_SERVER_ERROR, "cannot read the file"),
                "seek failed",
            );
        }
        Body::file(f, count)
    };
    let mut r = base(status, body);
    let h = r.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(count));
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(core::mime_for(path)),
    );
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Some(lm) = last_modified.and_then(|v| HeaderValue::from_str(&v).ok()) {
        h.insert(header::LAST_MODIFIED, lm);
    }
    if status == StatusCode::PARTIAL_CONTENT
        && let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{}/{len}", start + count - 1))
    {
        h.insert(header::CONTENT_RANGE, v);
    }
    Outcome::new(r, note)
}

fn uploads_off() -> Outcome {
    Outcome::new(
        text(StatusCode::FORBIDDEN, "uploads are off on this server"),
        "uploads are off",
    )
}

fn too_large(max: u64) -> Outcome {
    let msg = format!("upload larger than the {max} byte limit");
    Outcome::new(text(StatusCode::PAYLOAD_TOO_LARGE, &msg), msg)
}

/// An upload being received into a temporary file.
struct Upload {
    tmp: PathBuf,
    target: PathBuf,
    file: tokio::fs::File,
}

impl Upload {
    async fn create(target: PathBuf, id: u64) -> Result<Self, Box<Outcome>> {
        let tmp = core::upload_temp_path(&target, id);
        // create_new never follows a link; the final rename replaces the
        // directory entry, so a link planted at the target is not followed.
        match tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .await
        {
            Ok(file) => Ok(Upload { tmp, target, file }),
            Err(e) => Err(Box::new(Outcome::new(
                text(StatusCode::FORBIDDEN, "cannot create the file"),
                format!("cannot create the file: {e}"),
            ))),
        }
    }

    async fn abort(self) {
        drop(self.file);
        let _ = tokio::fs::remove_file(&self.tmp).await;
    }

    async fn commit(mut self) -> Result<(), String> {
        if let Err(e) = self.file.flush().await {
            self.abort().await;
            return Err(format!("write failed: {e}"));
        }
        drop(self.file);
        if let Err(e) = tokio::fs::rename(&self.tmp, &self.target).await {
            let _ = tokio::fs::remove_file(&self.tmp).await;
            return Err(format!("cannot move the upload into place: {e}"));
        }
        Ok(())
    }
}

async fn put(req: Request<Incoming>, s: &Shared, segs: Vec<String>, id: u64) -> Outcome {
    if !s.cfg.upload {
        return uploads_off();
    }
    let max = s.cfg.max_upload;
    let target = match core::resolve_upload(&s.cfg.root, &segs) {
        Ok(t) => t,
        Err(e) => return err(e),
    };
    if content_length(&req).is_some_and(|n| n > max) {
        return too_large(max);
    }
    let existed = tokio::fs::symlink_metadata(&target).await.is_ok();
    let mut up = match Upload::create(target, id).await {
        Ok(u) => u,
        Err(o) => return *o,
    };
    let mut body = req.into_body();
    let mut n: u64 = 0;
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(f) => f,
            Err(e) => {
                up.abort().await;
                let mut o = Outcome::new(
                    text(StatusCode::BAD_REQUEST, "upload interrupted"),
                    format!("upload interrupted: {e}"),
                );
                o.bytes_in = Some(n);
                return o;
            }
        };
        let Ok(data) = frame.into_data() else {
            continue;
        };
        n += data.len() as u64;
        if n > max {
            up.abort().await;
            let mut o = too_large(max);
            o.bytes_in = Some(n);
            return o;
        }
        if let Err(e) = up.file.write_all(&data).await {
            up.abort().await;
            let mut o = Outcome::new(
                text(StatusCode::INTERNAL_SERVER_ERROR, "write failed"),
                format!("write failed: {e}"),
            );
            o.bytes_in = Some(n);
            return o;
        }
    }
    if let Err(e) = up.commit().await {
        let mut o = Outcome::new(text(StatusCode::INTERNAL_SERVER_ERROR, &e), e);
        o.bytes_in = Some(n);
        return o;
    }
    let (status, word) = if existed {
        (StatusCode::OK, "replaced")
    } else {
        (StatusCode::CREATED, "created")
    };
    let mut o = Outcome::new(
        text(status, &format!("{word} /{} ({n} bytes)", segs.join("/"))),
        word,
    );
    o.bytes_in = Some(n);
    o
}

async fn post(req: Request<Incoming>, s: &Shared, segs: Vec<String>, id: u64) -> Outcome {
    if !s.cfg.upload {
        return uploads_off();
    }
    let max = s.cfg.max_upload;
    let dir = match core::resolve_existing(&s.cfg.root, &segs) {
        Ok(p) if p.is_dir() => p,
        Ok(_) => {
            return Outcome::new(
                text(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "POST uploads go to a folder URL",
                ),
                "POST to a file",
            );
        }
        Err(e) => return err(e),
    };
    let Some(boundary) = header_str(&req, header::CONTENT_TYPE).and_then(core::multipart_boundary)
    else {
        return Outcome::new(
            text(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected multipart/form-data; use PUT for raw uploads",
            ),
            "not multipart",
        );
    };
    if content_length(&req).is_some_and(|n| n > max.saturating_add(FORM_OVERHEAD)) {
        return too_large(max);
    }

    let mut mp = Multipart::new(&boundary);
    let mut body = req.into_body();
    let mut raw: u64 = 0;
    let mut file_bytes: u64 = 0;
    let mut current: Option<Upload> = None;
    let mut saved: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut seq = 0u64;

    let fail = |status: StatusCode, msg: String, raw: u64| {
        let mut o = Outcome::new(text(status, &msg), msg);
        o.bytes_in = Some(raw);
        o
    };

    while let Some(frame) = body.frame().await {
        let data = match frame {
            Ok(f) => match f.into_data() {
                Ok(d) => d,
                Err(_) => continue,
            },
            Err(e) => {
                if let Some(c) = current.take() {
                    c.abort().await;
                }
                return fail(
                    StatusCode::BAD_REQUEST,
                    format!("upload interrupted: {e}"),
                    raw,
                );
            }
        };
        raw += data.len() as u64;
        if raw > max.saturating_add(FORM_OVERHEAD) {
            if let Some(c) = current.take() {
                c.abort().await;
            }
            let mut o = too_large(max);
            o.bytes_in = Some(raw);
            return o;
        }
        let events = match mp.feed(&data) {
            Ok(ev) => ev,
            Err(e) => {
                if let Some(c) = current.take() {
                    c.abort().await;
                }
                return fail(StatusCode::BAD_REQUEST, e.to_string(), raw);
            }
        };
        for ev in events {
            match ev {
                MpEvent::Start { filename } => {
                    if let Some(c) = current.take() {
                        c.abort().await;
                    }
                    let Some(raw_name) = filename else { continue };
                    if raw_name.is_empty() {
                        // A form submitted with no file chosen.
                        continue;
                    }
                    let Some(name) = core::safe_upload_name(&raw_name) else {
                        skipped.push(raw_name.chars().take(80).collect());
                        continue;
                    };
                    let target = dir.join(&name);
                    if target.is_dir() {
                        skipped.push(name);
                        continue;
                    }
                    seq += 1;
                    match Upload::create(target, id * 1000 + seq).await {
                        Ok(u) => current = Some(u),
                        Err(o) => return *o,
                    }
                }
                MpEvent::Data(d) => {
                    if let Some(c) = current.as_mut() {
                        file_bytes += d.len() as u64;
                        if file_bytes > max {
                            if let Some(c) = current.take() {
                                c.abort().await;
                            }
                            let mut o = too_large(max);
                            o.bytes_in = Some(raw);
                            return o;
                        }
                        if let Err(e) = c.file.write_all(&d).await {
                            if let Some(c) = current.take() {
                                c.abort().await;
                            }
                            return fail(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!("write failed: {e}"),
                                raw,
                            );
                        }
                    }
                }
                MpEvent::End => {
                    if let Some(c) = current.take() {
                        let name = c
                            .target
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        if let Err(e) = c.commit().await {
                            return fail(StatusCode::INTERNAL_SERVER_ERROR, e, raw);
                        }
                        saved.push(name);
                    }
                }
            }
        }
    }
    if let Some(c) = current.take() {
        c.abort().await;
    }
    if !mp.done() {
        return fail(
            StatusCode::BAD_REQUEST,
            "incomplete multipart body".into(),
            raw,
        );
    }
    if saved.is_empty() {
        let msg = if skipped.is_empty() {
            "no file in the form".to_string()
        } else {
            format!("refused file names: {}", skipped.join(", "))
        };
        return fail(StatusCode::BAD_REQUEST, msg, raw);
    }
    let mut msg = format!("uploaded {} file(s): {}", saved.len(), saved.join(", "));
    if !skipped.is_empty() {
        msg.push_str(&format!("; refused: {}", skipped.join(", ")));
    }
    // Back to the listing for browsers; curl prints the message.
    let mut r = text(StatusCode::SEE_OTHER, &msg);
    if let Ok(v) = HeaderValue::from_str(&core::url_path(&segs, true)) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    let mut o = Outcome::new(r, msg);
    o.bytes_in = Some(file_bytes);
    o
}

#[cfg(test)]
mod tests {
    use super::super::cert;
    use super::*;
    use rustls::pki_types::ServerName;
    use std::net::Ipv4Addr;
    use tokio::io::AsyncReadExt;

    struct Server {
        http: SocketAddr,
        https: SocketAddr,
        base: PathBuf,
        root: PathBuf,
        stop: watch::Sender<bool>,
        events: Arc<Mutex<Vec<HttpEvent>>>,
        ca: rustls::pki_types::CertificateDer<'static>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.stop.send(true);
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    async fn start(tag: &str, upload: bool, auth: Option<Credentials>, max_upload: u64) -> Server {
        let base = std::env::temp_dir().join(format!("net3po_httpd_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("hello.txt"), b"0123456789").unwrap();
        // Names that need HTML escaping. Windows refuses < and > in file
        // names, so only `&` is tested there.
        std::fs::write(root.join("a&b.bin"), b"x").unwrap();
        #[cfg(not(windows))]
        std::fs::write(root.join("<b>.bin"), b"x").unwrap();
        std::fs::write(base.join("outside.txt"), b"secret").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(base.join("outside.txt"), root.join("link.txt")).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();

        let ips = vec!["127.0.0.1".parse().unwrap()];
        let (cert_pem, key_pem) =
            cert::generate(&["localhost".into()], &ips, now_ms() / 1000).unwrap();
        let inputs = vec![
            crate::tools::cert_convert::core::Input {
                name: "c.pem".into(),
                data: cert_pem.into_bytes(),
            },
            crate::tools::cert_convert::core::Input {
                name: "k.pem".into(),
                data: key_pem.into_bytes(),
            },
        ];
        let id = cert::from_inputs(&inputs, "").unwrap();
        let ca = id.chain[0].clone();
        let tls = cert::server_config(id).unwrap();

        let l1 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let l2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let http = l1.local_addr().unwrap();
        let https = l2.local_addr().unwrap();
        let cfg = Config {
            root: root.clone(),
            upload,
            max_upload,
            auth,
            max_connections: 16,
            tls: Some(tls),
        };
        let (stop, rx) = watch::channel(false);
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        tokio::spawn(serve(
            vec![
                Listener {
                    listener: l1,
                    tls: false,
                },
                Listener {
                    listener: l2,
                    tls: true,
                },
            ],
            cfg,
            rx,
            move |e| ev.lock().unwrap().push(e),
        ));
        Server {
            http,
            https,
            base,
            root,
            stop,
            events,
            ca,
        }
    }

    struct Reply {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl Reply {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, req: &[u8]) -> Reply {
        s.write_all(req).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match tokio::time::timeout(Duration::from_secs(5), s.read(&mut chunk)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => panic!("timed out reading the reply"),
            }
        }
        let split = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("reply head");
        let head = String::from_utf8_lossy(&buf[..split]).into_owned();
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let headers = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect();
        Reply {
            status,
            headers,
            body: buf[split + 4..].to_vec(),
        }
    }

    async fn raw(addr: SocketAddr, req: &str) -> Reply {
        raw_bytes(addr, req.as_bytes()).await
    }

    async fn raw_bytes(addr: SocketAddr, req: &[u8]) -> Reply {
        let s = tokio::net::TcpStream::connect(addr).await.unwrap();
        exchange(s, req).await
    }

    fn get_req(path: &str) -> String {
        format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
    }

    #[tokio::test]
    async fn get_range_listing_and_errors() {
        let srv = start("get", false, None, 1024).await;

        let r = raw(srv.http, &get_req("/hello.txt")).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"0123456789");
        assert_eq!(r.header("content-length"), Some("10"));
        assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
        assert_eq!(r.header("accept-ranges"), Some("bytes"));

        let r = raw(
            srv.http,
            "GET /hello.txt HTTP/1.1\r\nHost: t\r\nRange: bytes=2-5\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(r.status, 206);
        assert_eq!(r.body, b"2345");
        assert_eq!(r.header("content-range"), Some("bytes 2-5/10"));
        assert_eq!(r.header("content-length"), Some("4"));

        let r = raw(
            srv.http,
            "GET /hello.txt HTTP/1.1\r\nHost: t\r\nRange: bytes=-3\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(r.body, b"789");

        let r = raw(
            srv.http,
            "GET /hello.txt HTTP/1.1\r\nHost: t\r\nRange: bytes=50-\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(r.status, 416);
        assert_eq!(r.header("content-range"), Some("bytes */10"));

        let r = raw(
            srv.http,
            "HEAD /hello.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(r.status, 200);
        assert_eq!(r.header("content-length"), Some("10"));
        assert!(r.body.is_empty());

        let r = raw(srv.http, &get_req("/missing.bin")).await;
        assert_eq!(r.status, 404);

        // Listing, with names escaped.
        let r = raw(srv.http, &get_req("/")).await;
        assert_eq!(r.status, 200);
        let html = String::from_utf8_lossy(&r.body);
        assert!(html.contains("hello.txt"));
        assert!(html.contains("a&amp;b.bin"));
        assert!(!html.contains(">a&b.bin<"));
        #[cfg(not(windows))]
        {
            assert!(html.contains("&lt;b&gt;.bin"));
            assert!(!html.contains("<b>.bin"));
        }
        assert!(
            !html.contains("<form"),
            "no upload form when uploads are off"
        );

        let r = raw(srv.http, &get_req("/sub")).await;
        assert_eq!(r.status, 301);
        assert_eq!(r.header("location"), Some("/sub/"));
        let r = raw(srv.http, &get_req("//evil.example")).await;
        assert_eq!(r.status, 404);

        let r = raw(
            srv.http,
            "DELETE /hello.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(r.status, 405);
    }

    #[tokio::test]
    async fn traversal_is_refused() {
        let srv = start("trav", false, None, 1024).await;
        for p in [
            "/../outside.txt",
            "/sub/../../outside.txt",
            "/%2e%2e/outside.txt",
            "/%2E%2E%2Foutside.txt",
            "/..%5coutside.txt",
        ] {
            let r = raw(srv.http, &get_req(p)).await;
            assert_eq!(r.status, 403, "{p}");
            assert!(!String::from_utf8_lossy(&r.body).contains("secret"));
        }
        #[cfg(unix)]
        {
            let r = raw(srv.http, &get_req("/link.txt")).await;
            assert_eq!(r.status, 403);
        }
        let r = raw(srv.http, &get_req("/%zz")).await;
        assert_eq!(r.status, 400);
    }

    #[tokio::test]
    async fn put_and_form_uploads() {
        let srv = start("put", false, None, 1024).await;
        let r = raw(
            srv.http,
            "PUT /new.cfg HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
        )
        .await;
        assert_eq!(r.status, 403, "uploads are off by default");
        assert!(!srv.root.join("new.cfg").exists());
        drop(srv);

        let srv = start("put2", true, None, 1024).await;
        let r = raw(
            srv.http,
            "PUT /sub/new.cfg HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await;
        assert_eq!(r.status, 201);
        assert_eq!(
            std::fs::read(srv.root.join("sub/new.cfg")).unwrap(),
            b"hello"
        );

        let r = raw(
            srv.http,
            "PUT /sub/new.cfg HTTP/1.1\r\nHost: t\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        )
        .await;
        assert_eq!(r.status, 200, "replaced");
        assert_eq!(std::fs::read(srv.root.join("sub/new.cfg")).unwrap(), b"hi");

        let r = raw(
            srv.http,
            "PUT /big.bin HTTP/1.1\r\nHost: t\r\nContent-Length: 2000\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(r.status, 413);

        // Chunked, so the size is only known while receiving.
        let mut chunked =
            b"PUT /big2.bin HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                .to_vec();
        for _ in 0..3 {
            chunked.extend_from_slice(b"200\r\n");
            chunked.extend(vec![b'z'; 0x200]);
            chunked.extend_from_slice(b"\r\n");
        }
        chunked.extend_from_slice(b"0\r\n\r\n");
        let r = raw_bytes(srv.http, &chunked).await;
        assert_eq!(r.status, 413);
        assert!(!srv.root.join("big2.bin").exists());

        let r = raw(
            srv.http,
            "PUT /nodir/x.bin HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
        )
        .await;
        assert_eq!(r.status, 409);

        let r = raw(
            srv.http,
            "PUT /../escape.bin HTTP/1.1\r\nHost: t\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx",
        )
        .await;
        assert_eq!(r.status, 403);
        assert!(!srv.base.join("escape.bin").exists());

        // Multipart form upload into /sub/.
        let body = "--BND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"..\\\\..\\\\fw.bin\"\r\n\
                    Content-Type: application/octet-stream\r\n\r\nFIRMWARE\r\n--BND--\r\n";
        let req = format!(
            "POST /sub/ HTTP/1.1\r\nHost: t\r\nContent-Type: multipart/form-data; boundary=BND\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let r = raw(srv.http, &req).await;
        assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(r.header("location"), Some("/sub/"));
        assert_eq!(
            std::fs::read(srv.root.join("sub/fw.bin")).unwrap(),
            b"FIRMWARE"
        );

        // No temporary files left behind.
        let leftovers: Vec<_> = std::fs::read_dir(srv.root.join("sub"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(core::TEMP_PREFIX))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // The listing offers the form when uploads are on.
        let r = raw(srv.http, &get_req("/")).await;
        assert!(String::from_utf8_lossy(&r.body).contains("<form"));
    }

    #[tokio::test]
    async fn basic_auth_gate() {
        use base64::Engine;
        let srv = start("auth", false, Some(Credentials::new("ops", "s3cret")), 1024).await;
        let r = raw(srv.http, &get_req("/hello.txt")).await;
        assert_eq!(r.status, 401);
        assert!(r.header("www-authenticate").unwrap().starts_with("Basic"));
        let good = base64::engine::general_purpose::STANDARD.encode("ops:s3cret");
        let r = raw(
            srv.http,
            &format!("GET /hello.txt HTTP/1.1\r\nHost: t\r\nAuthorization: Basic {good}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(r.status, 200);
        let bad = base64::engine::general_purpose::STANDARD.encode("ops:nope");
        let r = raw(
            srv.http,
            &format!("GET /hello.txt HTTP/1.1\r\nHost: t\r\nAuthorization: Basic {bad}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(r.status, 401);

        // The log carries the user but never the password.
        tokio::time::sleep(FLUSH_EVERY * 3).await;
        let events = srv.events.lock().unwrap().clone();
        let entries: Vec<LogEntry> = events
            .into_iter()
            .filter_map(|e| match e {
                HttpEvent::Batch { entries, .. } => Some(entries),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(entries.len(), 3);
        assert!(entries.iter().any(|e| e.user == "ops" && e.status == 200));
        let json = serde_json::to_string(&entries).unwrap();
        assert!(!json.contains("s3cret") && !json.contains("nope"));
    }

    #[tokio::test]
    async fn https_get_with_generated_cert() {
        let srv = start("tls", false, None, 1024).await;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(srv.ca.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(srv.https).await.unwrap();
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let tls = connector.connect(name, tcp).await.unwrap();
        let r = exchange(tls, get_req("/hello.txt").as_bytes()).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"0123456789");

        // Plain HTTP on the TLS port fails the handshake and is noted.
        let mut plain = tokio::net::TcpStream::connect(srv.https).await.unwrap();
        plain.write_all(get_req("/").as_bytes()).await.unwrap();
        let mut sink = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), plain.read_to_end(&mut sink)).await;
        assert!(!sink.starts_with(b"HTTP/"), "no HTTP reply on the TLS port");
        tokio::time::sleep(FLUSH_EVERY * 3).await;
        let events = srv.events.lock().unwrap().clone();
        let tls_logged = events.iter().any(|e| match e {
            HttpEvent::Batch { entries, .. } => entries.iter().any(|x| x.tls && x.status == 200),
            _ => false,
        });
        let noticed = events.iter().any(|e| match e {
            HttpEvent::Batch { notices, .. } => notices
                .iter()
                .any(|n| n.message.contains("TLS handshake failed")),
            _ => false,
        });
        assert!(tls_logged);
        assert!(noticed);
    }

    #[tokio::test]
    async fn connection_limit_refuses_extra_clients() {
        let base = std::env::temp_dir().join(format!("net3po_httpd_lim_{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = l.local_addr().unwrap();
        let (stop, rx) = watch::channel(false);
        tokio::spawn(serve(
            vec![Listener {
                listener: l,
                tls: false,
            }],
            Config {
                root: std::fs::canonicalize(&base).unwrap(),
                upload: false,
                max_upload: 0,
                auth: None,
                max_connections: 1,
                tls: None,
            },
            rx,
            |_| {},
        ));
        // Hold one connection open without a request.
        let _held = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut second = tokio::net::TcpStream::connect(addr).await.unwrap();
        second.write_all(get_req("/").as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(5), second.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert_eq!(n, 0, "second connection closed without a reply");
        let _ = stop.send(true);
        let _ = std::fs::remove_dir_all(&base);
    }
}
