//! Pure HTTP server helpers: port lists, URL path decoding and confinement to
//! the served folder, Range parsing, MIME types, the directory listing page,
//! Basic auth checks and a streaming multipart/form-data parser. No Tauri or
//! network types; the path functions touch the filesystem only to resolve.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Most ports in one list.
pub const MAX_PORTS: usize = 16;
/// Longest request path accepted, before decoding.
pub const MAX_PATH_LEN: usize = 4096;
/// Most path segments accepted.
pub const MAX_SEGMENTS: usize = 64;
/// Most entries shown in a directory listing.
pub const MAX_LISTING: usize = 10_000;
/// Largest header block of one multipart part.
pub const MAX_PART_HEADERS: usize = 16 * 1024;
/// Most parts in one multipart body.
pub const MAX_PARTS: usize = 64;

/// Errors from request parsing and path resolution. Each maps to one HTTP
/// status in `status()`.
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum HttpError {
    #[error("{0}")]
    BadPorts(String),
    #[error("malformed request path")]
    BadPath,
    #[error("request path too long")]
    PathTooLong,
    #[error("path escapes the served folder")]
    Escape,
    #[error("not found")]
    NotFound,
    #[error("parent folder does not exist")]
    NoParent,
    #[error("target is a folder")]
    IsDir,
    #[error("malformed multipart body: {0}")]
    Multipart(String),
}

impl HttpError {
    /// The HTTP status this error is answered with.
    pub fn status(&self) -> u16 {
        match self {
            HttpError::BadPorts(_) | HttpError::BadPath | HttpError::Multipart(_) => 400,
            HttpError::PathTooLong => 414,
            HttpError::Escape => 403,
            HttpError::NotFound => 404,
            HttpError::NoParent | HttpError::IsDir => 409,
        }
    }
}

// ---------------------------------------------------------------------------
// Port lists
// ---------------------------------------------------------------------------

/// Parse a port list such as `80, 8080`. Commas, semicolons and spaces
/// separate entries; duplicates are dropped. An empty list is allowed.
pub fn parse_port_list(input: &str) -> Result<Vec<u16>, HttpError> {
    let mut out: Vec<u16> = Vec::new();
    for tok in input
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|t| !t.is_empty())
    {
        let port: u16 = tok
            .parse()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| HttpError::BadPorts(format!("not a port (1 to 65535): {tok}")))?;
        if !out.contains(&port) {
            out.push(port);
        }
        if out.len() > MAX_PORTS {
            return Err(HttpError::BadPorts(format!(
                "at most {MAX_PORTS} ports per list"
            )));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode bytes. A `%` not followed by two hex digits is an error.
pub fn percent_decode(input: &str) -> Result<Vec<u8>, HttpError> {
    let b = input.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hi = b.get(i + 1).copied().and_then(hex_val);
            let lo = b.get(i + 2).copied().and_then(hex_val);
            match (hi, lo) {
                (Some(h), Some(l)) => out.push(h << 4 | l),
                _ => return Err(HttpError::BadPath),
            }
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Percent-encode one path segment for an href: everything but unreserved
/// characters.
pub fn encode_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decode a request path (no query) into segments, after percent-decoding.
/// Empty and `.` segments are dropped; `..`, backslashes, NUL and control
/// characters are refused. On Windows a `:` is refused too (drive letters and
/// alternate data streams).
pub fn decode_path(path: &str) -> Result<Vec<String>, HttpError> {
    decode_path_for(path, cfg!(windows))
}

fn decode_path_for(path: &str, windows: bool) -> Result<Vec<String>, HttpError> {
    if path.len() > MAX_PATH_LEN {
        return Err(HttpError::PathTooLong);
    }
    let bytes = percent_decode(path)?;
    let text = String::from_utf8(bytes).map_err(|_| HttpError::BadPath)?;
    let mut segs = Vec::new();
    for seg in text.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains('\\') || (windows && seg.contains(':')) {
            return Err(HttpError::Escape);
        }
        if seg.chars().any(|c| c.is_control()) {
            return Err(HttpError::BadPath);
        }
        segs.push(seg.to_string());
        if segs.len() > MAX_SEGMENTS {
            return Err(HttpError::PathTooLong);
        }
    }
    Ok(segs)
}

/// The URL path for segments, re-encoded, with a leading slash.
pub fn url_path(segs: &[String], dir: bool) -> String {
    let mut s = String::from("/");
    s.push_str(
        &segs
            .iter()
            .map(|s| encode_segment(s))
            .collect::<Vec<_>>()
            .join("/"),
    );
    if dir && !segs.is_empty() {
        s.push('/');
    }
    s
}

/// Resolve segments to an existing file or folder inside `root` (already
/// canonical). Symlinks are resolved first, so a link pointing outside the
/// root is refused.
pub fn resolve_existing(root: &Path, segs: &[String]) -> Result<PathBuf, HttpError> {
    let mut p = root.to_path_buf();
    for s in segs {
        p.push(s);
    }
    let canon = fs::canonicalize(&p).map_err(|_| HttpError::NotFound)?;
    if !canon.starts_with(root) {
        return Err(HttpError::Escape);
    }
    Ok(canon)
}

/// Resolve segments to an upload target inside `root` (already canonical).
/// The parent folder must exist inside the root; the target must not be a
/// folder. The file itself may or may not exist (it is replaced).
pub fn resolve_upload(root: &Path, segs: &[String]) -> Result<PathBuf, HttpError> {
    let (name, parents) = segs.split_last().ok_or(HttpError::IsDir)?;
    let parent = resolve_existing(root, parents).map_err(|e| match e {
        HttpError::NotFound => HttpError::NoParent,
        other => other,
    })?;
    if !parent.is_dir() {
        return Err(HttpError::NoParent);
    }
    let target = parent.join(name);
    if fs::symlink_metadata(&target)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err(HttpError::IsDir);
    }
    Ok(target)
}

/// Prefix of the temporary files uploads are received into. Hidden from
/// listings.
pub const TEMP_PREFIX: &str = ".net3po-upload-";

/// Temporary file an upload is received into, beside `target` so the final
/// rename stays on one filesystem.
pub fn upload_temp_path(target: &Path, id: u64) -> PathBuf {
    target.with_file_name(format!("{TEMP_PREFIX}{}-{id}.part", std::process::id()))
}

/// Windows reserved device names, refused as upload names on every OS so a
/// folder stays portable.
const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// A safe single file name from a form upload's `filename`: the last path
/// component, no control characters, `:` or reserved names. `None` when
/// nothing usable is left.
pub fn safe_upload_name(raw: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty()
        || base == "."
        || base == ".."
        || base.len() > 255
        || base.starts_with(TEMP_PREFIX)
        || base.contains(':')
        || base.chars().any(|c| c.is_control())
    {
        return None;
    }
    let stem = base.split('.').next().unwrap_or("").to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        return None;
    }
    Some(base.to_string())
}

// ---------------------------------------------------------------------------
// Range
// ---------------------------------------------------------------------------

/// Outcome of a `Range` header against a file of known length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeSpec {
    /// No usable range: send the whole file (malformed or multi-range
    /// headers are ignored, as RFC 9110 allows).
    Full,
    /// Send bytes `start..=end`.
    Partial { start: u64, end: u64 },
    /// The range starts past the end: answer 416.
    Unsatisfiable,
}

/// Parse a single-range `Range: bytes=...` header for a file of `len` bytes.
pub fn parse_range(header: &str, len: u64) -> RangeSpec {
    let h = header.trim();
    let Some((unit, spec)) = h.split_once('=') else {
        return RangeSpec::Full;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") || spec.contains(',') {
        return RangeSpec::Full;
    }
    let Some((a, b)) = spec.trim().split_once('-') else {
        return RangeSpec::Full;
    };
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() {
        // Suffix range: the last N bytes.
        let Ok(n) = b.parse::<u64>() else {
            return RangeSpec::Full;
        };
        if n == 0 || len == 0 {
            return RangeSpec::Unsatisfiable;
        }
        return RangeSpec::Partial {
            start: len.saturating_sub(n),
            end: len - 1,
        };
    }
    let Ok(start) = a.parse::<u64>() else {
        return RangeSpec::Full;
    };
    let end = if b.is_empty() {
        None
    } else {
        match b.parse::<u64>() {
            Ok(e) => Some(e),
            Err(_) => return RangeSpec::Full,
        }
    };
    if let Some(e) = end
        && e < start
    {
        return RangeSpec::Full;
    }
    if start >= len {
        return RangeSpec::Unsatisfiable;
    }
    let last = len - 1;
    RangeSpec::Partial {
        start,
        end: end.map_or(last, |e| e.min(last)),
    }
}

// ---------------------------------------------------------------------------
// MIME
// ---------------------------------------------------------------------------

/// Content type by file extension. Unknown types are sent as binary.
pub fn mime_for(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "xml" => "application/xml",
        "txt" | "log" | "cfg" | "conf" | "ini" | "md" | "csv" | "yaml" | "yml" | "toml" | "sh"
        | "py" | "ps1" => "text/plain; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        "tar" => "application/x-tar",
        "7z" => "application/x-7z-compressed",
        "iso" => "application/x-iso9660-image",
        "pcap" | "cap" => "application/vnd.tcpdump.pcap",
        "pcapng" => "application/x-pcapng",
        "pem" | "crt" | "cer" => "application/x-pem-file",
        "wasm" => "application/wasm",
        "mp4" => "video/mp4",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        _ => "application/octet-stream",
    }
}

// ---------------------------------------------------------------------------
// Listing page
// ---------------------------------------------------------------------------

/// Escape text for HTML element content and attribute values.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// One row of a directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Modification time as text, or empty.
    pub modified: String,
}

/// Human size, 1024 based.
pub fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Sort folders first, then by name (case-insensitive).
pub fn sort_entries(entries: &mut [ListEntry]) {
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
}

/// The HTML listing for the folder at `segs`. Every name is escaped for HTML
/// and percent-encoded in links. `truncated` notes a listing cut at
/// `MAX_LISTING`.
pub fn listing_html(
    segs: &[String],
    entries: &[ListEntry],
    upload: bool,
    truncated: bool,
) -> String {
    let shown = format!("/{}", segs.join("/"));
    let title = html_escape(&shown);
    let mut rows = String::new();
    if !segs.is_empty() {
        rows.push_str("<tr><td><a href=\"../\">../</a></td><td></td><td></td></tr>\n");
    }
    for e in entries {
        let href = encode_segment(&e.name);
        let name = html_escape(&e.name);
        if e.is_dir {
            rows.push_str(&format!(
                "<tr><td><a href=\"{href}/\">{name}/</a></td><td class=\"n\">-</td><td>{}</td></tr>\n",
                html_escape(&e.modified)
            ));
        } else {
            rows.push_str(&format!(
                "<tr><td><a href=\"{href}\">{name}</a></td><td class=\"n\" title=\"{} bytes\">{}</td><td>{}</td></tr>\n",
                e.size,
                human_size(e.size),
                html_escape(&e.modified)
            ));
        }
    }
    let note = if truncated {
        format!("<p>Showing the first {MAX_LISTING} entries.</p>\n")
    } else {
        String::new()
    };
    let form = if upload {
        "<form method=\"post\" enctype=\"multipart/form-data\">\
         <input type=\"file\" name=\"file\" multiple> <button type=\"submit\">Upload</button></form>\n"
    } else {
        ""
    };
    format!(
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Index of {title}</title>\
         <style>body{{font-family:system-ui,sans-serif;margin:1.5rem}}table{{border-collapse:collapse}}\
         td,th{{padding:.2rem 1rem .2rem 0;text-align:left}}.n{{text-align:right}}\
         form{{margin:1rem 0}}</style></head><body>\n<h1>Index of {title}</h1>\n{form}\
         <table><tr><th>Name</th><th class=\"n\">Size</th><th>Modified</th></tr>\n{rows}</table>\n{note}\
         <p><small>Net3PO HTTP Server</small></p></body></html>\n"
    )
}

// ---------------------------------------------------------------------------
// Basic auth
// ---------------------------------------------------------------------------

/// Expected Basic auth credentials, kept only as SHA-256 digests so the
/// plain password is not held for the life of the server.
#[derive(Clone)]
pub struct Credentials {
    user: [u8; 32],
    pass: [u8; 32],
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(..)")
    }
}

fn digest(s: &[u8]) -> [u8; 32] {
    Sha256::digest(s).into()
}

/// Constant-time equality of two digests.
fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

impl Credentials {
    pub fn new(user: &str, pass: &str) -> Self {
        Credentials {
            user: digest(user.as_bytes()),
            pass: digest(pass.as_bytes()),
        }
    }

    /// Check an `Authorization` header value. Both parts are always compared
    /// so timing does not show which one was wrong.
    pub fn check(&self, header: Option<&str>) -> bool {
        let Some((user, pass)) = header.and_then(parse_basic) else {
            return false;
        };
        let u = ct_eq(&self.user, &digest(&user));
        let p = ct_eq(&self.pass, &digest(&pass));
        u & p
    }
}

/// Split a `Basic` Authorization value into user and password bytes.
pub fn parse_basic(header: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let (scheme, rest) = header.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") || rest.len() > 4096 {
        return None;
    }
    let raw = STANDARD.decode(rest.trim()).ok()?;
    let colon = raw.iter().position(|b| *b == b':')?;
    Some((raw[..colon].to_vec(), raw[colon + 1..].to_vec()))
}

/// The user name from a Basic header, for the access log (never the
/// password). Empty when absent or not Basic.
pub fn basic_user(header: Option<&str>) -> String {
    header
        .and_then(parse_basic)
        .map(|(u, _)| String::from_utf8_lossy(&u).chars().take(64).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Multipart
// ---------------------------------------------------------------------------

/// The boundary from a `multipart/form-data` Content-Type, if any.
pub fn multipart_boundary(content_type: &str) -> Option<String> {
    let mut parts = content_type.split(';');
    let mime = parts.next()?.trim();
    if !mime.eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    for p in parts {
        let (k, v) = p.trim().split_once('=')?;
        if k.trim().eq_ignore_ascii_case("boundary") {
            let b = v.trim().trim_matches('"');
            // RFC 2046: 1 to 70 characters.
            if !b.is_empty() && b.len() <= 70 && b.bytes().all(|c| (0x20..0x7f).contains(&c)) {
                return Some(b.to_string());
            }
            return None;
        }
    }
    None
}

/// Events from the multipart parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MpEvent {
    /// A new part. `filename` is set for file fields.
    Start { filename: Option<String> },
    /// Body bytes of the current part.
    Data(Vec<u8>),
    /// The current part ended.
    End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MpState {
    Preamble,
    AfterDelim,
    Headers,
    Body,
    Done,
}

/// A streaming multipart/form-data parser. Feed body chunks; it keeps only a
/// delimiter-sized tail between chunks, so file parts of any size stream
/// straight through.
pub struct Multipart {
    delim: Vec<u8>,
    buf: Vec<u8>,
    state: MpState,
    parts: usize,
}

/// Position of `needle` in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        let off = hay[i..=hay.len() - needle.len()]
            .iter()
            .position(|b| *b == first)?;
        i += off;
        if &hay[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// `filename` from a Content-Disposition value.
fn disposition_filename(value: &str) -> Option<String> {
    let mut rest = value;
    while let Some(i) = rest.find(';') {
        rest = rest[i + 1..].trim_start();
        let Some((k, v)) = rest.split_once('=') else {
            break;
        };
        let k = k.trim();
        let (val, after) = if let Some(q) = v.strip_prefix('"') {
            // Quoted string; a backslash escapes the next character.
            let mut out = String::new();
            let mut chars = q.char_indices();
            let mut end = q.len();
            while let Some((idx, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, n)) = chars.next() {
                            out.push(n);
                        }
                    }
                    '"' => {
                        end = idx + 1;
                        break;
                    }
                    _ => out.push(c),
                }
            }
            (out, &q[end.min(q.len())..])
        } else {
            let end = v.find(';').unwrap_or(v.len());
            (v[..end].trim().to_string(), &v[end..])
        };
        if k.eq_ignore_ascii_case("filename") {
            return Some(val);
        }
        rest = after;
    }
    None
}

impl Multipart {
    pub fn new(boundary: &str) -> Self {
        let mut delim = b"\r\n--".to_vec();
        delim.extend_from_slice(boundary.as_bytes());
        Multipart {
            delim,
            // The first delimiter has no leading CRLF; pretend it does.
            buf: b"\r\n".to_vec(),
            state: MpState::Preamble,
            parts: 0,
        }
    }

    /// True once the closing delimiter was seen.
    pub fn done(&self) -> bool {
        self.state == MpState::Done
    }

    /// Feed a chunk and return the events it completes.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<MpEvent>, HttpError> {
        if self.state == MpState::Done {
            return Ok(Vec::new());
        }
        self.buf.extend_from_slice(data);
        let mut ev = Vec::new();
        let keep = self.delim.len() - 1;
        loop {
            match self.state {
                MpState::Preamble => match find(&self.buf, &self.delim) {
                    Some(p) => {
                        self.buf.drain(..p + self.delim.len());
                        self.state = MpState::AfterDelim;
                    }
                    None => {
                        let cut = self.buf.len().saturating_sub(keep);
                        self.buf.drain(..cut);
                        break;
                    }
                },
                MpState::AfterDelim => {
                    // Optional transport padding, then CRLF, or "--" to close.
                    let pad = self
                        .buf
                        .iter()
                        .take_while(|b| **b == b' ' || **b == b'\t')
                        .count();
                    if self.buf.len() < pad + 2 {
                        if pad > 256 {
                            return Err(HttpError::Multipart("bad delimiter".into()));
                        }
                        break;
                    }
                    match &self.buf[pad..pad + 2] {
                        b"--" => {
                            self.state = MpState::Done;
                            self.buf.clear();
                            break;
                        }
                        b"\r\n" => {
                            self.buf.drain(..pad + 2);
                            self.state = MpState::Headers;
                        }
                        _ => return Err(HttpError::Multipart("bad delimiter".into())),
                    }
                }
                MpState::Headers => {
                    let (block_len, skip) = if self.buf.starts_with(b"\r\n") {
                        (0, 2)
                    } else if let Some(p) = find(&self.buf, b"\r\n\r\n") {
                        (p, p + 4)
                    } else {
                        if self.buf.len() > MAX_PART_HEADERS {
                            return Err(HttpError::Multipart("part headers too large".into()));
                        }
                        break;
                    };
                    if block_len > MAX_PART_HEADERS {
                        return Err(HttpError::Multipart("part headers too large".into()));
                    }
                    let headers = String::from_utf8_lossy(&self.buf[..block_len]).into_owned();
                    self.buf.drain(..skip);
                    self.parts += 1;
                    if self.parts > MAX_PARTS {
                        return Err(HttpError::Multipart("too many parts".into()));
                    }
                    let filename = headers.split("\r\n").find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-disposition") {
                            disposition_filename(v)
                        } else {
                            None
                        }
                    });
                    ev.push(MpEvent::Start { filename });
                    self.state = MpState::Body;
                }
                MpState::Body => match find(&self.buf, &self.delim) {
                    Some(p) => {
                        if p > 0 {
                            ev.push(MpEvent::Data(self.buf[..p].to_vec()));
                        }
                        self.buf.drain(..p + self.delim.len());
                        ev.push(MpEvent::End);
                        self.state = MpState::AfterDelim;
                    }
                    None => {
                        let cut = self.buf.len().saturating_sub(keep);
                        if cut > 0 {
                            ev.push(MpEvent::Data(self.buf[..cut].to_vec()));
                            self.buf.drain(..cut);
                        }
                        break;
                    }
                },
                MpState::Done => break,
            }
        }
        Ok(ev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_lists() {
        assert_eq!(parse_port_list("").unwrap(), Vec::<u16>::new());
        assert_eq!(parse_port_list("  ").unwrap(), Vec::<u16>::new());
        assert_eq!(parse_port_list("80, 8080").unwrap(), vec![80, 8080]);
        assert_eq!(parse_port_list("443;8443 443").unwrap(), vec![443, 8443]);
        assert!(parse_port_list("0").is_err());
        assert!(parse_port_list("65536").is_err());
        assert!(parse_port_list("80,abc").is_err());
        let many: Vec<String> = (1000..1020).map(|p| p.to_string()).collect();
        assert!(parse_port_list(&many.join(",")).is_err());
    }

    #[test]
    fn decoding_paths() {
        assert_eq!(decode_path_for("/", false).unwrap(), Vec::<String>::new());
        assert_eq!(
            decode_path_for("/a/b%20c.txt", false).unwrap(),
            vec!["a", "b c.txt"]
        );
        assert_eq!(decode_path_for("//a/./b/", false).unwrap(), vec!["a", "b"]);
        assert_eq!(
            decode_path_for("/caf%C3%A9", false).unwrap(),
            vec!["caf\u{e9}"]
        );
        assert_eq!(decode_path_for("/%zz", false), Err(HttpError::BadPath));
        assert_eq!(decode_path_for("/%2", false), Err(HttpError::BadPath));
        assert_eq!(decode_path_for("/%FF", false), Err(HttpError::BadPath));
        assert_eq!(decode_path_for("/a%00b", false), Err(HttpError::BadPath));
        assert!(decode_path_for(&"/a".repeat(3000), false).is_err());
    }

    #[test]
    fn decoding_refuses_traversal() {
        for p in [
            "/../etc/passwd",
            "/a/../../b",
            "/%2e%2e/secret",
            "/%2E%2E%2Fsecret",
            "/a%2f..%2f..%2fb",
            "/..%5c..%5cwin.ini",
            "/a\\b",
        ] {
            assert_eq!(decode_path_for(p, false), Err(HttpError::Escape), "{p}");
        }
        assert_eq!(decode_path_for("/C:/x", true), Err(HttpError::Escape));
        assert_eq!(
            decode_path_for("/a.txt:stream", true),
            Err(HttpError::Escape)
        );
        assert!(decode_path_for("/10:00.cfg", false).is_ok());
    }

    #[test]
    fn url_paths_reencode() {
        let segs = vec!["a b".to_string(), "x&y".to_string()];
        assert_eq!(url_path(&segs, true), "/a%20b/x%26y/");
        assert_eq!(url_path(&[], true), "/");
        // A path such as //evil.example stays a local path.
        assert_eq!(url_path(&["evil.example".into()], true), "/evil.example/");
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("net3po_http_core_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::canonicalize(&d).unwrap()
    }

    #[test]
    fn resolving_inside_root() {
        let base = temp_dir("resolve");
        let root = base.join("root");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/f.bin"), b"x").unwrap();
        fs::write(base.join("outside.txt"), b"secret").unwrap();
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();

        assert_eq!(
            resolve_existing(&root, &s(&["sub", "f.bin"])).unwrap(),
            root.join("sub/f.bin")
        );
        assert_eq!(resolve_existing(&root, &[]).unwrap(), root);
        assert_eq!(
            resolve_existing(&root, &s(&["nope"])),
            Err(HttpError::NotFound)
        );
        // Upload targets.
        assert_eq!(
            resolve_upload(&root, &s(&["sub", "new.cfg"])).unwrap(),
            root.join("sub/new.cfg")
        );
        assert_eq!(
            resolve_upload(&root, &s(&["missing", "new.cfg"])),
            Err(HttpError::NoParent)
        );
        assert_eq!(resolve_upload(&root, &s(&["sub"])), Err(HttpError::IsDir));
        assert_eq!(resolve_upload(&root, &[]), Err(HttpError::IsDir));

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("outside.txt"), root.join("link.txt")).unwrap();
            std::os::unix::fs::symlink(&base, root.join("up")).unwrap();
            assert_eq!(
                resolve_existing(&root, &s(&["link.txt"])),
                Err(HttpError::Escape)
            );
            assert_eq!(
                resolve_existing(&root, &s(&["up", "outside.txt"])),
                Err(HttpError::Escape)
            );
            assert_eq!(
                resolve_upload(&root, &s(&["up", "x.txt"])),
                Err(HttpError::Escape)
            );
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn upload_names() {
        assert_eq!(safe_upload_name("fw.bin").as_deref(), Some("fw.bin"));
        assert_eq!(
            safe_upload_name("C:\\Users\\x\\fw.bin").as_deref(),
            Some("fw.bin")
        );
        assert_eq!(
            safe_upload_name("../../etc/passwd").as_deref(),
            Some("passwd")
        );
        assert_eq!(safe_upload_name(".."), None);
        assert_eq!(safe_upload_name(""), None);
        assert_eq!(safe_upload_name("a/"), None);
        assert_eq!(safe_upload_name("con.txt"), None);
        assert_eq!(safe_upload_name("a:b"), None);
        assert_eq!(safe_upload_name("a\nb"), None);
        assert_eq!(safe_upload_name(".net3po-upload-1-2.part"), None);
    }

    #[test]
    fn ranges() {
        use RangeSpec::*;
        assert_eq!(
            parse_range("bytes=0-99", 1000),
            Partial { start: 0, end: 99 }
        );
        assert_eq!(
            parse_range("bytes=500-", 1000),
            Partial {
                start: 500,
                end: 999
            }
        );
        assert_eq!(
            parse_range("bytes=-100", 1000),
            Partial {
                start: 900,
                end: 999
            }
        );
        assert_eq!(
            parse_range("bytes=-5000", 1000),
            Partial { start: 0, end: 999 }
        );
        assert_eq!(
            parse_range("bytes=990-5000", 1000),
            Partial {
                start: 990,
                end: 999
            }
        );
        assert_eq!(parse_range("BYTES = 1-1", 10), Partial { start: 1, end: 1 });
        assert_eq!(parse_range("bytes=1000-", 1000), Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 1000), Unsatisfiable);
        assert_eq!(parse_range("bytes=0-", 0), Unsatisfiable);
        assert_eq!(parse_range("bytes=5-1", 1000), Full);
        assert_eq!(parse_range("bytes=0-1,5-6", 1000), Full);
        assert_eq!(parse_range("items=0-1", 1000), Full);
        assert_eq!(parse_range("bytes=a-b", 1000), Full);
        assert_eq!(parse_range("garbage", 1000), Full);
        assert_eq!(parse_range("bytes=-", 1000), Full);
        assert_eq!(
            parse_range("bytes=99999999999999999999-", 1000),
            Full,
            "overflow is ignored"
        );
    }

    #[test]
    fn mime_types() {
        assert_eq!(
            mime_for(Path::new("a/index.HTML")),
            "text/html; charset=utf-8"
        );
        assert_eq!(mime_for(Path::new("fw.out")), "application/octet-stream");
        assert_eq!(mime_for(Path::new("x.pcapng")), "application/x-pcapng");
        assert_eq!(mime_for(Path::new("noext")), "application/octet-stream");
        assert_eq!(mime_for(Path::new("r.cfg")), "text/plain; charset=utf-8");
    }

    #[test]
    fn listing_escapes_names() {
        let entries = vec![
            ListEntry {
                name: "<script>alert(1)</script>.txt".into(),
                is_dir: false,
                size: 2048,
                modified: String::new(),
            },
            ListEntry {
                name: "a\"b".into(),
                is_dir: true,
                size: 0,
                modified: String::new(),
            },
        ];
        let html = listing_html(&["x&y".to_string()], &entries, true, false);
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;.txt"));
        assert!(html.contains("href=\"%3Cscript%3Ealert%281%29%3C%2Fscript%3E.txt\""));
        assert!(html.contains("href=\"a%22b/\""));
        assert!(html.contains("Index of /x&amp;y"));
        assert!(html.contains("2.0 KB"));
        assert!(html.contains("multipart/form-data"));
        assert!(!listing_html(&[], &[], false, false).contains("<form"));
    }

    #[test]
    fn sorting_and_sizes() {
        let mk = |n: &str, d: bool| ListEntry {
            name: n.into(),
            is_dir: d,
            size: 0,
            modified: String::new(),
        };
        let mut v = vec![mk("b", false), mk("Z", true), mk("a", false), mk("c", true)];
        sort_entries(&mut v);
        let names: Vec<_> = v.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["c", "Z", "a", "b"]);
        assert_eq!(human_size(10), "10 B");
        assert_eq!(human_size(1536), "1.5 KB");
    }

    #[test]
    fn basic_auth() {
        let creds = Credentials::new("admin", "pa:ss");
        let hdr = format!("Basic {}", STANDARD.encode("admin:pa:ss"));
        assert!(creds.check(Some(&hdr)));
        assert!(creds.check(Some(&format!("basic  {}", STANDARD.encode("admin:pa:ss")))));
        assert!(!creds.check(Some(&format!("Basic {}", STANDARD.encode("admin:pa")))));
        assert!(!creds.check(Some(&format!("Basic {}", STANDARD.encode("root:pa:ss")))));
        assert!(!creds.check(Some("Basic !!!")));
        assert!(!creds.check(Some("Bearer abc")));
        assert!(!creds.check(None));
        assert_eq!(basic_user(Some(&hdr)), "admin");
        assert_eq!(basic_user(None), "");
        assert_eq!(format!("{creds:?}"), "Credentials(..)");
    }

    #[test]
    fn boundaries() {
        assert_eq!(
            multipart_boundary("multipart/form-data; boundary=----abc").as_deref(),
            Some("----abc")
        );
        assert_eq!(
            multipart_boundary("Multipart/Form-Data; charset=utf-8; boundary=\"x y\"").as_deref(),
            Some("x y")
        );
        assert_eq!(multipart_boundary("application/json"), None);
        assert_eq!(multipart_boundary("multipart/form-data"), None);
        assert_eq!(
            multipart_boundary(&format!("multipart/form-data; boundary={}", "x".repeat(71))),
            None
        );
    }

    fn sample_body() -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"preamble\r\n--XYZ\r\n");
        b.extend_from_slice(b"Content-Disposition: form-data; name=\"note\"\r\n\r\nhello\r\n");
        b.extend_from_slice(b"--XYZ\r\n");
        b.extend_from_slice(
            b"Content-Disposition: form-data; name=\"file\"; filename=\"fw \\\"1\\\".bin\"\r\n",
        );
        b.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        b.extend_from_slice(b"line1\r\n--XY not the end\r\nline2");
        b.extend_from_slice(b"\r\n--XYZ--\r\nepilogue");
        b
    }

    fn collect(events: Vec<MpEvent>) -> Vec<(Option<String>, Vec<u8>)> {
        let mut parts: Vec<(Option<String>, Vec<u8>)> = Vec::new();
        for e in events {
            match e {
                MpEvent::Start { filename } => parts.push((filename, Vec::new())),
                MpEvent::Data(d) => parts.last_mut().unwrap().1.extend(d),
                MpEvent::End => {}
            }
        }
        parts
    }

    #[test]
    fn multipart_whole_and_byte_by_byte() {
        let body = sample_body();
        let expect = vec![
            (None, b"hello".to_vec()),
            (
                Some("fw \"1\".bin".to_string()),
                b"line1\r\n--XY not the end\r\nline2".to_vec(),
            ),
        ];
        let mut mp = Multipart::new("XYZ");
        let ev = mp.feed(&body).unwrap();
        assert!(mp.done());
        assert_eq!(collect(ev), expect);

        let mut mp = Multipart::new("XYZ");
        let mut ev = Vec::new();
        for b in &body {
            ev.extend(mp.feed(std::slice::from_ref(b)).unwrap());
        }
        assert!(mp.done());
        assert_eq!(collect(ev), expect);
    }

    #[test]
    fn multipart_errors_and_truncation() {
        let mut mp = Multipart::new("XYZ");
        assert!(
            mp.feed(b"--XYZ\r\nContent-Disposition: form-data; name=a\r\n\r\nabc")
                .is_ok()
        );
        assert!(!mp.done(), "no closing delimiter yet");

        let mut mp = Multipart::new("XYZ");
        assert!(mp.feed(b"--XYZjunk\r\n").is_err());

        let mut mp = Multipart::new("XYZ");
        let mut big = b"--XYZ\r\nX: ".to_vec();
        big.extend(vec![b'a'; MAX_PART_HEADERS + 10]);
        assert!(mp.feed(&big).is_err());

        let mut mp = Multipart::new("B");
        let mut many = Vec::new();
        for _ in 0..=MAX_PARTS {
            many.extend_from_slice(b"--B\r\n\r\nx\r\n");
        }
        assert!(mp.feed(&many).is_err());
    }

    #[test]
    fn disposition_names() {
        assert_eq!(
            disposition_filename(" form-data; name=\"f\"; filename=\"a;b.txt\"").as_deref(),
            Some("a;b.txt")
        );
        assert_eq!(
            disposition_filename("form-data; filename=plain.bin; name=x").as_deref(),
            Some("plain.bin")
        );
        assert_eq!(disposition_filename("form-data; name=\"f\""), None);
    }
}
