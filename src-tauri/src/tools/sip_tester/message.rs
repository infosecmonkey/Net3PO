//! SIP message building and parsing (RFC 3261). Everything here is pure and
//! bounded: parsers reject oversized input and cap header counts, so hostile
//! packets cannot grow memory.

use std::net::{IpAddr, SocketAddr};

use rand::RngExt;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Largest SIP message accepted from the network.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// Largest header block accepted before the blank line.
pub const MAX_HEADER_BLOCK: usize = 16 * 1024;
/// Most header lines kept from one message.
pub const MAX_HEADERS: usize = 200;
/// Magic cookie every RFC 3261 branch starts with.
pub const BRANCH_COOKIE: &str = "z9hG4bK";
/// Product token sent in User-Agent.
pub const USER_AGENT: &str = "Net3PO SIP Tester";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SipError {
    #[error("message is larger than {MAX_MESSAGE} bytes")]
    TooLarge,
    #[error("header block is larger than {MAX_HEADER_BLOCK} bytes")]
    HeaderTooLarge,
    #[error("empty message")]
    Empty,
    #[error("bad start line: {0}")]
    BadStartLine(String),
    #[error("bad Content-Length")]
    BadContentLength,
}

/// SIP transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
}

impl Transport {
    /// Token used in Via ("UDP", "TCP", "TLS").
    pub fn via_name(self) -> &'static str {
        match self {
            Transport::Udp => "UDP",
            Transport::Tcp => "TCP",
            Transport::Tls => "TLS",
        }
    }

    /// Default port: 5060, or 5061 for TLS.
    pub fn default_port(self) -> u16 {
        match self {
            Transport::Tls => 5061,
            _ => 5060,
        }
    }

    /// URI parameter for non-UDP transports.
    pub fn uri_param(self) -> &'static str {
        match self {
            Transport::Udp => "",
            Transport::Tcp => ";transport=tcp",
            Transport::Tls => ";transport=tls",
        }
    }
}

/// First line of a SIP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartLine {
    Request { method: String, uri: String },
    Response { code: u16, reason: String },
}

/// A parsed SIP message. Header names keep their original spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipMessage {
    pub start: StartLine,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Expand a compact header name (RFC 3261 7.3.3) and lowercase it.
pub fn canonical_name(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    let full = match lower.as_str() {
        "v" => "via",
        "f" => "from",
        "t" => "to",
        "i" => "call-id",
        "m" => "contact",
        "l" => "content-length",
        "c" => "content-type",
        "k" => "supported",
        "s" => "subject",
        "e" => "content-encoding",
        "o" => "event",
        "u" => "allow-events",
        _ => return lower,
    };
    full.to_string()
}

impl SipMessage {
    /// First value of a header (compact forms included), case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        let want = canonical_name(name);
        self.headers
            .iter()
            .find(|(n, _)| canonical_name(n) == want)
            .map(|(_, v)| v.as_str())
    }

    /// Every value of a header, splitting comma-separated lists.
    pub fn header_values(&self, name: &str) -> Vec<String> {
        let want = canonical_name(name);
        self.headers
            .iter()
            .filter(|(n, _)| canonical_name(n) == want)
            .flat_map(|(_, v)| split_list(v))
            .collect()
    }

    /// Every raw value of a header without list splitting.
    pub fn header_all(&self, name: &str) -> Vec<&str> {
        let want = canonical_name(name);
        self.headers
            .iter()
            .filter(|(n, _)| canonical_name(n) == want)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Status code for a response.
    pub fn status(&self) -> Option<u16> {
        match self.start {
            StartLine::Response { code, .. } => Some(code),
            StartLine::Request { .. } => None,
        }
    }

    /// Reason phrase for a response.
    pub fn reason(&self) -> &str {
        match &self.start {
            StartLine::Response { reason, .. } => reason,
            StartLine::Request { .. } => "",
        }
    }

    /// Branch parameter of the top Via.
    pub fn top_branch(&self) -> Option<String> {
        let top = self.header_values("via").into_iter().next()?;
        crate::tools::sip_tester::alg::parse_via(&top)?
            .param("branch")
            .map(str::to_string)
    }
}

/// Split a header value on commas that are outside quotes and angle brackets.
pub fn split_list(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut angle, mut escaped) = (false, false, false);
    for ch in value.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quoted => {
                escaped = true;
                cur.push(ch);
            }
            '"' => {
                quoted = !quoted;
                cur.push(ch);
            }
            '<' if !quoted => {
                angle = true;
                cur.push(ch);
            }
            '>' if !quoted => {
                angle = false;
                cur.push(ch);
            }
            ',' if !quoted && !angle => {
                let t = cur.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

/// Byte offset where the header block ends and the length of the separator.
fn header_end(data: &[u8]) -> Option<(usize, usize)> {
    let crlf = data.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = data.windows(2).position(|w| w == b"\n\n");
    match (crlf, lf) {
        (Some(a), Some(b)) if b < a => Some((b, 2)),
        (Some(a), _) => Some((a, 4)),
        (None, Some(b)) => Some((b, 2)),
        (None, None) => None,
    }
}

/// Count of leading CR/LF bytes (keepalives and padding before a message).
pub fn leading_crlf(data: &[u8]) -> usize {
    data.iter()
        .take_while(|b| **b == b'\r' || **b == b'\n')
        .count()
}

/// Content-Length from a raw header block, if present.
fn content_length(head: &str) -> Result<Option<usize>, SipError> {
    for line in head.lines() {
        if let Some((n, v)) = line.split_once(':')
            && !line.starts_with([' ', '\t'])
            && canonical_name(n) == "content-length"
        {
            let n: usize = v.trim().parse().map_err(|_| SipError::BadContentLength)?;
            return Ok(Some(n));
        }
    }
    Ok(None)
}

/// For a stream transport: the length of the first complete message in
/// `buf` (after any leading CRLFs, which the caller strips), or None if more
/// data is needed. Messages without Content-Length are taken to have no body,
/// as RFC 3261 requires the header on streams.
pub fn framed_len(buf: &[u8]) -> Result<Option<usize>, SipError> {
    let Some((end, sep)) = header_end(buf) else {
        if buf.len() > MAX_HEADER_BLOCK {
            return Err(SipError::HeaderTooLarge);
        }
        return Ok(None);
    };
    if end > MAX_HEADER_BLOCK {
        return Err(SipError::HeaderTooLarge);
    }
    let head = String::from_utf8_lossy(&buf[..end]);
    let body = content_length(&head)?.unwrap_or(0);
    let total = end + sep + body;
    if total > MAX_MESSAGE {
        return Err(SipError::TooLarge);
    }
    Ok((buf.len() >= total).then_some(total))
}

/// Parse one SIP message (datagram or a framed stream message).
pub fn parse(data: &[u8]) -> Result<SipMessage, SipError> {
    if data.len() > MAX_MESSAGE {
        return Err(SipError::TooLarge);
    }
    let data = &data[leading_crlf(data)..];
    if data.is_empty() {
        return Err(SipError::Empty);
    }
    let (end, sep) = header_end(data).unwrap_or((data.len(), 0));
    if end > MAX_HEADER_BLOCK {
        return Err(SipError::HeaderTooLarge);
    }
    let head = String::from_utf8_lossy(&data[..end]);
    let mut lines = head.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let first = lines.next().unwrap_or_default().trim();
    let start = parse_start_line(first)?;

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.starts_with([' ', '\t']) {
            // Folded continuation of the previous header.
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
            continue;
        }
        if headers.len() >= MAX_HEADERS {
            break;
        }
        if let Some((n, v)) = line.split_once(':') {
            headers.push((n.trim().to_string(), v.trim().to_string()));
        }
    }

    let mut body = data[(end + sep).min(data.len())..].to_vec();
    let msg_len = content_length(&head).ok().flatten();
    if let Some(n) = msg_len
        && n < body.len()
    {
        body.truncate(n);
    }
    Ok(SipMessage {
        start,
        headers,
        body,
    })
}

fn parse_start_line(line: &str) -> Result<StartLine, SipError> {
    let bad = || SipError::BadStartLine(line.chars().take(120).collect());
    if let Some(rest) = line.strip_prefix("SIP/2.0 ") {
        let rest = rest.trim_start();
        let (code, reason) = rest.split_once(' ').unwrap_or((rest, ""));
        let code: u16 = code.parse().map_err(|_| bad())?;
        if !(100..=699).contains(&code) {
            return Err(bad());
        }
        return Ok(StartLine::Response {
            code,
            reason: reason.trim().to_string(),
        });
    }
    let mut parts = line.split_whitespace();
    let (Some(method), Some(uri), Some(ver)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(bad());
    };
    if ver != "SIP/2.0" || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(bad());
    }
    Ok(StartLine::Request {
        method: method.to_string(),
        uri: uri.to_string(),
    })
}

/// Random lowercase hex string of `n` bytes (2n characters).
pub fn random_hex(n: usize) -> String {
    let mut rng = rand::rng();
    (0..n)
        .map(|_| format!("{:02x}", rng.random::<u8>()))
        .collect()
}

/// A fresh RFC 3261 branch.
pub fn new_branch() -> String {
    format!("{BRANCH_COOKIE}{}", random_hex(10))
}

/// Host part for a Via or URI: IPv6 addresses go in brackets.
pub fn host_for_uri(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// Host text for a name or address the user typed: brackets for IPv6.
pub fn host_text(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(ip) => host_for_uri(ip),
        Err(_) => host.to_string(),
    }
}

/// `host:port` for a socket address, bracketing IPv6.
pub fn sent_by(addr: SocketAddr) -> String {
    format!("{}:{}", host_for_uri(addr.ip()), addr.port())
}

/// What to put in an outgoing request.
#[derive(Debug, Clone)]
pub struct RequestSpec {
    pub method: String,
    pub uri: String,
    pub transport: Transport,
    /// Local address for Via sent-by and Contact.
    pub local: SocketAddr,
    pub branch: String,
    pub from: String,
    pub from_tag: String,
    pub to: String,
    pub call_id: String,
    pub cseq: u32,
    /// Contact URI without angle brackets, if one is sent.
    pub contact: Option<String>,
    pub extra: Vec<(String, String)>,
    /// (content type, body).
    pub body: Option<(String, String)>,
}

impl RequestSpec {
    /// A request with fresh Call-ID, tag and branch.
    pub fn new(method: &str, uri: &str, transport: Transport, local: SocketAddr) -> Self {
        RequestSpec {
            method: method.to_string(),
            uri: uri.to_string(),
            transport,
            local,
            branch: new_branch(),
            from: String::new(),
            from_tag: random_hex(6),
            to: String::new(),
            call_id: format!("{}@net3po", random_hex(12)),
            cseq: 1,
            contact: None,
            extra: Vec::new(),
            body: None,
        }
    }

    /// The Via value this request carries.
    pub fn via(&self) -> String {
        format!(
            "SIP/2.0/{} {};branch={};rport",
            self.transport.via_name(),
            sent_by(self.local),
            self.branch
        )
    }

    /// Serialize with CRLF line endings and a correct Content-Length.
    pub fn build(&self) -> String {
        let mut s = String::with_capacity(512);
        s.push_str(&format!("{} {} SIP/2.0\r\n", self.method, self.uri));
        s.push_str(&format!("Via: {}\r\n", self.via()));
        s.push_str("Max-Forwards: 70\r\n");
        s.push_str(&format!("From: <{}>;tag={}\r\n", self.from, self.from_tag));
        s.push_str(&format!("To: <{}>\r\n", self.to));
        s.push_str(&format!("Call-ID: {}\r\n", self.call_id));
        s.push_str(&format!("CSeq: {} {}\r\n", self.cseq, self.method));
        if let Some(c) = &self.contact {
            s.push_str(&format!("Contact: <{c}>\r\n"));
        }
        for (n, v) in &self.extra {
            s.push_str(&format!("{n}: {v}\r\n"));
        }
        s.push_str(&format!("User-Agent: {USER_AGENT}\r\n"));
        match &self.body {
            Some((ct, body)) => {
                s.push_str(&format!("Content-Type: {ct}\r\n"));
                s.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
                s.push_str(body);
            }
            None => s.push_str("Content-Length: 0\r\n\r\n"),
        }
        s
    }
}

/// Text for display: CRLF shown as plain newlines, other control bytes and
/// invalid UTF-8 escaped so nothing hostile reaches the UI as raw bytes.
pub fn display_escape(data: &[u8]) -> String {
    let text = String::from_utf8_lossy(data);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\t' => out.push(c),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Strip a `sip:`/`sips:` scheme and any user part or parameters, leaving
/// `host[:port]`.
pub fn strip_uri(input: &str) -> &str {
    let mut s = input.trim();
    for p in ["sips:", "sip:", "SIPS:", "SIP:"] {
        if let Some(r) = s.strip_prefix(p) {
            s = r;
            break;
        }
    }
    if let Some((_, host)) = s.rsplit_once('@') {
        s = host;
    }
    s.split([';', '?', '>']).next().unwrap_or(s).trim()
}

/// Parse `host`, `host:port`, `[v6]:port`, a bare IPv6 address or a SIP URI.
pub fn parse_target(input: &str) -> Result<(String, Option<u16>), String> {
    let s = strip_uri(input);
    if s.is_empty() {
        return Err("enter a host name or address".into());
    }
    if s.len() > 255 || s.contains(char::is_whitespace) || s.contains('/') {
        return Err(format!("'{s}' is not a valid host"));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok((ip.to_string(), None));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("'{s}': missing ]"))?;
        let ip: IpAddr = h
            .parse()
            .map_err(|_| format!("'{h}' is not an IPv6 address"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(parse_port(p)?),
            None if after.is_empty() => None,
            None => return Err(format!("'{s}' is not a valid host")),
        };
        return Ok((ip.to_string(), port));
    }
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, Some(parse_port(p)?)),
        None => (s, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return Err(format!("'{host}' is not a valid host"));
    }
    Ok((host.trim_end_matches('.').to_string(), port))
}

fn parse_port(p: &str) -> Result<u16, String> {
    match p.parse::<u16>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(format!("'{p}' is not a valid port")),
    }
}

/// True for addresses that stay inside a site: RFC 1918, CGNAT, loopback,
/// link-local, ULA. Used to warn before probing public hosts.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments()[0];
            v6.is_loopback() || (seg & 0xfe00) == 0xfc00 || (seg & 0xffc0) == 0xfe80
        }
    }
}
