//! SIP message parser (RFC 3261 syntax). Tolerant of folded lines, bare LF
//! line ends and compact header names, strict about size: a message is at
//! most 64 KB with at most 128 headers. Everything here reads hostile bytes
//! from a capture, so every lookup is bounds-checked and nothing panics.

use thiserror::Error;

/// Largest SIP message accepted (headers and body).
pub const MAX_MESSAGE: usize = 64 * 1024;
/// Most header lines accepted in one message.
pub const MAX_HEADERS: usize = 128;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SipError {
    #[error("empty message")]
    Empty,
    #[error("message larger than 64 KB")]
    TooLarge,
    #[error("not a SIP request or status line")]
    BadStart,
    #[error("more than 128 header lines")]
    TooManyHeaders,
    #[error("header line without a colon")]
    BadHeader,
    #[error("Content-Length is not a number")]
    BadLength,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartLine {
    Request { method: String, uri: String },
    Response { code: u16, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub start: StartLine,
    /// (canonical name, value) in order. Compact names are expanded.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Content-Length promised more body than the packet carried.
    pub body_truncated: bool,
}

/// Long form for a compact header name (RFC 3261 7.3.3 and extensions).
fn expand(name: &str) -> Option<&'static str> {
    if name.len() != 1 {
        return None;
    }
    Some(match name.as_bytes()[0].to_ascii_lowercase() {
        b'i' => "Call-ID",
        b'v' => "Via",
        b'f' => "From",
        b't' => "To",
        b'm' => "Contact",
        b'l' => "Content-Length",
        b'c' => "Content-Type",
        b'e' => "Content-Encoding",
        b'k' => "Supported",
        b's' => "Subject",
        b'o' => "Event",
        b'r' => "Refer-To",
        b'b' => "Referred-By",
        b'x' => "Session-Expires",
        b'u' => "Allow-Events",
        _ => return None,
    })
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.!%*_+`'~".contains(&b))
}

/// Parse a request or status line.
pub fn parse_start(line: &str) -> Result<StartLine, SipError> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.len() > 8192 {
        return Err(SipError::BadStart);
    }
    if let Some(rest) = line
        .get(..8)
        .filter(|v| v.eq_ignore_ascii_case("SIP/2.0 "))
        .map(|_| &line[8..])
    {
        let (code, reason) = rest.split_once(' ').unwrap_or((rest, ""));
        let code: u16 = code.parse().map_err(|_| SipError::BadStart)?;
        if !(100..=699).contains(&code) {
            return Err(SipError::BadStart);
        }
        return Ok(StartLine::Response {
            code,
            reason: reason.trim().to_string(),
        });
    }
    let mut parts = line.split(' ');
    let (Some(method), Some(uri), Some(ver), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(SipError::BadStart);
    };
    if !is_token(method) || uri.is_empty() || !ver.eq_ignore_ascii_case("SIP/2.0") {
        return Err(SipError::BadStart);
    }
    Ok(StartLine::Request {
        method: method.to_ascii_uppercase(),
        uri: uri.to_string(),
    })
}

/// True when the payload starts with a SIP request or status line.
pub fn looks_sip(p: &[u8]) -> bool {
    let p = &p[..p.len().min(1024)];
    let Some(end) = p.iter().position(|&b| b == b'\n') else {
        return false;
    };
    std::str::from_utf8(&p[..end])
        .ok()
        .is_some_and(|l| parse_start(l).is_ok())
}

/// End of the header block: (index of the blank line, start of the body).
fn head_end(data: &[u8]) -> Option<(usize, usize)> {
    let crlf = data.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = data.windows(2).position(|w| w == b"\n\n");
    match (crlf, lf) {
        (Some(a), Some(b)) if b + 1 < a => Some((b, b + 2)),
        (Some(a), _) => Some((a, a + 4)),
        (None, Some(b)) => Some((b, b + 2)),
        (None, None) => None,
    }
}

fn parse_head(head: &[u8]) -> Result<(StartLine, Vec<(String, String)>), SipError> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r'));
    let start = parse_start(lines.next().ok_or(SipError::Empty)?)?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            // Folded continuation of the previous header.
            let Some(last) = headers.last_mut() else {
                return Err(SipError::BadHeader);
            };
            last.1.push(' ');
            last.1.push_str(line.trim());
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(SipError::BadHeader)?;
        let name = name.trim();
        if !is_token(name) {
            return Err(SipError::BadHeader);
        }
        if headers.len() >= MAX_HEADERS {
            return Err(SipError::TooManyHeaders);
        }
        let name = expand(name)
            .map(str::to_string)
            .unwrap_or_else(|| name.to_string());
        headers.push((name, value.trim().to_string()));
    }
    Ok((start, headers))
}

fn content_length(headers: &[(String, String)]) -> Result<Option<usize>, SipError> {
    match headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("Content-Length"))
    {
        Some((_, v)) => v
            .trim()
            .parse::<usize>()
            .map(Some)
            .map_err(|_| SipError::BadLength),
        None => Ok(None),
    }
}

/// Parse one SIP message from a datagram. Without Content-Length, the rest
/// of the datagram is the body.
pub fn parse(data: &[u8]) -> Result<Message, SipError> {
    let start = data
        .iter()
        .position(|&b| b != b'\r' && b != b'\n')
        .ok_or(SipError::Empty)?;
    let data = &data[start..];
    if data.len() > MAX_MESSAGE {
        return Err(SipError::TooLarge);
    }
    let (head, body) = match head_end(data) {
        Some((h, b)) => (&data[..h], &data[b..]),
        None => (data, &data[data.len()..]),
    };
    let (start, headers) = parse_head(head)?;
    let (body, body_truncated) = match content_length(&headers)? {
        Some(n) if n <= body.len() => (body[..n].to_vec(), false),
        Some(_) => (body.to_vec(), true),
        None => (body.to_vec(), false),
    };
    Ok(Message {
        start,
        headers,
        body,
        body_truncated,
    })
}

/// Result of looking for one message at the front of a TCP byte stream.
#[derive(Debug, PartialEq, Eq)]
pub enum Framed {
    /// A message and the bytes it used (leading keep-alive CRLFs included).
    Message(Box<Message>, usize),
    /// Only keep-alive line ends so far; drop this many bytes.
    Skip(usize),
    NeedMore,
    /// The stream is not SIP or is damaged; drop the buffer.
    Bad(SipError),
}

/// Frame a message at the front of a TCP stream by Content-Length (RFC 3261
/// 18.3: required on stream transports, missing means no body).
pub fn frame(buf: &[u8]) -> Framed {
    let lead = buf
        .iter()
        .position(|&b| b != b'\r' && b != b'\n')
        .unwrap_or(buf.len());
    if lead == buf.len() {
        return if lead == 0 {
            Framed::NeedMore
        } else {
            Framed::Skip(lead)
        };
    }
    let data = &buf[lead..];
    let Some((h, b)) = head_end(data) else {
        if data.len() > MAX_MESSAGE {
            return Framed::Bad(SipError::TooLarge);
        }
        // Reject early when even the first line is not SIP.
        if data.contains(&b'\n') && !looks_sip(data) {
            return Framed::Bad(SipError::BadStart);
        }
        return Framed::NeedMore;
    };
    let (start, headers) = match parse_head(&data[..h]) {
        Ok(x) => x,
        Err(e) => return Framed::Bad(e),
    };
    let cl = match content_length(&headers) {
        Ok(n) => n.unwrap_or(0),
        Err(e) => return Framed::Bad(e),
    };
    let total = b.saturating_add(cl);
    if total > MAX_MESSAGE {
        return Framed::Bad(SipError::TooLarge);
    }
    if data.len() < total {
        return Framed::NeedMore;
    }
    Framed::Message(
        Box::new(Message {
            start,
            headers,
            body: data[b..total].to_vec(),
            body_truncated: false,
        }),
        lead + total,
    )
}

/// The `user` part of a SIP, SIPS or TEL URI inside a header value such as
/// `"Alice" <sip:+15555550100@example.com>;tag=1`.
pub fn uri_user(v: &str) -> String {
    let uri = match (v.find('<'), v.find('>')) {
        (Some(a), Some(b)) if b > a => &v[a + 1..b],
        _ => v.split(';').next().unwrap_or(v),
    };
    let uri = uri.trim();
    let rest = ["sip:", "sips:", "tel:"]
        .iter()
        .find_map(|s| {
            uri.get(..s.len())
                .filter(|p| p.eq_ignore_ascii_case(s))
                .map(|_| &uri[s.len()..])
        })
        .unwrap_or(uri);
    match rest.find('@') {
        Some(i) => rest[..i].split(';').next().unwrap_or("").to_string(),
        None if uri.to_ascii_lowercase().starts_with("tel:") => {
            rest.split(';').next().unwrap_or("").to_string()
        }
        None => String::new(),
    }
}

/// The host part of a SIP URI in a header value (no port, IPv6 brackets
/// removed).
pub fn uri_host(v: &str) -> Option<String> {
    let uri = match (v.find('<'), v.find('>')) {
        (Some(a), Some(b)) if b > a => &v[a + 1..b],
        _ => v.split(';').next().unwrap_or(v),
    };
    let after = match uri.find('@') {
        Some(i) => &uri[i + 1..],
        None => uri.split_once(':').map(|x| x.1)?,
    };
    host_of(after)
}

/// Host from `host[:port][;params]`, IPv6 in brackets allowed.
fn host_of(s: &str) -> Option<String> {
    let s = s.trim();
    if let Some(r) = s.strip_prefix('[') {
        return r.split(']').next().map(str::to_string);
    }
    let h = s.split([';', '>', ':', ' ', '?']).next()?.trim();
    (!h.is_empty()).then(|| h.to_string())
}

/// Value of `;name=value` in a header, case-insensitive name.
pub fn param(v: &str, name: &str) -> Option<String> {
    // Parameters after the closing `>` when there is one.
    let tail = v.rfind('>').map(|i| &v[i + 1..]).unwrap_or(v);
    tail.split(';').skip(1).find_map(|p| {
        let (k, val) = p.split_once('=').unwrap_or((p, ""));
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| val.trim().trim_matches('"').to_string())
    })
}

impl Message {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn is_request(&self) -> bool {
        matches!(self.start, StartLine::Request { .. })
    }

    pub fn method(&self) -> Option<&str> {
        match &self.start {
            StartLine::Request { method, .. } => Some(method),
            _ => None,
        }
    }

    pub fn code(&self) -> Option<u16> {
        match &self.start {
            StartLine::Response { code, .. } => Some(*code),
            _ => None,
        }
    }

    pub fn call_id(&self) -> Option<&str> {
        self.header("Call-ID").filter(|v| !v.is_empty())
    }

    /// CSeq number and method.
    pub fn cseq(&self) -> Option<(u32, String)> {
        let v = self.header("CSeq")?;
        let mut it = v.split_whitespace();
        let n = it.next()?.parse().ok()?;
        let m = it.next()?.to_ascii_uppercase();
        Some((n, m))
    }

    /// First Via entry (headers can be repeated or comma-separated).
    pub fn top_via(&self) -> Option<&str> {
        self.header("Via")
            .and_then(|v| v.split(',').next())
            .map(str::trim)
    }

    pub fn branch(&self) -> Option<String> {
        self.top_via().and_then(|v| param(v, "branch"))
    }

    /// Host in the top Via's sent-by.
    pub fn via_host(&self) -> Option<String> {
        let v = self.top_via()?;
        let sent_by = v.split_whitespace().nth(1)?;
        host_of(sent_by)
    }

    pub fn contact_host(&self) -> Option<String> {
        self.header("Contact")
            .filter(|v| v.trim() != "*")
            .and_then(uri_host)
    }

    pub fn to_tag(&self) -> Option<String> {
        self.header("To").and_then(|v| param(v, "tag"))
    }

    pub fn content_type(&self) -> Option<&str> {
        self.header("Content-Type")
    }

    /// The SDP body, when there is one.
    pub fn sdp(&self) -> Option<String> {
        if self.body.is_empty() {
            return None;
        }
        let ct = self.content_type().unwrap_or("").to_ascii_lowercase();
        if ct.contains("application/sdp") {
            return Some(String::from_utf8_lossy(&self.body).into_owned());
        }
        if ct.starts_with("multipart/") {
            // Find the SDP part in a multipart body (SIP-I, ISUP attachments).
            let text = String::from_utf8_lossy(&self.body);
            let lower = text.to_ascii_lowercase();
            let at = lower.find("application/sdp")?;
            let rest = &text[at..];
            let start = rest
                .find("\r\n\r\n")
                .map(|i| i + 4)
                .or_else(|| rest.find("\n\n").map(|i| i + 2))?;
            let body = &rest[start..];
            let end = body.find("\n--").unwrap_or(body.len());
            return Some(body[..end].to_string());
        }
        None
    }

    /// Short label for a ladder arrow: method, or code and reason.
    pub fn label(&self) -> String {
        match &self.start {
            StartLine::Request { method, .. } => method.clone(),
            StartLine::Response { code, reason } => format!("{code} {reason}").trim().to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVITE: &str = "INVITE sip:+15555550101@example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK776asdhds;rport\r\n\
Max-Forwards: 70\r\n\
To: <sip:+15555550101@example.com>\r\n\
From: \"Alice\" <sip:+15555550100@example.com>;tag=1928301774\r\n\
Call-ID: a84b4c76e66710@192.0.2.10\r\n\
CSeq: 314159 INVITE\r\n\
Contact: <sip:alice@192.0.2.10:5060>\r\n\
Content-Type: application/sdp\r\n\
Content-Length: 4\r\n\r\nv=0\n";

    #[test]
    fn request() {
        let m = parse(INVITE.as_bytes()).unwrap();
        assert_eq!(m.method(), Some("INVITE"));
        assert_eq!(m.call_id(), Some("a84b4c76e66710@192.0.2.10"));
        assert_eq!(m.cseq(), Some((314159, "INVITE".into())));
        assert_eq!(m.branch().as_deref(), Some("z9hG4bK776asdhds"));
        assert_eq!(m.via_host().as_deref(), Some("192.0.2.10"));
        assert_eq!(m.contact_host().as_deref(), Some("192.0.2.10"));
        assert_eq!(uri_user(m.header("From").unwrap()), "+15555550100");
        assert_eq!(uri_user(m.header("To").unwrap()), "+15555550101");
        assert_eq!(m.body, b"v=0\n");
        assert_eq!(m.sdp().as_deref(), Some("v=0\n"));
        assert!(m.to_tag().is_none());
        assert!(!m.body_truncated);
    }

    #[test]
    fn response_compact_and_folded() {
        let raw = "SIP/2.0 486 Busy Here\r\n\
v: SIP/2.0/TCP [2001:db8::1]:5060;branch=z9hG4bKx\r\n\
f: <sip:a@example.com>;tag=a\r\n\
t: <sip:b@example.com>\r\n ;tag=b\r\n\
i: abc\r\n\
CSeq: 2 INVITE\r\n\
m: <sip:b@[2001:db8::2]:5062>\r\n\
l: 0\r\n\r\n";
        let m = parse(raw.as_bytes()).unwrap();
        assert_eq!(m.code(), Some(486));
        assert_eq!(m.label(), "486 Busy Here");
        assert_eq!(m.call_id(), Some("abc"));
        assert_eq!(m.to_tag().as_deref(), Some("b"));
        assert_eq!(m.via_host().as_deref(), Some("2001:db8::1"));
        assert_eq!(m.contact_host().as_deref(), Some("2001:db8::2"));
        assert!(m.body.is_empty());
    }

    #[test]
    fn uris() {
        assert_eq!(
            uri_user("<tel:+15555550100;phone-context=x>"),
            "+15555550100"
        );
        assert_eq!(uri_user("sip:bob@example.com;transport=udp"), "bob");
        assert_eq!(uri_user("<sip:example.com>"), "");
        assert_eq!(
            uri_host("<sip:bob@198.51.100.7:5070;ob>").as_deref(),
            Some("198.51.100.7")
        );
        assert_eq!(param("<sip:a@b;lr>;tag=99", "tag").as_deref(), Some("99"));
    }

    #[test]
    fn bad_input() {
        assert_eq!(parse(b""), Err(SipError::Empty));
        assert_eq!(parse(b"\r\n\r\n"), Err(SipError::Empty));
        assert_eq!(parse(b"GET / HTTP/1.1\r\n\r\n"), Err(SipError::BadStart));
        assert_eq!(parse(b"SIP/2.0 99 Low\r\n\r\n"), Err(SipError::BadStart));
        assert_eq!(parse(b"SIP/2.0 abc\r\n\r\n"), Err(SipError::BadStart));
        assert_eq!(
            parse(b"OPTIONS sip:x SIP/2.0\r\nno colon here\r\n\r\n"),
            Err(SipError::BadHeader)
        );
        assert_eq!(
            parse(b"OPTIONS sip:x SIP/2.0\r\n folded first\r\n\r\n"),
            Err(SipError::BadHeader)
        );
        assert_eq!(
            parse(b"OPTIONS sip:x SIP/2.0\r\nContent-Length: lots\r\n\r\n"),
            Err(SipError::BadLength)
        );
        let many: String = (0..200).map(|i| format!("X-H{i}: 1\r\n")).collect();
        assert_eq!(
            parse(format!("OPTIONS sip:x SIP/2.0\r\n{many}\r\n").as_bytes()),
            Err(SipError::TooManyHeaders)
        );
        let big = vec![b'a'; MAX_MESSAGE + 1];
        assert_eq!(parse(&big), Err(SipError::TooLarge));
        // Content-Length longer than the datagram: kept, marked truncated.
        let m = parse(b"MESSAGE sip:x SIP/2.0\r\nl: 50\r\n\r\nhi").unwrap();
        assert!(m.body_truncated);
        // Truncations and garbage never panic.
        let raw = INVITE.as_bytes();
        for n in 0..raw.len() {
            let _ = parse(&raw[..n]);
            let _ = frame(&raw[..n]);
            let _ = looks_sip(&raw[..n]);
        }
        let mut x: u32 = 0x1234_5678;
        for _ in 0..2000 {
            let buf: Vec<u8> = (0..(x % 300))
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    (x & 0xff) as u8
                })
                .collect();
            let _ = parse(&buf);
            let _ = frame(&buf);
        }
    }

    #[test]
    fn tcp_framing() {
        let two = format!("\r\n\r\n{INVITE}SIP/2.0 100 Trying\r\nCSeq: 1 INVITE\r\nl: 0\r\n\r\n");
        let b = two.as_bytes();
        let Framed::Message(m, used) = frame(b) else {
            panic!("no message")
        };
        assert_eq!(m.method(), Some("INVITE"));
        let Framed::Message(m2, used2) = frame(&b[used..]) else {
            panic!("no second message")
        };
        assert_eq!(m2.code(), Some(100));
        assert_eq!(used + used2, b.len());
        assert_eq!(frame(&b[..30]), Framed::NeedMore);
        assert_eq!(frame(b"\r\n\r\n"), Framed::Skip(4));
        assert!(matches!(frame(b"HTTP/1.1 200 OK\r\n"), Framed::Bad(_)));
        // Body still on its way.
        let cut = INVITE.len() - 2;
        assert_eq!(frame(&INVITE.as_bytes()[..cut]), Framed::NeedMore);
        assert!(looks_sip(b"SIP/2.0 200 OK\r\n"));
        assert!(looks_sip(b"REGISTER sip:example.com SIP/2.0\r\n"));
        assert!(!looks_sip(b"\x80\x00\x00\x01garbage\n"));
    }
}
