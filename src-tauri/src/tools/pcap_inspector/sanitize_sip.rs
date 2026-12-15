//! SIP and RTP handling for the clean copy ("Keep SIP, scrub it").
//!
//! SIP messages are kept so a carrier or TAC can read the signaling, but
//! rewritten: IP addresses get the same fakes as the packet headers, phone
//! numbers keep their length, separators and leading `+` with keyed fake
//! digits, other user names and display names become `userN`, host names
//! become `hostN.example`, and digest credentials, SDES keys and ICE
//! passwords are blanked. SDP bodies are scrubbed; other bodies (ISUP, XML,
//! multipart) are removed because they cannot be checked.
//!
//! Over UDP the message may change length: Content-Length is fixed here and
//! the caller fixes the IP and UDP lengths and checksum. Over TCP a length
//! change would break the sequence numbers of every later segment in the
//! stream, so the result is fitted to the original length by adding or
//! removing the optional whitespace after header colons (`Via: x` and
//! `Via:x` are the same header). When that cannot absorb the change, or the
//! segment does not hold whole messages, the caller strips the payload.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use sha2::{Digest, Sha256};

/// Most header lines in one message.
const MAX_LINES: usize = 512;
/// Most messages in one TCP segment.
const MAX_MESSAGES: usize = 64;

/// Where fakes come from: the clean copy's session key and mappings.
pub(super) trait Fakes {
    /// The same fake the packet headers get.
    fn ip(&mut self, ip: IpAddr) -> IpAddr;
    /// Fake digits for a digit string, same length.
    fn number(&mut self, digits: &str) -> String;
    /// An alias for a user or display name.
    fn user(&mut self, name: &str) -> String;
    /// An alias for a host or domain name.
    fn host(&mut self, host: &str) -> String;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScrubError {
    /// Not whole, parseable SIP.
    Malformed,
    /// TCP: the rewrite could not keep the original length.
    Length,
}

#[derive(Debug, Default)]
pub(super) struct Scrubbed {
    pub text: Vec<u8>,
    pub messages: u64,
    /// Auth headers, SDES keys, ICE passwords and SDP k= lines blanked.
    pub auth_blanked: u64,
    /// Non-SDP bodies removed.
    pub bodies_removed: u64,
    /// Media endpoints from SDP (original addresses), for finding RTP.
    pub media: Vec<(IpAddr, u16)>,
}

// ------------------------------------------------------------- detection

/// SIP on port 5060, or a payload that starts with a SIP start line.
pub(super) fn is_sip(p: &[u8], sport: u16, dport: u16) -> bool {
    !p.is_empty() && (sport == 5060 || dport == 5060 || starts_like_sip(p))
}

fn starts_like_sip(p: &[u8]) -> bool {
    let Some(e) = p.iter().take(2048).position(|&c| c == b'\n') else {
        return false;
    };
    let l = &p[..e];
    is_start_line(l.strip_suffix(b"\r").unwrap_or(l))
}

fn starts_ci(h: &[u8], n: &[u8]) -> bool {
    h.len() >= n.len() && h[..n.len()].eq_ignore_ascii_case(n)
}

fn is_start_line(l: &[u8]) -> bool {
    if l.starts_with(b"SIP/2.0 ") {
        return true;
    }
    let Some(rest) = l.strip_suffix(b" SIP/2.0") else {
        return false;
    };
    let Some(sp) = rest.iter().position(|&c| c == b' ') else {
        return false;
    };
    let (method, uri) = (&rest[..sp], &rest[sp + 1..]);
    (2..=16).contains(&method.len())
        && method.iter().all(|c| c.is_ascii_uppercase())
        && [b"sip:".as_slice(), b"sips:", b"tel:"]
            .iter()
            .any(|s| starts_ci(uri, s))
}

/// Length of the RTP header (with CSRCs and extension) at the start of a
/// UDP payload, when the payload is shaped like RTP and not RTCP.
pub(super) fn rtp_header_len(p: &[u8]) -> Option<usize> {
    if p.len() < 12 || p[0] >> 6 != 2 || (72..=76).contains(&(p[1] & 0x7f)) {
        return None;
    }
    let mut hl = 12 + 4 * usize::from(p[0] & 0x0f);
    if p[0] & 0x10 != 0 {
        let words = u16::from_be_bytes([*p.get(hl + 2)?, *p.get(hl + 3)?]);
        hl += 4 + 4 * usize::from(words);
    }
    (hl <= p.len()).then_some(hl)
}

/// RTP not announced in a captured SDP: an audio payload type between even
/// high ports. Used only to zero payloads, never to keep them.
pub(super) fn rtp_likely(p: &[u8], sport: u16, dport: u16) -> bool {
    let Some(&pt) = p.get(1) else {
        return false;
    };
    let pt = pt & 0x7f;
    let audio = matches!(pt, 0 | 3 | 4 | 8 | 9 | 13 | 18) || (96..=127).contains(&pt);
    let port = |x: u16| x >= 1024 && x.is_multiple_of(2) && !matches!(x, 4500 | 5060);
    audio && port(sport) && port(dport)
}

// ------------------------------------------------------------- fakes

/// Keyed fake digits for `digits` (same length). `attempt` gives another
/// candidate when the first collides.
pub(super) fn fake_digits(secret: &[u8], digits: &str, attempt: u32) -> String {
    let mut out = String::with_capacity(digits.len());
    let mut block = 0u32;
    while out.len() < digits.len() {
        let mut h = Sha256::new();
        h.update(secret);
        h.update(b"sip-number");
        h.update(attempt.to_be_bytes());
        h.update(block.to_be_bytes());
        h.update(digits.as_bytes());
        for b in h.finalize() {
            if out.len() == digits.len() {
                break;
            }
            // 250 is a multiple of 10: no bias.
            if b < 250 {
                out.push(char::from(b'0' + b % 10));
            }
        }
        block += 1;
    }
    out
}

/// A short keyed tag, for aliases once the mapping table is full.
pub(super) fn keyed_tag(secret: &[u8], kind: &str, s: &str) -> String {
    let mut h = Sha256::new();
    h.update(secret);
    h.update(kind.as_bytes());
    h.update(s.as_bytes());
    h.finalize()[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn phone_like(s: &str) -> bool {
    s.bytes().any(|c| c.is_ascii_digit())
        && s.bytes()
            .all(|c| c.is_ascii_digit() || b"+-.()*# ".contains(&c))
}

/// Names that carry meaning (privacy, withheld numbers) and no identity.
const KEEP_USERS: &[&str] = &[
    "anonymous",
    "unknown",
    "restricted",
    "unavailable",
    "private",
];

/// Replace every digit in `s`, as one number, keeping everything else.
fn fake_digits_in(s: &str, f: &mut impl Fakes) -> String {
    let digits: String = s.chars().filter(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return s.to_string();
    }
    let fake = f.number(&digits);
    let mut it = fake.chars();
    s.chars()
        .map(|c| {
            if c.is_ascii_digit() {
                it.next().unwrap_or('0')
            } else {
                c
            }
        })
        .collect()
}

/// A user part or display name: numbers get fake digits, names an alias.
fn fake_user(u: &str, f: &mut impl Fakes) -> String {
    if u.trim().is_empty() || KEEP_USERS.iter().any(|k| u.eq_ignore_ascii_case(k)) {
        return u.to_string();
    }
    if phone_like(u) {
        fake_digits_in(u, f)
    } else {
        f.user(u)
    }
}

fn host_is_name(h: &str) -> bool {
    !h.is_empty()
        && h.bytes().any(|c| c.is_ascii_alphabetic())
        && h.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
        && h.parse::<IpAddr>().is_err()
        && !h.eq_ignore_ascii_case("localhost")
        && !h.to_ascii_lowercase().ends_with(".invalid")
}

// ------------------------------------------------------------- text edits

type Span = (usize, usize, String);

/// Apply non-overlapping replacements.
fn splice(s: &str, mut spans: Vec<Span>) -> String {
    spans.sort_by_key(|x| x.0);
    let mut out = String::with_capacity(s.len() + 16);
    let mut at = 0;
    for (a, b, r) in spans {
        if a < at {
            continue;
        }
        out.push_str(&s[at..a]);
        out.push_str(&r);
        at = b;
    }
    out.push_str(&s[at..]);
    out
}

fn is_ipc(c: u8) -> bool {
    c.is_ascii_hexdigit() || c == b':' || c == b'.'
}

/// Replace every IPv4 and IPv6 address in `s`.
fn replace_ips(s: &str, f: &mut impl Fakes) -> String {
    let b = s.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !is_ipc(b[i]) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < b.len() && is_ipc(b[j]) {
            j += 1;
        }
        let left = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        let right = j == b.len() || !b[j].is_ascii_alphanumeric();
        if left && right {
            ip_spans(s, i, j, f, &mut spans);
        }
        i = j;
    }
    splice(s, spans)
}

fn ip_spans(s: &str, i: usize, e: usize, f: &mut impl Fakes, spans: &mut Vec<Span>) {
    let t = &s[i..e];
    if t.matches(':').count() >= 2
        && let Ok(ip) = t.parse::<Ipv6Addr>()
    {
        spans.push((i, e, f.ip(IpAddr::V6(ip)).to_string()));
        return;
    }
    // IPv4, alone or with a ":port".
    let mut at = i;
    for piece in t.split(':') {
        let p = piece.trim_end_matches('.');
        if let Ok(ip) = p.parse::<Ipv4Addr>() {
            spans.push((at, at + p.len(), f.ip(IpAddr::V4(ip)).to_string()));
        }
        at += piece.len() + 1;
    }
}

/// Characters that end a URI's user and host parts.
const URI_END: &[u8] = b" \t<>,\"?\r\n";

/// Replace user parts and host names in every sip:, sips: and tel: URI.
fn scrub_uris(s: &str, f: &mut impl Fakes) -> String {
    let b = s.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let boundary = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        let scheme = if !boundary {
            0
        } else if starts_ci(&b[i..], b"sips:") {
            5
        } else if starts_ci(&b[i..], b"sip:") || starts_ci(&b[i..], b"tel:") {
            4
        } else {
            0
        };
        if scheme == 0 {
            i += 1;
            continue;
        }
        let tel = b[i] | 0x20 == b't';
        let start = i + scheme;
        let end = start
            + b[start..]
                .iter()
                .position(|c| URI_END.contains(c))
                .unwrap_or(b.len() - start);
        if tel {
            tel_spans(s, start, end, f, &mut spans);
        } else {
            sip_spans(s, start, end, f, &mut spans);
        }
        i = end.max(i + 1);
    }
    splice(s, spans)
}

/// `user;param=value` pieces: the user, and phone-like parameter values
/// (rn=, isub= and similar).
fn user_spans(s: &str, start: usize, end: usize, f: &mut impl Fakes, spans: &mut Vec<Span>) {
    let mut at = start;
    for (n, piece) in s[start..end].split(';').enumerate() {
        if n == 0 {
            if !piece.is_empty() {
                spans.push((at, at + piece.len(), fake_user(piece, f)));
            }
        } else if let Some(eq) = piece.find('=') {
            let v = &piece[eq + 1..];
            let vs = at + eq + 1;
            if phone_like(v) {
                spans.push((vs, vs + v.len(), fake_digits_in(v, f)));
            } else if host_is_name(v) && piece[..eq].eq_ignore_ascii_case("phone-context") {
                spans.push((vs, vs + v.len(), f.host(v)));
            }
        }
        at += piece.len() + 1;
    }
}

fn sip_spans(s: &str, start: usize, end: usize, f: &mut impl Fakes, spans: &mut Vec<Span>) {
    let seg = &s[start..end];
    let host_at = match seg.find('@') {
        Some(a) => {
            let userinfo = &seg[..a];
            let (user, pass) = match userinfo.find(':') {
                Some(c) => (&userinfo[..c], Some(start + c + 1)),
                None => (userinfo, None),
            };
            user_spans(s, start, start + user.len(), f, spans);
            if let Some(p) = pass
                && p < start + a
            {
                spans.push((p, start + a, "x".into()));
            }
            start + a + 1
        }
        None => start,
    };
    if host_at >= end || s.as_bytes()[host_at] == b'[' {
        return;
    }
    let he = host_at + s[host_at..end].find([':', ';']).unwrap_or(end - host_at);
    let host = &s[host_at..he];
    if host_is_name(host) {
        spans.push((host_at, he, f.host(host)));
    }
}

fn tel_spans(s: &str, start: usize, end: usize, f: &mut impl Fakes, spans: &mut Vec<Span>) {
    user_spans(s, start, end, f, spans);
}

/// Split a header value into list elements at top-level commas; each with
/// the position of its first top-level `<`.
fn elements(s: &str) -> Vec<(usize, Option<usize>)> {
    let b = s.as_bytes();
    let (mut es, mut q, mut angle, mut lt) = (0, false, 0u32, None);
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if q {
            if c == b'\\' {
                i += 1;
            } else if c == b'"' {
                q = false;
            }
        } else {
            match c {
                b'"' => q = true,
                b'<' => {
                    if angle == 0 && lt.is_none() {
                        lt = Some(i);
                    }
                    angle += 1;
                }
                b'>' => angle = angle.saturating_sub(1),
                b',' if angle == 0 => {
                    out.push((es, lt));
                    es = i + 1;
                    lt = None;
                }
                _ => {}
            }
        }
        i += 1;
    }
    out.push((es, lt));
    out
}

/// Display names before `<uri>` in identity headers.
fn display_names(s: &str, f: &mut impl Fakes) -> String {
    let mut spans = Vec::new();
    for (es, lt) in elements(s) {
        let Some(lt) = lt else { continue };
        let region = &s[es..lt];
        let t = region.trim();
        if t.is_empty() {
            continue;
        }
        let abs = es + (region.len() - region.trim_start().len());
        if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
            let inner = &t[1..t.len() - 1];
            if !inner.trim().is_empty() {
                spans.push((abs + 1, abs + t.len() - 1, fake_user(inner, f)));
            }
        } else {
            spans.push((abs, abs + t.len(), fake_user(t, f)));
        }
    }
    splice(s, spans)
}

fn find_ci(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w.eq_ignore_ascii_case(n))
}

/// Host names in Via sent-by.
fn via_hosts(s: &str, f: &mut impl Fakes) -> String {
    let b = s.as_bytes();
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some(p) = find_ci(&b[from..], b"SIP/2.0/") {
        let mut i = from + p + 8;
        while i < b.len() && b[i].is_ascii_alphanumeric() {
            i += 1;
        }
        while i < b.len() && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        if i < b.len() && b[i] != b'[' {
            let he = i + b[i..]
                .iter()
                .position(|c| b":; ,\t".contains(c))
                .unwrap_or(b.len() - i);
            let h = &s[i..he];
            if host_is_name(h) {
                spans.push((i, he, f.host(h)));
            }
        }
        from = i;
    }
    splice(s, spans)
}

/// The host after `@` in a Call-ID.
fn callid_host(s: &str, f: &mut impl Fakes) -> String {
    let Some(a) = s.rfind('@') else {
        return s.to_string();
    };
    let hs = a + 1;
    let he = hs + s[hs..].find(char::is_whitespace).unwrap_or(s.len() - hs);
    let h = &s[hs..he];
    if host_is_name(h) {
        splice(s, vec![(hs, he, f.host(h))])
    } else {
        s.to_string()
    }
}

/// Parameters whose values could be used to crack or replay credentials.
const SECRET_PARAMS: &[&str] = &["response", "nonce", "cnonce", "nextnonce", "rspauth"];

/// Digest: blank the secret parameters and replace the user name and realm.
/// Other schemes (Basic, Bearer): drop everything after the scheme.
fn auth(v: &str, info: bool, f: &mut impl Fakes) -> String {
    let lead = v.len() - v.trim_start().len();
    let mut i = lead;
    if !info {
        let t = &v[lead..];
        let se = t.find([' ', '\t']).unwrap_or(t.len());
        if !t[..se].eq_ignore_ascii_case("digest") {
            return v[..lead + se].to_string();
        }
        i = lead + se;
    }
    let b = v.as_bytes();
    let mut spans = Vec::new();
    loop {
        while i < b.len() && matches!(b[i], b' ' | b'\t' | b',') {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let ns = i;
        while i < b.len() && !matches!(b[i], b'=' | b',') {
            i += 1;
        }
        let name = v[ns..i].trim().to_ascii_lowercase();
        if i >= b.len() || b[i] == b',' {
            continue;
        }
        i += 1;
        while i < b.len() && matches!(b[i], b' ' | b'\t') {
            i += 1;
        }
        let (vs, ve) = if b.get(i) == Some(&b'"') {
            let vs = i + 1;
            let mut k = vs;
            while k < b.len() && b[k] != b'"' {
                if b[k] == b'\\' {
                    k += 1;
                }
                k += 1;
            }
            let ve = k.min(b.len());
            i = (ve + 1).min(b.len());
            (vs, ve)
        } else {
            let vs = i;
            while i < b.len() && !matches!(b[i], b',' | b' ' | b'\t') {
                i += 1;
            }
            (vs, i)
        };
        let val = &v[vs..ve];
        if SECRET_PARAMS.contains(&name.as_str()) {
            if !val.is_empty() {
                spans.push((vs, ve, String::new()));
            }
        } else if name == "username" {
            spans.push((vs, ve, fake_user(val, f)));
        } else if name == "realm" && host_is_name(val) {
            spans.push((vs, ve, f.host(val)));
        }
    }
    splice(v, spans)
}

const AUTH_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "www-authenticate",
    "proxy-authenticate",
    "authentication-info",
];

/// Headers whose values are name-addr lists with display names.
const IDENTITY_HEADERS: &[&str] = &[
    "from",
    "f",
    "to",
    "t",
    "contact",
    "m",
    "p-asserted-identity",
    "p-preferred-identity",
    "remote-party-id",
    "diversion",
    "history-info",
    "refer-to",
    "r",
    "referred-by",
    "b",
    "p-called-party-id",
    "p-associated-uri",
    "reply-to",
    "route",
    "record-route",
    "path",
    "service-route",
];

fn header_value(name: &str, v: &str, f: &mut impl Fakes, out: &mut Scrubbed) -> String {
    let mut v = v.to_string();
    if AUTH_HEADERS.contains(&name) {
        v = auth(&v, name == "authentication-info", f);
        out.auth_blanked += 1;
    }
    v = replace_ips(&v, f);
    v = scrub_uris(&v, f);
    if IDENTITY_HEADERS.contains(&name) {
        v = display_names(&v, f);
    }
    match name {
        "via" | "v" => via_hosts(&v, f),
        "call-id" | "i" => callid_host(&v, f),
        _ => v,
    }
}

// ------------------------------------------------------------- SDP

struct Sdp {
    text: String,
    media: Vec<(IpAddr, u16)>,
    blanked: u64,
}

fn sdp_addr(v: &str) -> Option<IpAddr> {
    v.split_whitespace().nth(2)?.split('/').next()?.parse().ok()
}

fn sdp(body: &str, f: &mut impl Fakes) -> Sdp {
    // Media endpoints, from the original addresses.
    let mut session_c = None;
    let mut media: Vec<(u16, Option<IpAddr>)> = Vec::new();
    for line in body.lines() {
        if let Some(v) = line.strip_prefix("c=") {
            let a = sdp_addr(v);
            match media.last_mut() {
                Some(m) => m.1 = a.or(m.1),
                None => session_c = a,
            }
        } else if let Some(v) = line.strip_prefix("m=") {
            let port = v
                .split_whitespace()
                .nth(1)
                .and_then(|p| p.split('/').next()?.parse().ok())
                .unwrap_or(0);
            media.push((port, None));
        }
    }
    let media = media
        .into_iter()
        .filter(|(p, _)| *p != 0)
        .filter_map(|(p, c)| Some((c.or(session_c)?, p)))
        .collect();
    let mut blanked = 0;
    let mut text = String::with_capacity(body.len() + 16);
    for raw in body.split_inclusive('\n') {
        let line = raw.trim_end_matches(['\r', '\n']);
        text.push_str(&sdp_line(line, f, &mut blanked));
        text.push_str(&raw[line.len()..]);
    }
    Sdp {
        text,
        media,
        blanked,
    }
}

/// Replace every `marker` value (up to `|`, space or end) with `fill`.
fn blank_after(l: &str, marker: &str, fill: char, n: &mut u64) -> String {
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some(p) = l[from..].find(marker) {
        let vs = from + p + marker.len();
        let ve = vs + l[vs..].find(['|', ' ']).unwrap_or(l.len() - vs);
        if ve > vs {
            spans.push((vs, ve, fill.to_string().repeat(ve - vs)));
            *n += 1;
        }
        from = ve.max(vs);
    }
    splice(l, spans)
}

fn sdp_line(line: &str, f: &mut impl Fakes, blanked: &mut u64) -> String {
    if line.starts_with("k=") {
        *blanked += 1;
        return "k=prompt".into();
    }
    if line.starts_with("e=") {
        return "e=user@example.invalid".into();
    }
    if let Some(v) = line.strip_prefix("p=") {
        return format!("p={}", fake_digits_in(v, f));
    }
    let mut l = replace_ips(line, f);
    if (l.starts_with("o=") || l.starts_with("c="))
        && let Some(sp) = l.rfind(' ')
    {
        let hs = sp + 1;
        let he = hs + l[hs..].find('/').unwrap_or(l.len() - hs);
        let h = l[hs..he].to_string();
        if host_is_name(&h) {
            l = splice(&l, vec![(hs, he, f.host(&h))]);
        }
    }
    if l.starts_with("a=crypto:") {
        l = blank_after(&l, "inline:", 'A', blanked);
    } else if l.starts_with("a=ice-pwd:") {
        l = blank_after(&l, "a=ice-pwd:", 'x', blanked);
    }
    scrub_uris(&l, f)
}

// ------------------------------------------------------------- messages

struct Msg {
    start: String,
    headers: Vec<String>,
    eol: &'static str,
    body: String,
}

impl Msg {
    fn len(&self) -> usize {
        self.start.len()
            + self.headers.iter().map(|h| h.len()).sum::<usize>()
            + (self.headers.len() + 2) * self.eol.len()
            + self.body.len()
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.start.as_bytes());
        out.extend_from_slice(self.eol.as_bytes());
        for h in &self.headers {
            out.extend_from_slice(h.as_bytes());
            out.extend_from_slice(self.eol.as_bytes());
        }
        out.extend_from_slice(self.eol.as_bytes());
        out.extend_from_slice(self.body.as_bytes());
    }
}

enum Piece {
    /// Keep-alive line breaks between messages.
    Raw(String),
    Msg(Msg),
}

fn is_cont(l: &str) -> bool {
    l.starts_with([' ', '\t'])
}

/// Parse and scrub one message at the start of `s`; returns it and the
/// bytes it used.
fn parse_one(
    s: &str,
    stream: bool,
    f: &mut impl Fakes,
    out: &mut Scrubbed,
) -> Result<(Msg, usize), ScrubError> {
    use ScrubError::Malformed;
    let (hend, eol) = if let Some(a) = s.find("\r\n\r\n") {
        (a, "\r\n")
    } else if let Some(a) = s.find("\n\n") {
        (a, "\n")
    } else {
        return Err(Malformed);
    };
    let lines: Vec<&str> = s[..hend].split(eol).collect();
    if lines.len() > MAX_LINES || !is_start_line(lines[0].as_bytes()) {
        return Err(Malformed);
    }
    let (mut cl, mut ctype, mut encoded) = (None, String::new(), false);
    for l in &lines[1..] {
        if is_cont(l) {
            continue;
        }
        let c = l.find(':').ok_or(Malformed)?;
        let val = l[c + 1..].trim();
        match l[..c].trim().to_ascii_lowercase().as_str() {
            "content-length" | "l" => cl = Some(val.parse::<usize>().map_err(|_| Malformed)?),
            "content-type" | "c" => ctype = val.to_ascii_lowercase(),
            "content-encoding" | "e" => encoded = !val.eq_ignore_ascii_case("identity"),
            _ => {}
        }
    }
    let body_at = hend + 2 * eol.len();
    let avail = s.len() - body_at;
    let blen = match cl {
        Some(n) if n <= avail && (stream || n == avail) => n,
        None if !stream => avail,
        _ => return Err(Malformed),
    };
    let body = s.get(body_at..body_at + blen).ok_or(Malformed)?;

    let new_body = if body.is_empty() {
        String::new()
    } else if ctype.starts_with("application/sdp") && !encoded {
        let o = sdp(body, f);
        out.media.extend(o.media);
        out.auth_blanked += o.blanked;
        o.text
    } else {
        out.bodies_removed += 1;
        String::new()
    };

    let start = scrub_uris(&replace_ips(lines[0], f), f);
    let mut headers = Vec::with_capacity(lines.len());
    let mut prev = String::new();
    let mut cl_line = None;
    for l in &lines[1..] {
        let (name, cut) = if is_cont(l) {
            (prev.clone(), 0)
        } else {
            let c = l.find(':').ok_or(Malformed)?;
            (l[..c].trim().to_ascii_lowercase(), c + 1)
        };
        if cut > 0 && matches!(name.as_str(), "content-length" | "l") {
            cl_line = Some(headers.len());
        }
        let v = header_value(&name, &l[cut..], f, out);
        headers.push(format!("{}{v}", &l[..cut]));
        prev = name;
    }
    if let Some(i) = cl_line {
        let h = &headers[i];
        let c = h.find(':').unwrap_or(0) + 1;
        let ws = h[c..].len() - h[c..].trim_start().len();
        headers[i] = format!("{}{}", &h[..c + ws], new_body.len());
    }
    out.messages += 1;
    Ok((
        Msg {
            start,
            headers,
            eol,
            body: new_body,
        },
        body_at + blen,
    ))
}

fn pieces_len(pieces: &[Piece]) -> usize {
    pieces
        .iter()
        .map(|p| match p {
            Piece::Raw(s) => s.len(),
            Piece::Msg(m) => m.len(),
        })
        .sum()
}

/// Make the TCP rewrite exactly `target` bytes by adding or removing
/// whitespace after header colons.
fn fit(pieces: &mut [Piece], target: usize) -> Result<(), ScrubError> {
    let len = pieces_len(pieces);
    let lines = pieces.iter_mut().flat_map(|p| match p {
        Piece::Msg(m) => m.headers.iter_mut().filter(|h| !is_cont(h)).collect(),
        Piece::Raw(_) => Vec::new(),
    });
    if len < target {
        let pad = " ".repeat(target - len);
        for h in lines {
            if let Some(c) = h.find(':') {
                h.insert_str(c + 1, &pad);
                return Ok(());
            }
        }
        return Err(ScrubError::Length);
    }
    let mut need = len - target;
    for h in lines {
        if need == 0 {
            break;
        }
        let Some(c) = h.find(':') else { continue };
        let ws = h[c + 1..].len() - h[c + 1..].trim_start_matches([' ', '\t']).len();
        let k = ws.min(need);
        h.replace_range(c + 1..c + 1 + k, "");
        need -= k;
    }
    if need == 0 {
        Ok(())
    } else {
        Err(ScrubError::Length)
    }
}

/// Scrub a SIP payload. `stream`: TCP, where the payload may hold several
/// messages, each must be whole, and the result keeps the original length.
pub(super) fn scrub(p: &[u8], stream: bool, f: &mut impl Fakes) -> Result<Scrubbed, ScrubError> {
    let s = std::str::from_utf8(p).map_err(|_| ScrubError::Malformed)?;
    let mut out = Scrubbed::default();
    let mut pieces = Vec::new();
    let mut rest = s;
    loop {
        let t = rest.trim_start_matches(['\r', '\n']);
        if t.len() < rest.len() {
            pieces.push(Piece::Raw(rest[..rest.len() - t.len()].to_string()));
        }
        rest = t;
        if rest.is_empty() {
            break;
        }
        if out.messages as usize >= MAX_MESSAGES || (!stream && out.messages > 0) {
            return Err(ScrubError::Malformed);
        }
        let (m, used) = parse_one(rest, stream, f, &mut out)?;
        pieces.push(Piece::Msg(m));
        rest = &rest[used..];
    }
    if stream {
        fit(&mut pieces, p.len())?;
    }
    let mut text = Vec::with_capacity(pieces_len(&pieces));
    for piece in &pieces {
        match piece {
            Piece::Raw(r) => text.extend_from_slice(r.as_bytes()),
            Piece::Msg(m) => m.write(&mut text),
        }
    }
    out.text = text;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::packets;
    use super::super::sanitize::{Options, Report, sanitize};
    use super::*;
    use crate::report::fake::{self, FakeKey};
    use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
    use std::collections::HashMap;
    use std::io::Cursor;

    const KEY: &str = "0303030303030303030303030303030303030303030303030303030303030303";
    const A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const B: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    const PBX: [u8; 4] = [192, 0, 2, 10];
    const SBC: [u8; 4] = [198, 51, 100, 20];

    /// Plain mapping for the text-only tests.
    #[derive(Default)]
    struct Map {
        n: HashMap<String, String>,
    }

    impl Fakes for Map {
        fn ip(&mut self, ip: IpAddr) -> IpAddr {
            match ip {
                IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) ^ 0xff)),
                IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) ^ 0xffff)),
            }
        }
        fn number(&mut self, digits: &str) -> String {
            fake_digits(b"k", digits, 0)
        }
        fn user(&mut self, name: &str) -> String {
            let n = self.n.len() + 1;
            self.n
                .entry(name.into())
                .or_insert_with(|| format!("user{n}"))
                .clone()
        }
        fn host(&mut self, host: &str) -> String {
            let n = self.n.len() + 1;
            self.n
                .entry(host.to_ascii_lowercase())
                .or_insert_with(|| format!("host{n}.example"))
                .clone()
        }
    }

    fn opts(strip: bool, sip: bool, rtp_audio: bool) -> Options {
        Options {
            strip_payload: strip,
            sip,
            rtp_audio,
            key: KEY.into(),
            ..Default::default()
        }
    }

    fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
        super::super::core::tests::pcap(frames, 65535)
    }

    fn run(frames: &[Vec<u8>], o: Options) -> (Report, Vec<(Vec<u8>, u32)>) {
        let mut out = Vec::new();
        let r = sanitize(Cursor::new(pcap(frames)), &mut out, &o, |_| true).unwrap();
        let mut pk = Vec::new();
        packets::each_packet(
            Cursor::new(out),
            |p| {
                pk.push((p.data.to_vec(), p.orig));
                true
            },
            |_| true,
        )
        .unwrap();
        (r, pk)
    }

    fn udp4(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ethernet2(A, B)
            .ipv4(src, dst, 64)
            .udp(sp, dp)
            .write(&mut out, payload)
            .unwrap();
        out
    }

    fn tcp4(src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ethernet2(A, B)
            .ipv4(src, dst, 64)
            .tcp(sp, dp, 1000, 64240)
            .write(&mut out, payload)
            .unwrap();
        out
    }

    /// Payload, with IP and L4 checksums and lengths checked.
    fn payload_checked(frame: &[u8]) -> Vec<u8> {
        let s = SlicedPacket::from_ethernet(frame).unwrap();
        match &s.net {
            Some(NetSlice::Ipv4(ip)) => {
                let h = ip.header().to_header();
                assert_eq!(h.calc_header_checksum(), h.header_checksum, "IP checksum");
                assert_eq!(usize::from(h.total_len), frame.len() - 14, "IP length");
                match &s.transport {
                    Some(TransportSlice::Udp(u)) => {
                        assert_eq!(usize::from(u.length()), 8 + u.payload().len());
                        let c = u.to_header().calc_checksum_ipv4(&h, u.payload()).unwrap();
                        assert_eq!(c, u.checksum(), "UDP checksum");
                        u.payload().to_vec()
                    }
                    Some(TransportSlice::Tcp(t)) => {
                        let c = t.to_header().calc_checksum_ipv4(&h, t.payload()).unwrap();
                        assert_eq!(c, t.checksum(), "TCP checksum");
                        t.payload().to_vec()
                    }
                    _ => panic!("no transport"),
                }
            }
            Some(NetSlice::Ipv6(ip)) => {
                let h = ip.header().to_header();
                assert_eq!(usize::from(h.payload_length), frame.len() - 14 - 40);
                let Some(TransportSlice::Udp(u)) = &s.transport else {
                    panic!("no UDP")
                };
                let c = u.to_header().calc_checksum_ipv6(&h, u.payload()).unwrap();
                assert_eq!(c, u.checksum(), "UDP checksum");
                u.payload().to_vec()
            }
            _ => panic!("no IP"),
        }
    }

    fn fake4(ip: [u8; 4]) -> String {
        fake::fake_v4(&FakeKey::from_hex(KEY).unwrap(), Ipv4Addr::from(ip)).to_string()
    }

    fn body_of(text: &str) -> (&str, &str) {
        let at = text.find("\r\n\r\n").unwrap();
        (&text[..at], &text[at + 4..])
    }

    fn content_length(head: &str) -> usize {
        head.lines()
            .find_map(|l| l.strip_prefix("Content-Length:"))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    fn with_body(head: &str, body: &str) -> Vec<u8> {
        format!("{head}Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    const SDP: &str = "v=0\r\n\
        o=- 2890844526 2890844526 IN IP4 192.0.2.10\r\n\
        s=-\r\n\
        c=IN IP4 192.0.2.10\r\n\
        t=0 0\r\n\
        m=audio 49170 RTP/AVP 0 101\r\n\
        a=rtpmap:0 PCMU/8000\r\n\
        a=rtcp:49171 IN IP4 192.0.2.10\r\n\
        a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR|2^20|1:32\r\n";

    fn invite() -> Vec<u8> {
        with_body(
            "INVITE sip:+15555550123@198.51.100.20:5060 SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK776asdhds;rport\r\n\
             Via: SIP/2.0/UDP pbx.example.com;branch=z9hG4bK1\r\n\
             Max-Forwards: 70\r\n\
             From: \"Alice Example\" <sip:+15555550100@pbx.example.com>;tag=1928301774\r\n\
             To: <sip:+15555550123@carrier.example.com>\r\n\
             Call-ID: a84b4c76e66710@pbx.example.com\r\n\
             CSeq: 314159 INVITE\r\n\
             Contact: <sip:+15555550100@192.0.2.10:5060>\r\n\
             P-Asserted-Identity: \"+1 555 555 0100\" <tel:+15555550100>\r\n\
             Content-Type: application/sdp\r\n",
            SDP,
        )
    }

    fn rtp(pt: u8, payload_byte: u8) -> Vec<u8> {
        let mut p = vec![0x80, pt, 0, 1, 0, 0, 0, 160, 0xde, 0xad, 0xbe, 0xef];
        p.extend(std::iter::repeat_n(payload_byte, 160));
        p
    }

    #[test]
    fn invite_over_udp_is_scrubbed_and_consistent() {
        let frames = vec![
            udp4(PBX, SBC, 5060, 5060, &invite()),
            udp4(PBX, SBC, 49170, 30000, &rtp(0, 0x55)),
        ];
        for strip in [true, false] {
            let (r, pk) = run(&frames, opts(strip, true, false));
            assert_eq!((r.packets, r.written), (2, 2));
            assert_eq!(r.sip_messages, 1);
            assert_eq!(r.sip_unparsed, 0);
            let p = payload_checked(&pk[0].0);
            let text = String::from_utf8(p).unwrap();
            let (head, body) = body_of(&text);
            assert_eq!(content_length(head), body.len(), "Content-Length");
            // Wire length follows the new size.
            assert_eq!(pk[0].1 as usize, pk[0].0.len());

            // Header source address and SIP/SDP addresses use the same fake.
            let fpbx = fake4(PBX);
            assert_ne!(fpbx, "192.0.2.10");
            assert_eq!(
                &pk[0].0[26..30],
                &fpbx.parse::<Ipv4Addr>().unwrap().octets()
            );
            assert!(head.contains(&format!("Via: SIP/2.0/UDP {fpbx}:5060;")));
            assert!(head.contains(&format!("@{fpbx}:5060>")));
            assert!(body.contains(&format!("c=IN IP4 {fpbx}\r\n")));
            assert!(body.contains(&format!("IN IP4 {fpbx}\r\n")));
            assert!(body.contains(&format!("a=rtcp:49171 IN IP4 {fpbx}\r\n")));
            assert!(head.contains(&format!("@{}:5060 SIP/2.0", fake4(SBC))));
            for gone in [
                "192.0.2.10:",
                "192.0.2.10\r",
                "198.51.100.20:",
                "5555550100",
                "5555550123",
                "555 555 0100",
                "example.com",
                "Alice",
                "PS1uQCVee",
            ] {
                assert!(!text.contains(gone), "{gone} still in:\n{text}");
            }
            // Numbers keep + and length, and map the same everywhere.
            let from = head.lines().find(|l| l.starts_with("From:")).unwrap();
            let num = &from[from.find("sip:").unwrap() + 4..from.find('@').unwrap()];
            assert_eq!(num.len(), 12);
            assert!(num.starts_with('+'));
            assert!(head.contains(&format!("<sip:{num}@{fpbx}:5060>")));
            assert!(head.contains(&format!("<tel:{num}>")));
            let spaced = format!(
                "\"+{} {} {} {}\"",
                &num[1..2],
                &num[2..5],
                &num[5..8],
                &num[8..]
            );
            assert!(head.contains(&spaced), "display number: {head}");
            assert!(head.contains("From: \"user"));
            assert!(!head.contains("pbx.example.com"));
            assert!(head.contains("Call-ID: a84b4c76e66710@host"));
            assert!(body.contains("inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|2^20|1:32"));
            assert!(r.numbers >= 2);
            assert!(r.auth_blanked >= 1);
            for kind in ["phone", "sip-host", "sip-user", "ip"] {
                assert!(r.mapping.iter().any(|m| m.kind == kind), "{kind}");
            }
            // RTP from the SDP endpoint: header kept, audio zeroed.
            let rp = payload_checked(&pk[1].0);
            assert_eq!(rp.len(), 172);
            assert_eq!(&rp[..12], &rtp(0, 0x55)[..12]);
            assert!(rp[12..].iter().all(|b| *b == 0));
            assert_eq!(r.rtp_zeroed, 1);
        }
    }

    #[test]
    fn rtp_audio_kept_only_for_sdp_streams() {
        let frames = vec![
            udp4(PBX, SBC, 5060, 5060, &invite()),
            udp4(SBC, PBX, 30000, 49170, &rtp(0, 0x55)),
            // Not announced in any SDP: zeroed even when audio is kept.
            udp4(
                [203, 0, 113, 5],
                [203, 0, 113, 6],
                40000,
                40002,
                &rtp(8, 0x66),
            ),
            // Odd ports, not announced: not treated as RTP.
            udp4(
                [203, 0, 113, 5],
                [203, 0, 113, 6],
                40001,
                40003,
                &rtp(8, 0x77),
            ),
        ];
        let (r, pk) = run(&frames, opts(false, true, true));
        assert_eq!((r.rtp_kept, r.rtp_zeroed), (1, 1));
        assert!(payload_checked(&pk[1].0)[12..].iter().all(|b| *b == 0x55));
        assert!(payload_checked(&pk[2].0)[12..].iter().all(|b| *b == 0));
        assert!(payload_checked(&pk[3].0)[12..].iter().all(|b| *b == 0x77));
        // With payload removal on, unknown UDP is still cut to its header.
        let (_, pk) = run(&frames, opts(true, true, true));
        assert_eq!(pk[3].0.len(), 14 + 20 + 8);
        assert_eq!(pk[1].0.len(), frames[1].len());
    }

    #[test]
    fn register_auth_is_blanked() {
        let msg = with_body(
            "REGISTER sip:example.com SIP/2.0\r\n\
             Via: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKnashds7\r\n\
             From: <sip:15555550100@example.com>;tag=a73kszlfl\r\n\
             To: <sip:15555550100@example.com>\r\n\
             Call-ID: 1j9FpLxk3uxtm8tn@192.0.2.10\r\n\
             CSeq: 2 REGISTER\r\n\
             Authorization: Digest username=\"15555550100\", realm=\"example.com\", \
             nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", uri=\"sip:example.com\", \
             response=\"6629fae49393a05397450978507c4ef1\", algorithm=MD5, \
             cnonce=\"0a4f113b\", qop=auth, nc=00000001\r\n",
            "",
        );
        let (r, pk) = run(&[udp4(PBX, SBC, 5060, 5060, &msg)], opts(true, true, false));
        let text = String::from_utf8(payload_checked(&pk[0].0)).unwrap();
        let auth = text
            .lines()
            .find(|l| l.starts_with("Authorization:"))
            .unwrap();
        assert!(auth.contains("response=\"\""), "{auth}");
        assert!(auth.contains("nonce=\"\""));
        assert!(auth.contains("cnonce=\"\""));
        assert!(auth.contains("algorithm=MD5"));
        assert!(auth.contains("qop=auth, nc=00000001"));
        assert!(auth.contains("realm=\"host1.example\""));
        assert!(!text.contains("6629fae4") && !text.contains("dcd98b71"));
        assert!(!text.contains("0a4f113b") && !text.contains("15555550100"));
        // Same user name in From and in the digest.
        let from = text.lines().find(|l| l.starts_with("From:")).unwrap();
        let user = &from[from.find("sip:").unwrap() + 4..from.find('@').unwrap()];
        assert!(auth.contains(&format!("username=\"{user}\"")));
        assert_eq!(r.auth_blanked, 1);
        // Basic credentials are dropped entirely.
        let mut m = Map::default();
        assert_eq!(
            super::auth(" Basic QWxhZGRpbjpvcGVu", false, &mut m),
            " Basic"
        );
    }

    #[test]
    fn tcp_sip_keeps_its_length() {
        let msg = with_body(
            "INVITE sip:+15555550123@carrier.example.com SIP/2.0\r\n\
             Via: SIP/2.0/TCP 192.0.2.10:5060;branch=z9hG4bK74bf9\r\n\
             From: <sip:+15555550100@pbx.example.com>;tag=9fxced76sl\r\n\
             To: <sip:+15555550123@carrier.example.com>\r\n\
             Call-ID: 3848276298220188511@pbx.example.com\r\n\
             CSeq: 1 INVITE\r\n\
             Content-Type: application/sdp\r\n",
            SDP,
        );
        let f = tcp4(PBX, SBC, 40000, 5060, &msg);
        let (r, pk) = run(std::slice::from_ref(&f), opts(true, true, false));
        assert_eq!(r.sip_messages, 1);
        assert_eq!(r.sip_tcp_length, 0);
        assert_eq!(pk[0].0.len(), f.len());
        let text = String::from_utf8(payload_checked(&pk[0].0)).unwrap();
        assert_eq!(text.len(), msg.len());
        let (head, body) = body_of(&text);
        assert_eq!(content_length(head), body.len());
        assert!(!text.contains("example.com") && !text.contains("5555550100"));
        assert!(body.contains(&format!("c=IN IP4 {}\r\n", fake4(PBX))));

        // No whitespace to give back: the payload is stripped instead.
        let tight = b"MESSAGE sip:a@b.c SIP/2.0\r\nTo:<sip:x@y.z>\r\nContent-Length:0\r\n\r\n";
        let f = tcp4(PBX, SBC, 40000, 5060, tight);
        let (r, pk) = run(&[f], opts(false, true, false));
        assert_eq!((r.sip_tcp_length, r.sip_messages), (1, 0));
        assert_eq!(pk[0].0.len(), 14 + 20 + 20);

        // A segment that continues a message is stripped.
        let f = tcp4(PBX, SBC, 40000, 5060, b"a=sendrecv\r\n");
        let (r, pk) = run(&[f], opts(false, true, false));
        assert_eq!(r.sip_unparsed, 1);
        assert_eq!(pk[0].0.len(), 14 + 20 + 20);
    }

    #[test]
    fn tcp_segment_with_two_messages() {
        let one = with_body(
            "SIP/2.0 100 Trying\r\nVia: SIP/2.0/TCP 192.0.2.10;branch=z9hG4bK1\r\nCSeq: 1 INVITE\r\n",
            "",
        );
        let mut seg = one.clone();
        seg.extend_from_slice(b"\r\n\r\n");
        seg.extend_from_slice(&one);
        let mut m = Map::default();
        let s = scrub(&seg, true, &mut m).unwrap();
        assert_eq!(s.messages, 2);
        assert_eq!(s.text.len(), seg.len());
    }

    #[test]
    fn ipv6_sip() {
        let src: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        let dst: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20,
        ];
        let msg = with_body(
            "INVITE sip:+15555550123@[2001:db8::20] SIP/2.0\r\n\
             Via: SIP/2.0/UDP [2001:db8::10]:5060;branch=z9hG4bK6\r\n\
             From: <sip:+15555550100@[2001:db8::10]>;tag=1\r\n\
             To: <sip:+15555550123@[2001:db8::20]>\r\n\
             Content-Type: application/sdp\r\n",
            "v=0\r\no=- 1 1 IN IP6 2001:db8::10\r\ns=-\r\nc=IN IP6 2001:db8::10\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n",
        );
        let mut f = Vec::new();
        PacketBuilder::ethernet2(A, B)
            .ipv6(src, dst, 64)
            .udp(5060, 5060)
            .write(&mut f, &msg)
            .unwrap();
        let (r, pk) = run(&[f], opts(true, true, false));
        assert_eq!(r.sip_messages, 1);
        let text = String::from_utf8(payload_checked(&pk[0].0)).unwrap();
        let fake = fake::fake_v6(&FakeKey::from_hex(KEY).unwrap(), Ipv6Addr::from(src));
        assert_eq!(&pk[0].0[22..38], &fake.octets());
        assert!(text.contains(&format!("Via: SIP/2.0/UDP [{fake}]:5060;")));
        assert!(text.contains(&format!("c=IN IP6 {fake}\r\n")));
        assert!(!text.contains("2001:db8::10"));
        let (head, body) = body_of(&text);
        assert_eq!(content_length(head), body.len());
    }

    #[test]
    fn malformed_sip_is_stripped_not_kept() {
        let mut frames = vec![
            udp4(PBX, SBC, 5060, 5060, b"INVITE garbage\r\nno colon\r\n\r\n"),
            udp4(PBX, SBC, 5060, 5060, &[0xff, 0xfe, 0x00, 0x80, 0x41]),
            // Content-Length longer than the datagram.
            udp4(
                PBX,
                SBC,
                5060,
                5060,
                &with_body("OPTIONS sip:a@b SIP/2.0\r\n", "v=0\r\n")[..40],
            ),
            // Keep-alive.
            udp4(PBX, SBC, 5060, 5060, b"\r\n\r\n"),
        ];
        // Every cut of a real INVITE.
        let inv = invite();
        for n in (1..inv.len()).step_by(7) {
            frames.push(udp4(PBX, SBC, 5060, 5060, &inv[..n]));
            frames.push(tcp4(PBX, SBC, 5060, 40000, &inv[..n]));
        }
        for strip in [true, false] {
            let (r, pk) = run(&frames, opts(strip, true, false));
            assert_eq!(r.written as usize, frames.len());
            assert!(r.sip_unparsed >= 3);
            assert_eq!(pk[0].0.len(), 14 + 20 + 8);
            assert_eq!(pk[1].0.len(), 14 + 20 + 8);
            assert_eq!(pk[2].0.len(), 14 + 20 + 8);
            assert_eq!(payload_checked(&pk[3].0), b"\r\n\r\n");
            for (d, _) in &pk {
                assert!(!d.windows(10).any(|w| w == b"5555550100"));
            }
        }
    }

    #[test]
    fn sip_off_leaves_behaviour_unchanged() {
        let frames = vec![
            udp4(PBX, SBC, 5060, 5060, &invite()),
            udp4(PBX, SBC, 49170, 30000, &rtp(0, 0x55)),
        ];
        let (r, pk) = run(&frames, opts(true, false, false));
        assert_eq!(r.stripped, 2);
        assert_eq!(pk[0].0.len(), 14 + 20 + 8);
        assert_eq!(r.sip_messages + r.rtp_zeroed, 0);
        let (r, pk) = run(&frames, opts(false, false, false));
        assert_eq!(r.stripped, 0);
        assert_eq!(payload_checked(&pk[0].0), invite());
        assert_eq!(payload_checked(&pk[1].0), rtp(0, 0x55));
    }

    #[test]
    fn text_helpers() {
        let mut m = Map::default();
        assert_eq!(
            replace_ips("a 192.0.2.1:5060 b [2001:db8::1] 12:00:00 1.2.3", &mut m),
            "a 192.0.2.254:5060 b [2001:db8::fffe] 12:00:00 1.2.3"
        );
        assert_eq!(
            scrub_uris("<sip:alice:secret@Pbx.Example.com;transport=tcp>", &mut m),
            "<sip:user1:x@host2.example;transport=tcp>"
        );
        assert_eq!(
            scrub_uris("sip:anonymous@anonymous.invalid", &mut m),
            "sip:anonymous@anonymous.invalid"
        );
        let t = scrub_uris("tel:+1-555-555-0100;rn=+15555550199", &mut m);
        assert!(t.starts_with("tel:+") && t.len() == 35, "{t}");
        assert_eq!((&t[6..7], &t[10..11], &t[14..15]), ("-", "-", "-"));
        assert!(t.contains(";rn=+") && !t.contains("5555550"), "{t}");
        assert!(is_sip(b"SIP/2.0 200 OK\r\n", 1, 2));
        assert!(is_sip(b"BYE sips:x@example.com SIP/2.0\r\n", 1, 2));
        assert!(!is_sip(b"GET / HTTP/1.1\r\n", 1, 2));
        assert!(!is_sip(b"", 5060, 5060));
        assert_eq!(rtp_header_len(&rtp(0, 0)), Some(12));
        assert_eq!(
            rtp_header_len(&[0x80, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            None
        );
        let mut x = rtp(0, 0);
        x[0] = 0x92; // two CSRCs and an extension
        x[20..24].copy_from_slice(&[0xbe, 0xde, 0, 1]);
        assert_eq!(rtp_header_len(&x), Some(12 + 8 + 8));
        assert_eq!(fake_digits(b"k", "15555550100", 0).len(), 11);
        assert_eq!(fake_digits(b"k", "123", 0), fake_digits(b"k", "123", 0));
        assert_ne!(fake_digits(b"k", "123", 0), fake_digits(b"j", "123", 0));
    }
}
