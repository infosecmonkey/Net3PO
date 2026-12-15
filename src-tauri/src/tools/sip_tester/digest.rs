//! HTTP digest authentication as SIP uses it (RFC 2617, RFC 7616, RFC 8760):
//! challenge parsing and response computation for MD5, MD5-sess, SHA-256 and
//! SHA-256-sess with qop auth (or none). The password never leaves this
//! module: the inputs returned for display show it as `<password>`.

use md5::Md5;
use serde::Serialize;
use sha2::{Digest, Sha256};

/// A parsed WWW-Authenticate or Proxy-Authenticate digest challenge.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Challenge {
    /// Header the challenge came in.
    pub header: String,
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    /// As sent; empty means MD5.
    pub algorithm: String,
    pub qop: Vec<String>,
    pub stale: bool,
}

/// Digest hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    Md5,
    Md5Sess,
    Sha256,
    Sha256Sess,
}

impl Algo {
    /// Parse an algorithm token; empty means MD5.
    pub fn parse(s: &str) -> Option<Algo> {
        match s.trim().to_ascii_uppercase().as_str() {
            "" | "MD5" => Some(Algo::Md5),
            "MD5-SESS" => Some(Algo::Md5Sess),
            "SHA-256" => Some(Algo::Sha256),
            "SHA-256-SESS" => Some(Algo::Sha256Sess),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Algo::Md5 => "MD5",
            Algo::Md5Sess => "MD5-sess",
            Algo::Sha256 => "SHA-256",
            Algo::Sha256Sess => "SHA-256-sess",
        }
    }

    fn sess(self) -> bool {
        matches!(self, Algo::Md5Sess | Algo::Sha256Sess)
    }

    fn strength(self) -> u8 {
        match self {
            Algo::Sha256 | Algo::Sha256Sess => 2,
            _ => 1,
        }
    }

    /// Lowercase hex digest.
    pub fn hash(self, data: &[u8]) -> String {
        match self {
            Algo::Md5 | Algo::Md5Sess => hex(&Md5::digest(data)),
            Algo::Sha256 | Algo::Sha256Sess => hex(&Sha256::digest(data)),
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Parse `key=value` pairs of an auth header, honoring quoted strings.
fn parse_params(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    loop {
        while matches!(chars.peek(), Some(c) if c.is_whitespace() || *c == ',') {
            chars.next();
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' || c == ',' {
                break;
            }
            key.push(c);
            chars.next();
        }
        if key.trim().is_empty() && chars.peek().is_none() {
            break;
        }
        let mut val = String::new();
        if chars.peek() == Some(&'=') {
            chars.next();
            while matches!(chars.peek(), Some(c) if c.is_whitespace()) {
                chars.next();
            }
            if chars.peek() == Some(&'"') {
                chars.next();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            if let Some(n) = chars.next() {
                                val.push(n);
                            }
                        }
                        '"' => break,
                        _ => val.push(c),
                    }
                }
            } else {
                while let Some(&c) = chars.peek() {
                    if c == ',' {
                        break;
                    }
                    val.push(c);
                    chars.next();
                }
            }
        }
        out.push((key.trim().to_ascii_lowercase(), val.trim().to_string()));
        if out.len() > 64 || chars.peek().is_none() {
            break;
        }
    }
    out
}

/// Parse one challenge header value. Returns None if it is not Digest.
pub fn parse_challenge(header: &str, value: &str) -> Option<Challenge> {
    let v = value.trim();
    let (scheme, rest) = v.split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case("digest") {
        return None;
    }
    let mut ch = Challenge {
        header: header.to_string(),
        ..Default::default()
    };
    for (k, val) in parse_params(rest) {
        match k.as_str() {
            "realm" => ch.realm = val,
            "nonce" => ch.nonce = val,
            "opaque" => ch.opaque = Some(val),
            "algorithm" => ch.algorithm = val,
            "qop" => {
                ch.qop = val
                    .split(',')
                    .map(|q| q.trim().to_ascii_lowercase())
                    .filter(|q| !q.is_empty())
                    .collect()
            }
            "stale" => ch.stale = val.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    Some(ch)
}

/// Pick the strongest challenge we support (SHA-256 over MD5, RFC 8760).
pub fn pick(challenges: &[Challenge]) -> Option<&Challenge> {
    challenges
        .iter()
        .filter_map(|c| Algo::parse(&c.algorithm).map(|a| (a, c)))
        .max_by_key(|(a, _)| a.strength())
        .map(|(_, c)| c)
}

/// Inputs and output of one digest computation, safe to display.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DigestInfo {
    pub algorithm: String,
    pub username: String,
    pub realm: String,
    pub nonce: String,
    pub uri: String,
    pub method: String,
    pub qop: Option<String>,
    pub nc: Option<String>,
    pub cnonce: Option<String>,
    /// `username:realm:<password>` (plus `:nonce:cnonce` for -sess).
    pub ha1_input: String,
    pub ha1: String,
    pub ha2_input: String,
    pub ha2: String,
    pub response_input: String,
    pub response: String,
    /// Header to send (Authorization or Proxy-Authorization) and its value.
    pub header_name: String,
    pub header_value: String,
}

/// Values the client chooses for one response.
pub struct DigestParams<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub method: &'a str,
    pub uri: &'a str,
    pub cnonce: &'a str,
    pub nc: u32,
}

/// Escape a value for a quoted-string.
fn q(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Compute the digest response for a challenge. Only qop=auth (or no qop)
/// is used; auth-int is never chosen for SIP requests without a body.
pub fn compute(ch: &Challenge, p: &DigestParams) -> Result<DigestInfo, String> {
    let algo = Algo::parse(&ch.algorithm)
        .ok_or_else(|| format!("unsupported digest algorithm '{}'", ch.algorithm))?;
    let qop = if ch.qop.iter().any(|q| q == "auth") {
        Some("auth")
    } else if ch.qop.is_empty() {
        None
    } else {
        return Err(format!(
            "server only offers qop {}; only auth is supported",
            ch.qop.join(", ")
        ));
    };
    let nc = format!("{:08x}", p.nc);

    let base = format!("{}:{}:{}", p.username, ch.realm, p.password);
    let shown = format!("{}:{}:<password>", p.username, ch.realm);
    let (ha1, ha1_input) = if algo.sess() {
        let inner = algo.hash(base.as_bytes());
        let ha1 = algo.hash(format!("{inner}:{}:{}", ch.nonce, p.cnonce).as_bytes());
        (ha1, format!("H({shown}):{}:{}", ch.nonce, p.cnonce))
    } else {
        (algo.hash(base.as_bytes()), shown)
    };
    let ha2_input = format!("{}:{}", p.method, p.uri);
    let ha2 = algo.hash(ha2_input.as_bytes());
    let response_input = match qop {
        Some(qop) => format!("{ha1}:{}:{nc}:{}:{qop}:{ha2}", ch.nonce, p.cnonce),
        None => format!("{ha1}:{}:{ha2}", ch.nonce),
    };
    let response = algo.hash(response_input.as_bytes());

    let mut value = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\", algorithm={}",
        q(p.username),
        q(&ch.realm),
        q(&ch.nonce),
        q(p.uri),
        response,
        algo.name()
    );
    if let Some(qop) = qop {
        value.push_str(&format!(", cnonce=\"{}\", qop={qop}, nc={nc}", q(p.cnonce)));
    }
    if let Some(o) = &ch.opaque {
        value.push_str(&format!(", opaque=\"{}\"", q(o)));
    }
    let header_name = if ch.header.eq_ignore_ascii_case("proxy-authenticate") {
        "Proxy-Authorization"
    } else {
        "Authorization"
    };
    Ok(DigestInfo {
        algorithm: algo.name().to_string(),
        username: p.username.to_string(),
        realm: ch.realm.clone(),
        nonce: ch.nonce.clone(),
        uri: p.uri.to_string(),
        method: p.method.to_string(),
        qop: qop.map(str::to_string),
        nc: qop.map(|_| nc.clone()),
        cnonce: qop.map(|_| p.cnonce.to_string()),
        ha1_input,
        ha1,
        ha2_input,
        ha2,
        response_input,
        response,
        header_name: header_name.to_string(),
        header_value: value,
    })
}
