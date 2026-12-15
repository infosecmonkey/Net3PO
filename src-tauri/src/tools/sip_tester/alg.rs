//! Via parsing and comparison (ALG and NAT detection from the echoed Via), and
//! the line diff of a request against the copy a reflector echoed back.

use serde::Serialize;
use similar::{Algorithm, DiffTag, capture_diff_slices};

use super::message::canonical_name;

/// One parsed Via value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Via {
    /// Transport token, upper case ("UDP", "TCP", "TLS").
    pub transport: String,
    pub host: String,
    pub port: Option<u16>,
    /// Parameters in order; names lowercased.
    pub params: Vec<(String, Option<String>)>,
}

impl Via {
    /// Value of a parameter: Some("") for a flag such as a bare `rport`.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_deref().unwrap_or(""))
    }
}

impl std::fmt::Display for Via {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        write!(f, "SIP/2.0/{} {host}", self.transport)?;
        if let Some(p) = self.port {
            write!(f, ":{p}")?;
        }
        for (n, v) in &self.params {
            match v {
                Some(v) => write!(f, ";{n}={v}")?,
                None => write!(f, ";{n}")?,
            }
        }
        Ok(())
    }
}

impl Via {
    /// Set a parameter, replacing an existing one of the same name.
    pub fn set_param(&mut self, name: &str, value: &str) {
        match self.params.iter_mut().find(|(n, _)| n == name) {
            Some(p) => p.1 = Some(value.to_string()),
            None => self
                .params
                .push((name.to_string(), Some(value.to_string()))),
        }
    }
}

/// Parse a single Via value such as
/// `SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bK1;rport`.
pub fn parse_via(value: &str) -> Option<Via> {
    // Drop comments and tolerate spaces around the slashes.
    let v: String = {
        let no_comment = match value.find('(') {
            Some(i) => &value[..i],
            None => value,
        };
        let mut s = no_comment.trim().to_string();
        while s.contains(" /") || s.contains("/ ") {
            s = s.replace(" /", "/").replace("/ ", "/");
        }
        s
    };
    let (proto, rest) = v.split_once(char::is_whitespace)?;
    let mut parts = proto.split('/');
    let (name, ver, transport) = (parts.next()?, parts.next()?, parts.next()?);
    if !name.eq_ignore_ascii_case("SIP") || ver != "2.0" {
        return None;
    }
    let mut segs = rest.split(';');
    let sent_by = segs.next()?.trim();
    let (host, port) = split_host_port(sent_by)?;
    let params = segs
        .map(|p| {
            let p = p.trim();
            match p.split_once('=') {
                Some((n, v)) => (
                    n.trim().to_ascii_lowercase(),
                    Some(v.trim().trim_matches('"').to_string()),
                ),
                None => (p.to_ascii_lowercase(), None),
            }
        })
        .filter(|(n, _)| !n.is_empty())
        .collect();
    Some(Via {
        transport: transport.to_ascii_uppercase(),
        host,
        port,
        params,
    })
}

fn split_host_port(s: &str) -> Option<(String, Option<u16>)> {
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse().ok()?),
            None => None,
        };
        return Some((h.to_ascii_lowercase(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_ascii_lowercase(), Some(p.parse().ok()?))),
        // A bare IPv6 address without brackets.
        Some(_) => Some((s.to_ascii_lowercase(), None)),
        None => Some((s.to_ascii_lowercase(), None)),
    }
}

/// NAT verdict from received/rport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum NatVerdict {
    Detected,
    NotDetected,
    Unknown,
}

/// Result of comparing the Via we sent with the one the server echoed.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ViaCheck {
    pub sent: String,
    pub echoed: String,
    pub host_changed: bool,
    pub port_changed: bool,
    pub transport_changed: bool,
    /// Parameters (other than received and rport) added or removed in path.
    pub params_changed: Vec<String>,
    pub received: Option<String>,
    pub rport: Option<String>,
    /// The public address the server saw, when it says.
    pub public_address: Option<String>,
    pub alg_suspected: bool,
    pub nat: NatVerdict,
    pub notes: Vec<String>,
}

/// Compare the Via we sent with the one echoed in a response. `echoed` is
/// the Via in the response that carries our branch (or the top one).
pub fn compare_via(sent_raw: &str, echoed_raw: Option<&str>) -> ViaCheck {
    let mut check = ViaCheck {
        sent: sent_raw.to_string(),
        echoed: echoed_raw.unwrap_or_default().to_string(),
        host_changed: false,
        port_changed: false,
        transport_changed: false,
        params_changed: Vec::new(),
        received: None,
        rport: None,
        public_address: None,
        alg_suspected: false,
        nat: NatVerdict::Unknown,
        notes: Vec::new(),
    };
    let Some(sent) = parse_via(sent_raw) else {
        check
            .notes
            .push("could not parse the Via that was sent".into());
        return check;
    };
    let Some(echo) = echoed_raw.and_then(parse_via) else {
        check.alg_suspected = true;
        check.notes.push(
            "no Via with our branch came back: something in the path rewrote or replaced it".into(),
        );
        return check;
    };

    let sent_port = sent.port.unwrap_or(5060);
    let echo_port = echo.port.unwrap_or(5060);
    check.host_changed = sent.host != echo.host;
    check.port_changed = sent_port != echo_port;
    check.transport_changed = sent.transport != echo.transport;
    for (n, v) in &sent.params {
        if n == "rport" || n == "received" {
            continue;
        }
        match echo.param(n) {
            None => check.params_changed.push(format!("{n} removed")),
            Some(e) if e != v.as_deref().unwrap_or("") => {
                check.params_changed.push(format!("{n} changed to {e}"))
            }
            _ => {}
        }
    }
    for (n, _) in &echo.params {
        if n != "rport" && n != "received" && sent.param(n).is_none() {
            check.params_changed.push(format!("{n} added"));
        }
    }
    check.alg_suspected = check.host_changed
        || check.port_changed
        || check.transport_changed
        || !check.params_changed.is_empty();
    if check.alg_suspected {
        check.notes.push(
            "the sent-by or parameters differ from what was sent: an in-path SIP ALG (or a proxy that rewrites Via) changed it".into(),
        );
    }

    check.received = echo.param("received").map(str::to_string);
    check.rport = echo
        .param("rport")
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    if sent.param("rport").is_some() && check.rport.is_none() {
        check
            .notes
            .push("the server did not fill in rport (RFC 3581 not supported or not used)".into());
    }

    let recv_host = check
        .received
        .clone()
        .map(|r| r.trim_matches(['[', ']']).to_ascii_lowercase());
    let addr_differs = recv_host.as_ref().is_some_and(|r| *r != sent.host);
    let port_differs = check
        .rport
        .as_ref()
        .and_then(|p| p.parse::<u16>().ok())
        .is_some_and(|p| p != sent_port);
    if addr_differs || port_differs {
        check.nat = NatVerdict::Detected;
        let ip = recv_host.unwrap_or_else(|| sent.host.clone());
        let port = check.rport.clone().unwrap_or_else(|| sent_port.to_string());
        let host = if ip.contains(':') {
            format!("[{ip}]")
        } else {
            ip
        };
        check.public_address = Some(format!("{host}:{port}"));
        check.notes.push(if port_differs && !addr_differs {
            "the source port changed in transit: NAT/PAT is in the path".into()
        } else {
            "the server saw a different source address: NAT is in the path".into()
        });
    } else if check.rport.is_some() {
        check.nat = NatVerdict::NotDetected;
        check
            .notes
            .push("received/rport match what was sent: no NAT between here and the server".into());
    } else if recv_host.is_some() {
        check.nat = NatVerdict::NotDetected;
    }
    if check.nat == NatVerdict::Unknown {
        check
            .notes
            .push("no received/rport came back, so NAT cannot be confirmed either way".into());
    }
    check
}

/// One line of an echo diff.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiffLine {
    /// "same", "sent" (only in what we sent) or "echoed" (only in the echo).
    pub tag: String,
    pub text: String,
    /// Field the line belongs to: via, contact, sdp-c, sdp-m, sdp-o,
    /// content-length, record-route, max-forwards, start-line, other.
    pub field: String,
}

/// Diff of a sent request against the reflector's echo.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EchoDiff {
    pub lines: Vec<DiffLine>,
    /// Fields that changed, deduplicated, in order of first change.
    pub rewritten: Vec<String>,
    pub alg_detected: bool,
    pub notes: Vec<String>,
}

/// Classify a message line by the header or SDP field it carries.
pub fn classify_line(line: &str, first: bool) -> &'static str {
    if first {
        return "start-line";
    }
    let t = line.trim_start();
    let b = t.as_bytes();
    if b.len() >= 2 && b[1] == b'=' && b[0].is_ascii_lowercase() {
        return match &t[..2] {
            "c=" => "sdp-c",
            "m=" => "sdp-m",
            "o=" => "sdp-o",
            _ => "sdp-other",
        };
    }
    let Some((name, _)) = t.split_once(':') else {
        return "other";
    };
    match canonical_name(name).as_str() {
        "via" => "via",
        "contact" => "contact",
        "content-length" => "content-length",
        "record-route" => "record-route",
        "max-forwards" => "max-forwards",
        _ => "other",
    }
}

/// Line diff of what we sent against what came back inside the echo.
pub fn diff_echo(sent: &str, echoed: &str) -> EchoDiff {
    let norm = |s: &str| -> Vec<String> {
        s.replace("\r\n", "\n")
            .trim_end_matches('\n')
            .split('\n')
            .map(str::to_string)
            .collect()
    };
    let a = norm(sent);
    let b = norm(echoed);
    let ops = capture_diff_slices(Algorithm::Myers, &a, &b);

    let mut lines = Vec::new();
    let mut rewritten: Vec<String> = Vec::new();
    let mut push = |tag: &str, idx: usize, text: &str, lines: &mut Vec<DiffLine>| {
        let field = classify_line(text, idx == 0).to_string();
        if tag != "same" && !rewritten.contains(&field) {
            rewritten.push(field.clone());
        }
        lines.push(DiffLine {
            tag: tag.to_string(),
            text: text.to_string(),
            field,
        });
    };
    for op in ops {
        let (tag, old, new) = op.as_tag_tuple();
        match tag {
            DiffTag::Equal => {
                for i in old {
                    push("same", i, &a[i], &mut lines);
                }
            }
            DiffTag::Delete => {
                for i in old {
                    push("sent", i, &a[i], &mut lines);
                }
            }
            DiffTag::Insert => {
                for i in new {
                    push("echoed", i, &b[i], &mut lines);
                }
            }
            DiffTag::Replace => {
                for i in old {
                    push("sent", i, &a[i], &mut lines);
                }
                for i in new {
                    push("echoed", i, &b[i], &mut lines);
                }
            }
        }
    }

    let mut notes = Vec::new();
    let significant: Vec<&String> = rewritten
        .iter()
        .filter(|f| f.as_str() != "max-forwards")
        .collect();
    let alg_detected = !significant.is_empty();
    if rewritten.iter().any(|f| f == "max-forwards") {
        notes.push(
            "Max-Forwards was decremented: a SIP proxy, not just a NAT, is in the path".into(),
        );
    }
    if rewritten.iter().any(|f| f == "record-route") {
        notes.push("a Record-Route was added: a proxy or SBC is in the path".into());
    }
    if rewritten
        .iter()
        .any(|f| f.starts_with("sdp-") || f == "contact")
    {
        notes.push(
            "Contact or SDP addresses were rewritten: a SIP ALG is active. Most hosted voice providers recommend turning it off".into(),
        );
    }
    if rewritten.iter().any(|f| f == "via") {
        notes.push("a Via was rewritten or added in transit".into());
    }
    if !alg_detected {
        notes.push(
            "the reflector received exactly what was sent: no ALG rewrote this request".into(),
        );
    }
    EchoDiff {
        lines,
        rewritten,
        alg_detected,
        notes,
    }
}
