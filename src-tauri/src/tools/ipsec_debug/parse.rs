//! Line level reading of `diagnose debug application ike -1` output.
//!
//! FortiOS writes `ike <vdom-index>:<gateway>:<serial>[:<child>]: <message>`;
//! newer builds prefix the VDOM name as `ike V=<vdom>:<index>:...`. Console
//! timestamps (`diagnose debug console timestamp enable`) and CLI prompts are
//! stripped. Packet lines (`sent IKE msg`, `comes`, `exchange=`) are decoded
//! into [`Packet`] records so two sides can be matched by IKE SPI.

use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

fn re(p: &str) -> Regex {
    Regex::new(p).expect("valid built-in pattern")
}

static STAMP: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^\s*(?:\[?\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\]?\s+|\[?\d+\.\d+\]?:?\s+)",
    )
});
static IKE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^ike\s+(?:V=(?P<vdom>[^:\s]+):)?(?P<idx>\d+)(?::(?P<gw>[^:\s]+))?(?::(?P<serial>\d+))?(?::(?P<child>\d+))?:\s?(?P<msg>.*)$",
    )
});
static SENT: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)sent IKE msg \((?P<kind>[^)]+)\):\s*(?P<src>\S+?):(?P<sp>\d+)->(?P<dst>\S+?):(?P<dp>\d+)(?:.*?\bid=(?P<i>[0-9a-f]+)/(?P<r>[0-9a-f]+))?",
    )
});
static COMES: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\bcomes\s+(?P<src>\S+?):(?P<sp>\d+)->(?P<dst>\S+?):(?P<dp>\d+)\s*,"));
static EXCHANGE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)IKEv(?P<v>[12]) exchange=(?P<kind>.+?) id=(?P<i>[0-9a-f]+)/(?P<r>[0-9a-f]+)")
});

/// One `ike` line, with its prefix split out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// 1-based line number in the pasted text.
    pub n: usize,
    pub vdom: Option<String>,
    pub gw: Option<String>,
    pub serial: Option<u32>,
    pub child: Option<u32>,
    pub msg: String,
}

/// Direction of an IKE packet, from this FortiGate's point of view.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Dir {
    Sent,
    Received,
}

/// One IKE message sent or received.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Packet {
    pub line: usize,
    pub dir: Dir,
    /// Exchange as logged: SA_INIT, AUTH, ident_i1send, Identity Protection ...
    pub kind: String,
    pub src: String,
    pub sport: u16,
    pub dst: String,
    pub dport: u16,
    /// Initiator SPI (IKEv2) or cookie (IKEv1), lower case hex.
    pub ispi: Option<String>,
    pub rspi: Option<String>,
    pub gw: Option<String>,
}

/// A pasted debug, split into lines.
#[derive(Debug, Default)]
pub struct Read {
    pub lines: Vec<Line>,
    pub packets: Vec<Packet>,
    pub total: usize,
    /// Non-empty lines that are not `ike` lines.
    pub other: usize,
    pub ssl_vpn: bool,
}

/// Strip a console timestamp, a CLI prompt or a bracketed index.
fn clean(raw: &str) -> &str {
    let s = raw.trim_end_matches(['\r', '\n']);
    let s = match STAMP.find(s) {
        Some(m) => &s[m.end()..],
        None => s,
    };
    s.trim_start()
}

fn unbracket(a: &str) -> String {
    a.trim_start_matches('[').trim_end_matches(']').to_string()
}

/// Split the pasted text into `ike` lines and packet records.
pub fn read(text: &str, max_lines: usize) -> Read {
    let mut out = Read::default();
    // A `comes` line is followed by the `exchange=` line naming its SPIs.
    let mut pending_rx: Option<usize> = None;
    for (i, raw) in text.lines().enumerate() {
        out.total += 1;
        if out.lines.len() >= max_lines {
            continue;
        }
        let s = clean(raw);
        if s.is_empty() {
            continue;
        }
        // "ike Negotiate ISAKMP SA Error: ike 0:gw:7: no SA proposal chosen"
        // wraps a normal line after its own prefix.
        let inner = if !IKE.is_match(s) {
            s.find(": ike ").map(|i| &s[i + 2..])
        } else {
            None
        };
        let s = inner.unwrap_or(s);
        let Some(c) = IKE.captures(s) else {
            let low = s.to_ascii_lowercase();
            if low.starts_with("sslvpn")
                || low.contains("[sslvpn")
                || low.starts_with("[") && low.contains("sslvpn")
            {
                out.ssl_vpn = true;
            }
            out.other += 1;
            continue;
        };
        let line = Line {
            n: i + 1,
            vdom: c.name("vdom").map(|m| m.as_str().to_string()),
            gw: c.name("gw").map(|m| m.as_str().to_string()),
            serial: c.name("serial").and_then(|m| m.as_str().parse().ok()),
            child: c.name("child").and_then(|m| m.as_str().parse().ok()),
            msg: c
                .name("msg")
                .map(|m| m.as_str().trim().to_string())
                .unwrap_or_default(),
        };
        if let Some(p) = SENT.captures(&line.msg) {
            out.packets.push(Packet {
                line: line.n,
                dir: Dir::Sent,
                kind: p["kind"].trim().to_string(),
                src: unbracket(&p["src"]),
                sport: p["sp"].parse().unwrap_or(0),
                dst: unbracket(&p["dst"]),
                dport: p["dp"].parse().unwrap_or(0),
                ispi: p.name("i").map(|m| m.as_str().to_ascii_lowercase()),
                rspi: p.name("r").map(|m| m.as_str().to_ascii_lowercase()),
                gw: line.gw.clone(),
            });
        } else if let Some(p) = COMES.captures(&line.msg) {
            out.packets.push(Packet {
                line: line.n,
                dir: Dir::Received,
                kind: String::new(),
                src: unbracket(&p["src"]),
                sport: p["sp"].parse().unwrap_or(0),
                dst: unbracket(&p["dst"]),
                dport: p["dp"].parse().unwrap_or(0),
                ispi: None,
                rspi: None,
                gw: line.gw.clone(),
            });
            pending_rx = Some(out.packets.len() - 1);
        } else if let Some(p) = EXCHANGE.captures(&line.msg)
            && let Some(ix) = pending_rx.take()
            && let Some(pk) = out.packets.get_mut(ix)
        {
            pk.kind = p["kind"].trim().to_string();
            pk.ispi = Some(p["i"].to_ascii_lowercase());
            pk.rspi = Some(p["r"].to_ascii_lowercase());
        }
        out.lines.push(line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_and_packets() {
        let t = "\
2026-12-20 10:00:01 ike V=root:0:to-branch:12: initiator: main mode is sending 1st message...
ike 0:to-branch:12: sent IKE msg (ident_i1send): 198.51.100.10:500->203.0.113.20:500, len=548, vrf=0, id=1a2b3c4d5e6f7a8b/0000000000000000
ike 0: comes 203.0.113.20:500->198.51.100.10:500,ifindex=3,vrf=0....
ike 0: IKEv1 exchange=Identity Protection id=1a2b3c4d5e6f7a8b/99aabbccddeeff00 len=128
ike 0:to-branch:12:34: quick mode
ike Negotiate ISAKMP SA Error: ike 0:to-branch:12: no SA proposal chosen
ike shrank heap by 159744 bytes
FGT-HQ # diagnose debug enable
";
        let r = read(t, 1000);
        assert_eq!(r.lines.len(), 6);
        assert_eq!(r.lines[5].msg, "no SA proposal chosen");
        assert_eq!(r.lines[0].vdom.as_deref(), Some("root"));
        assert_eq!(r.lines[0].gw.as_deref(), Some("to-branch"));
        assert_eq!(r.lines[0].serial, Some(12));
        assert_eq!(
            r.lines[0].msg,
            "initiator: main mode is sending 1st message..."
        );
        assert_eq!(r.lines[2].gw, None);
        assert_eq!(r.lines[4].child, Some(34));
        assert_eq!(r.other, 2);
        assert_eq!(r.packets.len(), 2);
        assert_eq!(r.packets[0].dir, Dir::Sent);
        assert_eq!(r.packets[0].kind, "ident_i1send");
        assert_eq!(r.packets[0].dst, "203.0.113.20");
        assert_eq!(r.packets[0].ispi.as_deref(), Some("1a2b3c4d5e6f7a8b"));
        assert_eq!(r.packets[1].dir, Dir::Received);
        assert_eq!(r.packets[1].kind, "Identity Protection");
        assert_eq!(r.packets[1].rspi.as_deref(), Some("99aabbccddeeff00"));
    }
}
