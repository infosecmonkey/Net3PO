//! Line level reading of `diagnose debug application ike -1` output.
//!
//! FortiOS writes `ike [V=<vdom>:]<index>:<gateway>:<serial>[:<phase2>][:<child>]: <message>`.
//! The segments vary: `ike V=root:<gw> Negotiate SA Error: ...`, responder
//! lines named by SPI pair before a gateway matches
//! (`ike V=root:0:<ispi>/<rspi>:<serial>: ...`), dial-up lines carrying the
//! peer ID (`...:<serial>:@branch:<child>: ...`) and daemon lines such as
//! `ike :config update start`. The console hard-wraps long lines, so
//! continuation lines are joined back first. Console timestamps and CLI
//! prompts are stripped, `diagnose vpn ike log filter` commands are read,
//! and packet lines (`sent IKE msg`, `comes`, `exchange=`) are decoded into
//! [`Packet`] records so two sides can be matched by IKE SPI.

use std::collections::BTreeMap;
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
/// `FGT-HQ # `, `FGT-HQ (root) # `, `FGT-HQ $ `.
static PROMPT: LazyLock<Regex> =
    LazyLock::new(|| re(r"^[A-Za-z0-9][A-Za-z0-9_.\-]*(?: \([^)]{1,40}\))? [#$](?: |$)"));
static FILTER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^di\w*\s+vpn\s+ike\s+log(?:-|\s+)filter\s+(?P<k>name|rem-addr4|loc-addr4|dst-addr4|src-addr4|rem-addr6|loc-addr6|clear)\b\s*(?P<v>\S+)?",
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
static SPI_PAIR: LazyLock<Regex> = LazyLock::new(|| re(r"^[0-9a-f]{16}/[0-9a-f]{16}$"));
static MATCHED_GW: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)matched gateway\s+(?P<g>[^\s,]+)"));

/// Longest record kept after joining wrapped lines.
const MAX_RECORD: usize = 64 * 1024;
/// A console wraps at its width; shorter lines are never continued.
const MIN_WRAP: usize = 79;

/// One `ike` line, with its prefix split out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// 1-based line number in the pasted text (first line of a wrapped record).
    pub n: usize,
    pub vdom: Option<String>,
    /// VDOM index; daemon lines (`ike :config ...`) have none.
    pub idx: Option<u32>,
    /// Phase 1 name. For responder lines named by SPI pair it is filled in
    /// once a line reports the matched gateway.
    pub gw: Option<String>,
    pub serial: Option<u32>,
    /// Phase 2 name, when the prefix carries one.
    pub p2: Option<String>,
    /// Dial-up peer ID, when the prefix carries one (`@branch`).
    pub peer_id: Option<String>,
    pub child: Option<u32>,
    pub msg: String,
}

impl Line {
    /// A daemon line with no VDOM index and no gateway.
    pub fn is_daemon(&self) -> bool {
        self.idx.is_none() && self.gw.is_none()
    }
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
    /// Exchange as logged: SA_INIT, AUTH, RETRANSMIT_AUTH, ident_i1send ...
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

/// `diagnose vpn ike log filter` settings found in the paste.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Filter {
    pub name: Option<String>,
    pub rem_addr: Option<String>,
    pub loc_addr: Option<String>,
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
    pub filter: Filter,
}

/// Strip a CLI prompt, then a console timestamp.
fn clean(raw: &str) -> &str {
    let mut s = raw.trim_end_matches(['\r', '\n']).trim_start();
    if let Some(m) = PROMPT.find(s) {
        s = &s[m.end()..];
    }
    if let Some(m) = STAMP.find(s) {
        s = &s[m.end()..];
    }
    s.trim_start()
}

/// Whether a physical line begins a new record.
fn starts_record(raw: &str) -> bool {
    let s = raw.trim_start();
    s.is_empty() || PROMPT.is_match(s) || STAMP.is_match(s) || s.starts_with("ike ")
}

/// Join console-wrapped lines: (first line number, text).
fn records(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut last_len = 0usize;
    let mut last_ike = false;
    for (i, raw) in text.lines().enumerate() {
        let raw = raw.trim_end_matches('\r');
        let cont = last_ike && last_len >= MIN_WRAP && !starts_record(raw);
        match out.last_mut() {
            Some((_, rec)) if cont => {
                if rec.len() + raw.len() <= MAX_RECORD {
                    rec.push_str(raw);
                }
            }
            _ => {
                out.push((i + 1, raw.to_string()));
                last_ike = clean(raw).starts_with("ike ");
            }
        }
        last_len = raw.chars().count();
    }
    out
}

struct Prefix<'a> {
    vdom: Option<&'a str>,
    segs: Vec<&'a str>,
    msg: &'a str,
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Split `ike <segments>: <message>`.
fn split(s: &str) -> Option<Prefix<'_>> {
    let rest = s.strip_prefix("ike")?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    let mut rest = rest.trim_start();
    let mut vdom = None;
    if let Some(r) = rest.strip_prefix("V=") {
        let end = r.find([':', ' '])?;
        if r.as_bytes()[end] != b':' {
            return None;
        }
        vdom = Some(&r[..end]);
        rest = &r[end + 1..];
    }
    let mut segs: Vec<&str> = Vec::new();
    while segs.len() < 8 {
        let Some(i) = rest.find(|c: char| c == ':' || c.is_whitespace()) else {
            break;
        };
        let tok = &rest[..i];
        if rest.as_bytes()[i] == b':' {
            segs.push(tok);
            rest = &rest[i + 1..];
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                break;
            }
        } else {
            // `ike V=root:gw Negotiate ...` and `...:serial:child initiating ...`.
            if (vdom.is_some() && segs.is_empty() && !tok.is_empty())
                || (!segs.is_empty() && digits(tok))
            {
                segs.push(tok);
                rest = &rest[i..];
            }
            break;
        }
    }
    Some(Prefix {
        vdom,
        segs,
        msg: rest.trim(),
    })
}

/// Read the prefix segments into a [`Line`].
fn to_line(n: usize, p: &Prefix<'_>) -> (Line, Option<String>) {
    let mut line = Line {
        n,
        vdom: p.vdom.map(str::to_string),
        idx: None,
        gw: None,
        serial: None,
        p2: None,
        peer_id: None,
        child: None,
        msg: p.msg.to_string(),
    };
    let mut spi_gw = None;
    let mut it = p.segs.iter().copied().peekable();
    if let Some(s) = it.peek()
        && digits(s)
    {
        line.idx = s.parse().ok();
        it.next();
    }
    if let Some(g) = it.next()
        && !g.is_empty()
    {
        if SPI_PAIR.is_match(g) {
            spi_gw = Some(g.to_string());
        } else {
            line.gw = Some(g.to_string());
        }
    }
    for s in it {
        if s.is_empty() {
            continue;
        }
        if digits(s) {
            let v = s.parse().ok();
            if line.serial.is_none() {
                line.serial = v;
            } else {
                line.child = v;
            }
        } else if s.starts_with('@') {
            line.peer_id = Some(s.to_string());
        } else if line.p2.is_none() && line.gw.as_deref() != Some(s) {
            line.p2 = Some(s.to_string());
        }
    }
    (line, spi_gw)
}

fn unbracket(a: &str) -> String {
    a.trim_start_matches('[').trim_end_matches(']').to_string()
}

fn read_filter(f: &mut Filter, s: &str) {
    let Some(c) = FILTER.captures(s) else { return };
    let v = c.name("v").map(|m| m.as_str().to_string());
    match c["k"].to_ascii_lowercase().as_str() {
        "clear" => *f = Filter::default(),
        "name" => f.name = v,
        "rem-addr4" | "dst-addr4" | "rem-addr6" => f.rem_addr = v,
        "loc-addr4" | "src-addr4" | "loc-addr6" => f.loc_addr = v,
        _ => {}
    }
}

/// Split the pasted text into `ike` lines and packet records.
pub fn read(text: &str, max_lines: usize) -> Read {
    let mut out = Read {
        total: text.lines().count(),
        ..Default::default()
    };
    let mut spi_gws: Vec<(usize, String)> = Vec::new();
    for (n, raw) in records(text) {
        if out.lines.len() >= max_lines {
            break;
        }
        let s = clean(&raw);
        if s.is_empty() {
            continue;
        }
        let Some(p) = split(s) else {
            read_filter(&mut out.filter, s);
            let low = s.to_ascii_lowercase();
            if low.starts_with("sslvpn") || low.contains("[sslvpn") || low.contains("sslvpn_") {
                out.ssl_vpn = true;
            }
            out.other += 1;
            continue;
        };
        // "ike Negotiate ISAKMP SA Error: ike 0:gw:7: no SA proposal chosen"
        // wraps a full line after its own prefix.
        let inner = p
            .msg
            .find(": ike ")
            .and_then(|i| split(&p.msg[i + 2..]))
            .filter(|q| q.segs.first().is_some_and(|s| digits(s)));
        let (line, spi_gw) = match inner {
            Some(q) if p.segs.is_empty() => to_line(n, &q),
            _ => to_line(n, &p),
        };
        if let Some(g) = spi_gw {
            spi_gws.push((out.lines.len(), g));
        }
        out.lines.push(line);
    }
    resolve_spi_names(&mut out.lines, &spi_gws);
    out.packets = packets(&out.lines);
    out
}

/// Responder lines named by SPI pair get the gateway that the same IKE SA
/// later matched (`SA proposal chosen, matched gateway X`), or the gateway
/// that a named line with the same serial uses.
fn resolve_spi_names(lines: &mut [Line], spi_gws: &[(usize, String)]) {
    if spi_gws.is_empty() {
        return;
    }
    let mut by_spi: BTreeMap<&str, String> = BTreeMap::new();
    for (ix, g) in spi_gws {
        if let Some(c) = MATCHED_GW.captures(&lines[*ix].msg) {
            by_spi
                .entry(g.as_str())
                .or_insert_with(|| c["g"].to_string());
        }
    }
    let by_serial: BTreeMap<u32, String> = lines
        .iter()
        .filter_map(|l| Some((l.serial?, l.gw.clone()?)))
        .collect();
    for (ix, g) in spi_gws {
        let name = by_spi
            .get(g.as_str())
            .cloned()
            .or_else(|| lines[*ix].serial.and_then(|s| by_serial.get(&s).cloned()));
        lines[*ix].gw = name;
    }
}

fn packets(lines: &[Line]) -> Vec<Packet> {
    let mut out: Vec<Packet> = Vec::new();
    // A `comes` line is followed by the `exchange=` line naming its SPIs.
    let mut pending_rx: Option<usize> = None;
    for line in lines {
        if let Some(p) = SENT.captures(&line.msg) {
            out.push(Packet {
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
            out.push(Packet {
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
            pending_rx = Some(out.len() - 1);
        } else if let Some(p) = EXCHANGE.captures(&line.msg)
            && let Some(ix) = pending_rx.take()
            && let Some(pk) = out.get_mut(ix)
        {
            pk.kind = p["kind"].trim().to_string();
            pk.ispi = Some(p["i"].to_ascii_lowercase());
            pk.rspi = Some(p["r"].to_ascii_lowercase());
        }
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
ike :config update start
FGT-HQ # diagnose debug enable
";
        let r = read(t, 1000);
        assert_eq!(r.lines.len(), 7);
        assert_eq!(r.lines[5].msg, "no SA proposal chosen");
        assert_eq!(r.lines[5].gw.as_deref(), Some("to-branch"));
        assert_eq!(r.lines[0].vdom.as_deref(), Some("root"));
        assert_eq!(r.lines[0].gw.as_deref(), Some("to-branch"));
        assert_eq!(r.lines[0].serial, Some(12));
        assert_eq!(
            r.lines[0].msg,
            "initiator: main mode is sending 1st message..."
        );
        assert_eq!(r.lines[2].gw, None);
        assert_eq!(r.lines[4].child, Some(34));
        assert!(r.lines[6].is_daemon());
        assert_eq!(r.lines[6].msg, "config update start");
        assert_eq!(r.other, 1);
        assert_eq!(r.packets.len(), 2);
        assert_eq!(r.packets[0].dir, Dir::Sent);
        assert_eq!(r.packets[0].kind, "ident_i1send");
        assert_eq!(r.packets[0].dst, "203.0.113.20");
        assert_eq!(r.packets[0].ispi.as_deref(), Some("1a2b3c4d5e6f7a8b"));
        assert_eq!(r.packets[1].dir, Dir::Received);
        assert_eq!(r.packets[1].kind, "Identity Protection");
        assert_eq!(r.packets[1].rspi.as_deref(), Some("99aabbccddeeff00"));
    }

    #[test]
    fn fortios7_prefix_forms() {
        let t = "\
ike V=root:0:to-branch:68991:to-branch-p2:64164: found child SA SPI e711efcc state=3
ike V=root:0:to-branch:68991:64196 initiating CREATE_CHILD exchange
ike V=root:to-branch: delete ph2 handle (no error)
ike V=root:to-branch Negotiate SA Error: ike negotiation timeout
ike V=root:0:to-hq:31595:@branch1:36: comparing selectors
ike V=root:0:to-branch:to-branch: created connection: 0x2b7af31ef120 9 198.51.100.10->203.0.113.20:500.
";
        let r = read(t, 100);
        let l = &r.lines;
        assert_eq!(l.len(), 6);
        assert_eq!(
            (
                l[0].gw.as_deref(),
                l[0].serial,
                l[0].p2.as_deref(),
                l[0].child
            ),
            (
                Some("to-branch"),
                Some(68991),
                Some("to-branch-p2"),
                Some(64164)
            )
        );
        assert_eq!(l[1].child, Some(64196));
        assert_eq!(l[1].msg, "initiating CREATE_CHILD exchange");
        assert_eq!((l[2].idx, l[2].gw.as_deref()), (None, Some("to-branch")));
        assert_eq!(l[3].gw.as_deref(), Some("to-branch"));
        assert_eq!(l[3].msg, "Negotiate SA Error: ike negotiation timeout");
        assert_eq!(l[4].peer_id.as_deref(), Some("@branch1"));
        assert_eq!(l[4].child, Some(36));
        assert_eq!(l[5].p2, None);
    }

    #[test]
    fn wrapped_lines_and_spi_names() {
        let long = "2026-12-21 13:20:32.078864 ike V=root:0:to-branch:68910: sent IKE msg (RETRANSMIT_AUTH): 198.51.100.10:500->203.0.113.20:500, len=272, vrf=0, id=b655ff21d862dc6d/bb3a";
        assert!(long.len() >= MIN_WRAP);
        let t = format!(
            "{long}\n16a6834a935e:00000001, oif=9\n\
ike V=root:0:6f7a701a4f9b74f7/0000000000000000:31642: responder received SA_INIT msg
ike V=root:0:6f7a701a4f9b74f7/0000000000000000:31642: SA proposal chosen, matched gateway dialup-ra
ike V=root:0:aaaaaaaaaaaaaaaa/0000000000000000:31606: responder received SA_INIT msg
ike V=root:0:to-hq:31606: gw validation failed
FGT-BRANCH # diagnose vpn ike log filter name to-hq
FGT-BRANCH # diagnose vpn ike log filter rem-addr4 198.51.100.10
"
        );
        let r = read(&t, 100);
        assert_eq!(r.lines[0].n, 1);
        assert_eq!(r.lines[1].n, 3);
        assert_eq!(r.packets[0].rspi.as_deref(), Some("bb3a16a6834a935e"));
        assert_eq!(r.lines[1].gw.as_deref(), Some("dialup-ra"));
        assert_eq!(r.lines[2].gw.as_deref(), Some("dialup-ra"));
        assert_eq!(r.lines[3].gw.as_deref(), Some("to-hq"));
        assert_eq!(r.filter.name.as_deref(), Some("to-hq"));
        assert_eq!(r.filter.rem_addr.as_deref(), Some("198.51.100.10"));
    }
}
