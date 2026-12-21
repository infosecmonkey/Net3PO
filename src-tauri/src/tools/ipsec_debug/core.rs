//! IPsec debug analysis for one FortiGate: lines are grouped per tunnel,
//! proposals and selectors are collected, and known failure messages are
//! turned into findings that point back at their lines. A cause is only
//! reported when a line states it; inferences (for example "the peer never
//! answered") say what they are based on.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use super::parse::{self, Dir, Line, Packet};

/// Largest input accepted, per side.
pub const MAX_INPUT: usize = 20 * 1024 * 1024;
/// Most `ike` lines read per side.
const MAX_LINES: usize = 400_000;
/// Most timeline lines kept per tunnel.
const MAX_EVENTS: usize = 3000;
/// Most line references kept per finding.
const MAX_REFS: usize = 25;

fn re(p: &str) -> Regex {
    Regex::new(p).expect("valid built-in pattern")
}

static ATTR: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\btype=(?P<t>[A-Z0-9_]+),\s*val=(?P<v>[^,(]+?)(?:\s*\(key_len\s*=\s*(?P<k1>\d+)\))?(?:,\s*key-len=(?P<k2>\d+))?\.?\s*$",
    )
});
static TRANS: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)\btrans_id\s*=\s*(?P<v>[A-Z0-9_]+)(?:\s*\(key_len\s*=\s*(?P<k>\d+)\))?")
});
static LIFETIME: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\blife(?:time)?\s*=\s*(\d+)"));

/// How bad a finding is.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// One conclusion, with the lines it rests on.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub rule: &'static str,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub fix: String,
    /// A FortiOS CLI starting point; always check it against the config.
    pub cli: Option<String>,
    pub tunnel: Option<String>,
    /// "a" or "b" when both sides were given.
    pub side: Option<&'static str>,
    pub lines: Vec<usize>,
    pub count: usize,
}

/// Where a proposal came from.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Origin {
    /// This FortiGate's configured proposal.
    Ours,
    /// What the peer offered.
    Peer,
    /// The negotiated result.
    Chosen,
    Unknown,
}

/// One proposal: normalized (category, value) pairs.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Proposal {
    pub line: usize,
    pub origin: Origin,
    pub phase: u8,
    pub attrs: Vec<(String, String)>,
}

/// A timeline line.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub line: usize,
    pub text: String,
    /// packet, error, warning, up, info or "" for plain lines.
    pub kind: &'static str,
}

/// Outcome of a tunnel in this debug.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Outcome {
    Up,
    Phase1Only,
    Failed,
    Unknown,
}

/// Everything seen for one phase 1 (gateway) name.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Tunnel {
    pub name: String,
    pub ike_version: Option<u8>,
    /// main or aggressive (IKEv1).
    pub mode: Option<String>,
    /// initiator, responder or both.
    pub role: Option<String>,
    pub local: Option<String>,
    pub remote: Option<String>,
    pub nat: Option<String>,
    pub phase1_up: bool,
    pub phase2_up: bool,
    pub outcome: Outcome,
    pub sent: usize,
    pub received: usize,
    pub proposals: Vec<Proposal>,
    pub selectors: Vec<Event>,
    pub events: Vec<Event>,
    pub events_truncated: bool,
}

/// One proposal category compared between two origins.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiffRow {
    pub tunnel: String,
    pub phase: u8,
    pub category: String,
    pub left: Vec<String>,
    pub right: Vec<String>,
    pub matches: bool,
}

/// Analysis of one side.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct SideResult {
    pub tunnels: Vec<Tunnel>,
    pub findings: Vec<Finding>,
    pub packets: Vec<Packet>,
    /// This side's own proposal against the peer's offer, where both appear.
    pub diff: Vec<DiffRow>,
    pub total_lines: usize,
    pub ike_lines: usize,
    pub other_lines: usize,
    pub ssl_vpn: bool,
    pub truncated: bool,
    /// One sentence: what happened.
    pub headline: String,
}

struct Rule {
    id: &'static str,
    severity: Severity,
    any: &'static [&'static str],
    /// When set, the line must also contain one of these.
    and: &'static [&'static str],
    title: &'static str,
    detail: &'static str,
    fix: &'static str,
    cli: Option<&'static str>,
}

const RULES: &[Rule] = &[
    Rule {
        id: "no-policy",
        severity: Severity::Error,
        any: &["no policy configured"],
        and: &[],
        title: "No firewall policy uses this tunnel",
        detail: "FortiOS refused to set up the IPsec SA because no firewall policy has the tunnel interface as its incoming or outgoing interface.",
        fix: "Add a firewall policy (and usually its reverse) with the tunnel interface as srcintf or dstintf.",
        cli: Some(
            "config firewall policy\n    edit 0\n        set name \"{tunnel}-out\"\n        set srcintf \"<lan>\"\n        set dstintf \"{tunnel}\"\n        set srcaddr \"<local subnet>\"\n        set dstaddr \"<remote subnet>\"\n        set action accept\n        set schedule \"always\"\n        set service \"ALL\"\n    next\nend",
        ),
    },
    Rule {
        id: "psk",
        severity: Severity::Error,
        any: &[
            "probable pre-shared secret mismatch",
            "pre-shared key mismatch",
            "pre-shared secret mismatch",
            "psk mismatch",
            "psk auth failed",
        ],
        and: &[],
        title: "Pre-shared key mismatch",
        detail: "The peer's authentication data does not verify with the configured pre-shared key.",
        fix: "Set the same pre-shared key on both sides. Paste it rather than typing it, and check for trailing spaces.",
        cli: Some(
            "config vpn ipsec phase1-interface\n    edit \"{tunnel}\"\n        set psksecret <same key as the peer>\n    next\nend",
        ),
    },
    Rule {
        id: "no-gateway",
        severity: Severity::Error,
        any: &[
            "no matching gateway",
            "no gw found",
            "no gateway found",
            "peer id mismatch",
            "peerid mismatch",
            "peer identifier mismatch",
            "peer id does not match",
            "unknown peer",
        ],
        and: &[],
        title: "No phase 1 matches this peer",
        detail: "The responder found no phase 1 for the request: the remote gateway, interface, IKE version, mode, local ID or peer ID differs.",
        fix: "Compare remote-gw, interface, ike-version, mode (main or aggressive) and the local ID / peer ID on both sides.",
        cli: Some(
            "config vpn ipsec phase1-interface\n    edit \"{tunnel}\"\n        set ike-version <1|2>\n        set remote-gw <peer address>\n        set localid \"<what the peer expects>\"\n        set peerid \"<what the peer sends>\"\n    next\nend",
        ),
    },
    Rule {
        id: "cert",
        severity: Severity::Error,
        any: &["cert"],
        and: &[
            "fail",
            "expired",
            "revoked",
            "unable to",
            "no matching ca",
            "invalid",
            "untrusted",
            "not yet valid",
        ],
        title: "Certificate authentication failed",
        detail: "The peer certificate did not validate: expired, not yet valid, revoked, signed by a CA this FortiGate does not trust, or not matching the peer settings.",
        fix: "Check the certificate dates, import the issuing CA (and intermediates) on both sides, and check the peer or user group that matches the certificate subject.",
        cli: None,
    },
    Rule {
        id: "auth-failed",
        severity: Severity::Error,
        any: &[
            "authentication_failed",
            "auth verify failed",
            "auth verify fail",
            "authentication failed",
            "authentication failure",
        ],
        and: &[],
        title: "Peer authentication failed",
        detail: "Phase 1 authentication failed. With a pre-shared key this is usually a key mismatch; with certificates, a validation problem; it can also be a local ID / peer ID mismatch.",
        fix: "Check the pre-shared key or certificates, then the local ID and peer ID on both sides.",
        cli: None,
    },
    Rule {
        id: "p2-selectors",
        severity: Severity::Error,
        any: &[
            "no matching phase2",
            "no matching phase 2",
            "ts_unacceptable",
            "failed to get responder quick mode proposal",
            "no matching ipsec selector",
            "selectors mismatch",
            "selector mismatch",
            "failed to match ts",
            "no matching proxy id",
        ],
        and: &[],
        title: "Phase 2 selectors do not match",
        detail: "The local and remote subnets (traffic selectors, proxy IDs) offered by one side do not match any phase 2 on the other.",
        fix: "Make each side's local subnet the other side's remote subnet, exactly (same mask, same protocol and port), or use 0.0.0.0/0 on both sides and route by policy.",
        cli: Some(
            "config vpn ipsec phase2-interface\n    edit \"{tunnel}\"\n        set src-subnet <local subnet>\n        set dst-subnet <remote subnet>\n    next\nend",
        ),
    },
    Rule {
        id: "no-proposal",
        severity: Severity::Error,
        any: &[
            "no sa proposal chosen",
            "no proposal chosen",
            "no_proposal_chosen",
            "no-proposal-chosen",
            "peer sa proposal not match local policy",
            "proposal mismatch",
        ],
        and: &[],
        title: "No proposal chosen",
        detail: "The two sides have no encryption, integrity, PRF and DH group combination in common.",
        fix: "Align the proposals and DH groups on both sides. The proposal comparison below shows the categories that differ.",
        cli: None,
    },
    Rule {
        id: "ike-version",
        severity: Severity::Error,
        any: &[
            "invalid major version",
            "invalid_major_version",
            "unsupported ike version",
            "ike version mismatch",
            "unsupported version",
        ],
        and: &[],
        title: "IKE version mismatch",
        detail: "One side speaks IKEv1 and the other IKEv2.",
        fix: "Set the same ike-version on both phase 1 configurations.",
        cli: Some(
            "config vpn ipsec phase1-interface\n    edit \"{tunnel}\"\n        set ike-version 2\n    next\nend",
        ),
    },
    Rule {
        id: "xauth",
        severity: Severity::Error,
        any: &["xauth", "eap ", " eap", "eap_", "eap-", "eap:"],
        and: &["fail", "denied", "reject"],
        title: "User authentication failed (XAUTH / EAP)",
        detail: "Phase 1 completed but the dial-up user's credentials were rejected.",
        fix: "Check the user or user group on the phase 1, and the RADIUS, LDAP or SAML server's own log for the reason.",
        cli: None,
    },
    Rule {
        id: "invalid-ke",
        severity: Severity::Warning,
        any: &["invalid_ke_payload", "invalid ke payload", "invalid ke"],
        and: &[],
        title: "DH group mismatch on the first offer",
        detail: "The responder asked for a different Diffie-Hellman group. IKEv2 retries with the requested group, so this is only a problem if the tunnel still fails.",
        fix: "Put the same DH group first on both sides to save a round trip.",
        cli: Some(
            "config vpn ipsec phase1-interface\n    edit \"{tunnel}\"\n        set dhgrp <same group as the peer>\n    next\nend",
        ),
    },
    Rule {
        id: "fragment",
        severity: Severity::Warning,
        any: &["fragment"],
        and: &["drop", "timeout", "missing", "fail", "too large", "discard"],
        title: "IKE fragmentation problem",
        detail: "Large IKE messages (certificates, many proposals) were fragmented and some fragments were lost.",
        fix: "Enable IKE fragmentation on both sides, check the path MTU, and make sure no device drops IP fragments of UDP 500/4500.",
        cli: None,
    },
    Rule {
        id: "dpd",
        severity: Severity::Warning,
        any: &["dpd", "peer is dead", "r-u-there"],
        and: &[
            "dead",
            "timed out",
            "timeout",
            "fail",
            "no response",
            "expired",
        ],
        title: "Dead peer detection: the peer stopped answering",
        detail: "The tunnel was up, then DPD probes went unanswered and the SAs were torn down.",
        fix: "Look at the peer's WAN link and uptime at that time; if the path is lossy, raise dpd-retrycount or dpd-retryinterval on both sides.",
        cli: None,
    },
    Rule {
        id: "timeout",
        severity: Severity::Warning,
        any: &[
            "negotiation timeout",
            "negotiate timeout",
            "phase1 timeout",
            "phase 1 timeout",
            "retransmission timeout",
        ],
        and: &[],
        title: "Negotiation timed out",
        detail: "An exchange was retransmitted until it gave up.",
        fix: "See whether the peer received the packets; with only one side's debug, capture UDP 500 and 4500 on the WAN.",
        cli: None,
    },
];

fn rule_hit(rule: &Rule, low: &str) -> bool {
    rule.any.iter().any(|p| low.contains(p))
        && (rule.and.is_empty() || rule.and.iter().any(|p| low.contains(p)))
}

fn fill(t: &str, tunnel: &str) -> String {
    t.replace("{tunnel}", tunnel)
}

/// Category name for a proposal attribute type.
fn category(t: &str) -> Option<&'static str> {
    Some(match t.to_ascii_uppercase().as_str() {
        "OAKLEY_ENCRYPT_ALG" | "ENCR" | "ENCRYPT" | "ENCRYPTION" => "Encryption",
        "OAKLEY_HASH_ALG" | "INTEGR" | "AUTH_ALG" | "HASH" => "Integrity",
        "PRF" => "PRF",
        "OAKLEY_GROUP" | "DH_GROUP" | "GROUP_DESCRIPTION" | "DH" => "DH group",
        "AUTH_METHOD" => "Auth method",
        "ESN" => "ESN",
        "ENCAPSULATION_MODE" | "ENCAP" => "Mode",
        _ => return None,
    })
}

fn has_word(s: &str, words: &[&str]) -> bool {
    words.iter().any(|w| s.contains(w))
}

#[derive(Default)]
struct Build {
    t: Option<Tunnel>,
    current: Option<usize>,
    origin: Option<Origin>,
}

fn new_tunnel(name: &str) -> Tunnel {
    Tunnel {
        name: name.to_string(),
        ike_version: None,
        mode: None,
        role: None,
        local: None,
        remote: None,
        nat: None,
        phase1_up: false,
        phase2_up: false,
        outcome: Outcome::Unknown,
        sent: 0,
        received: 0,
        proposals: Vec::new(),
        selectors: Vec::new(),
        events: Vec::new(),
        events_truncated: false,
    }
}

fn set_role(t: &mut Tunnel, r: &str) {
    t.role = Some(match t.role.as_deref() {
        Some(x) if x != r => "both".to_string(),
        _ => r.to_string(),
    });
}

fn push_event(t: &mut Tunnel, line: usize, text: &str, kind: &'static str) {
    if t.events.len() >= MAX_EVENTS {
        t.events_truncated = true;
        return;
    }
    t.events.push(Event {
        line,
        text: text.chars().take(600).collect(),
        kind,
    });
}

/// Read one line's facts into its tunnel.
fn absorb(b: &mut Build, l: &Line, low: &str) {
    let t = b.t.as_mut().expect("tunnel present");
    if low.contains("ikev2") || low.contains("sa_init") || low.contains("create_child") {
        t.ike_version.get_or_insert(2);
    } else if low.contains("ikev1")
        || low.contains("main mode")
        || low.contains("aggressive mode")
        || low.contains("quick mode")
        || low.contains("ident_")
        || low.contains("aggr_")
    {
        t.ike_version.get_or_insert(1);
    }
    if low.contains("main mode") {
        t.mode.get_or_insert_with(|| "main".into());
    } else if low.contains("aggressive mode") {
        t.mode.get_or_insert_with(|| "aggressive".into());
    }
    if low.starts_with("initiator") || low.contains(" initiator:") {
        set_role(t, "initiator");
    } else if low.starts_with("responder") || low.contains(" responder:") {
        set_role(t, "responder");
    }
    if let Some(i) = low.find("nat detected") {
        t.nat = Some(l.msg[i..].trim_end_matches('.').to_string());
    }
    if low.contains("established")
        && !low.contains("not established")
        && !low.contains("establish ipsec sa")
    {
        t.phase1_up = true;
        if l.child.is_some() && (low.contains("ipsec") || low.contains("child")) {
            t.phase2_up = true;
        }
    }
    if has_word(
        low,
        &[
            "added ipsec sa",
            "add ipsec sa",
            "ipsec sa installed",
            "install ipsec sa",
            "set_sa: ipsec sa",
            "child sa established",
        ],
    ) {
        t.phase2_up = true;
        t.phase1_up = true;
    }
    if has_word(
        low,
        &[
            "tsi",
            "tsr",
            "selector",
            "proxy id",
            "proxyid",
            "src-subnet",
            "dst-subnet",
            "peer proposal is",
        ],
    ) && !low.contains("ts_unacceptable")
    {
        t.selectors.push(Event {
            line: l.n,
            text: l.msg.clone(),
            kind: "info",
        });
    }
    // Proposals: a header line opens a block; attribute lines fill it.
    let header = if has_word(
        low,
        &[
            "incoming proposal",
            "peer proposal",
            "received proposal",
            "proposal from peer",
        ],
    ) {
        Some(Origin::Peer)
    } else if has_word(
        low,
        &[
            "my proposal",
            "local proposal",
            "configured proposal",
            "our proposal",
        ],
    ) {
        Some(Origin::Ours)
    } else if has_word(
        low,
        &[
            "negotiation result",
            "matched proposal",
            "selected proposal",
            "chosen proposal",
        ],
    ) {
        Some(Origin::Chosen)
    } else {
        None
    };
    let phase = if l.child.is_some() || has_word(low, &["esp", "ipsec", "quick mode", "child"]) {
        2
    } else {
        1
    };
    if let Some(o) = header {
        b.origin = Some(o);
        b.current = None;
    }
    let starts_proposal = low.contains("proposal id") || header.is_some();
    let attr = ATTR.captures(&l.msg).and_then(|c| {
        let cat = category(&c["t"])?;
        let mut v = c["v"].trim().trim_end_matches('.').to_string();
        if let Some(k) = c.name("k1").or_else(|| c.name("k2")) {
            v = format!("{v}-{}", k.as_str());
        }
        Some((cat.to_string(), v))
    });
    let trans = if attr.is_none() && !low.contains("key_ike") {
        TRANS.captures(&l.msg).map(|c| {
            let mut v = c["v"].to_string();
            if let Some(k) = c.name("k") {
                v = format!("{v}-{}", k.as_str());
            }
            ("Encryption".to_string(), v)
        })
    } else {
        None
    };
    let life = if low.contains("lifetime") || low.starts_with("life") {
        LIFETIME
            .captures(low)
            .map(|c| ("Lifetime".to_string(), c[1].to_string()))
    } else {
        None
    };
    if starts_proposal && (low.contains("proposal id") || b.current.is_none()) && header.is_none() {
        t.proposals.push(Proposal {
            line: l.n,
            origin: b.origin.unwrap_or(Origin::Unknown),
            phase,
            attrs: Vec::new(),
        });
        b.current = Some(t.proposals.len() - 1);
    }
    if let Some(a) = attr
        .or(trans)
        .or(if b.current.is_some() { life } else { None })
    {
        if b.current.is_none() {
            t.proposals.push(Proposal {
                line: l.n,
                origin: b.origin.unwrap_or(Origin::Unknown),
                phase,
                attrs: Vec::new(),
            });
            b.current = Some(t.proposals.len() - 1);
        }
        if let Some(p) = b.current.and_then(|i| t.proposals.get_mut(i))
            && !p.attrs.contains(&a)
        {
            if phase == 2 {
                p.phase = 2;
            }
            p.attrs.push(a);
        }
    }
}

/// Values of one category across a set of proposals.
fn values(ps: &[&Proposal], cat: &str) -> Vec<String> {
    let mut v: Vec<String> = ps
        .iter()
        .flat_map(|p| {
            p.attrs
                .iter()
                .filter(|(c, _)| c == cat)
                .map(|(_, x)| x.to_ascii_uppercase())
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

const CATS: &[&str] = &[
    "Encryption",
    "Integrity",
    "PRF",
    "DH group",
    "Auth method",
    "Mode",
    "ESN",
    "Lifetime",
];

/// Compare two proposal sets category by category.
pub fn diff_sets(tunnel: &str, phase: u8, left: &[&Proposal], right: &[&Proposal]) -> Vec<DiffRow> {
    CATS.iter()
        .filter_map(|c| {
            let l = values(left, c);
            let r = values(right, c);
            if l.is_empty() || r.is_empty() {
                return None;
            }
            // Lifetimes may differ: FortiOS takes the lower one.
            let matches = *c == "Lifetime" || l.iter().any(|x| r.contains(x));
            Some(DiffRow {
                tunnel: tunnel.to_string(),
                phase,
                category: c.to_string(),
                left: l,
                right: r,
                matches,
            })
        })
        .collect()
}

fn add_finding(
    map: &mut BTreeMap<(String, &'static str), Finding>,
    rule: &Rule,
    tunnel: &str,
    line: usize,
    phase: Option<u8>,
) {
    let key = (tunnel.to_string(), rule.id);
    let f = map.entry(key).or_insert_with(|| {
        let mut title = rule.title.to_string();
        if rule.id == "no-proposal" {
            title = match phase {
                Some(2) => "No proposal chosen (phase 2)".into(),
                _ => "No proposal chosen (phase 1)".into(),
            };
        }
        Finding {
            rule: rule.id,
            severity: rule.severity,
            title,
            detail: rule.detail.to_string(),
            fix: rule.fix.to_string(),
            cli: rule.cli.map(|c| fill(c, tunnel)),
            tunnel: Some(tunnel.to_string()),
            side: None,
            lines: Vec::new(),
            count: 0,
        }
    });
    f.count += 1;
    if f.lines.len() < MAX_REFS {
        f.lines.push(line);
    }
}

#[derive(Default)]
struct Acc {
    tunnels: BTreeMap<String, Build>,
    order: Vec<String>,
    found: BTreeMap<(String, &'static str), Finding>,
    last_gw: Option<String>,
    by_remote: BTreeMap<String, String>,
}

impl Acc {
    /// Add one line to the tunnel `gw`.
    fn feed(&mut self, l: &Line, gw: &str, packet_at: &BTreeMap<usize, &Packet>) {
        let low = l.msg.to_ascii_lowercase();
        let order = &mut self.order;
        let b = self.tunnels.entry(gw.to_string()).or_insert_with(|| {
            order.push(gw.to_string());
            Build {
                t: Some(new_tunnel(gw)),
                ..Default::default()
            }
        });
        absorb(b, l, &low);
        let t = b.t.as_mut().expect("tunnel present");
        let mut kind = "";
        if let Some(p) = packet_at.get(&l.n) {
            kind = "packet";
            match p.dir {
                Dir::Sent => {
                    t.sent += 1;
                    t.local.get_or_insert_with(|| p.src.clone());
                    t.remote.get_or_insert_with(|| p.dst.clone());
                }
                Dir::Received => {
                    t.received += 1;
                    t.local.get_or_insert_with(|| p.dst.clone());
                    t.remote.get_or_insert_with(|| p.src.clone());
                }
            }
        }
        for rule in RULES {
            if rule_hit(rule, &low) {
                let phase = if l.child.is_some()
                    || has_word(
                        &low,
                        &["quick", "child", "ipsec sa", "phase2", "phase 2", "esp"],
                    )
                    || t.phase1_up
                {
                    2
                } else {
                    1
                };
                add_finding(&mut self.found, rule, gw, l.n, Some(phase));
                kind = if rule.severity == Severity::Error {
                    "error"
                } else {
                    "warning"
                };
                break;
            }
        }
        if kind.is_empty() && low.contains("established") && !low.contains("not established") {
            kind = "up";
        }
        push_event(t, l.n, &l.msg, kind);
    }
}

/// Analyze one side's debug.
pub fn analyze(text: &str) -> SideResult {
    let r = parse::read(text, MAX_LINES);
    let mut acc = Acc::default();
    // Peer address to tunnel, learned from sent packets.
    for p in r.packets.iter().filter(|p| p.dir == Dir::Sent) {
        if let Some(g) = &p.gw {
            acc.by_remote
                .entry(p.dst.clone())
                .or_insert_with(|| g.clone());
        }
    }
    let packet_at: BTreeMap<usize, &Packet> = r.packets.iter().map(|p| (p.line, p)).collect();
    // Global lines seen before any tunnel is named wait for the first one.
    let mut pending: Vec<&Line> = Vec::new();
    for l in &r.lines {
        let gw = match (&l.gw, packet_at.get(&l.n)) {
            (Some(g), _) => Some(g.clone()),
            (None, Some(p)) if p.dir == Dir::Received => acc
                .by_remote
                .get(&p.src)
                .cloned()
                .or_else(|| acc.last_gw.clone()),
            (None, _) => acc.last_gw.clone(),
        };
        let Some(gw) = gw else {
            pending.push(l);
            continue;
        };
        for p in pending.drain(..) {
            acc.feed(p, &gw, &packet_at);
        }
        if l.gw.is_some() {
            acc.last_gw = Some(gw.clone());
        }
        acc.feed(l, &gw, &packet_at);
    }
    let Acc {
        mut tunnels,
        order,
        mut found,
        ..
    } = acc;

    let mut out = SideResult {
        total_lines: r.total,
        ike_lines: r.lines.len(),
        other_lines: r.other,
        ssl_vpn: r.ssl_vpn,
        truncated: r.lines.len() >= MAX_LINES,
        packets: r.packets.clone(),
        ..Default::default()
    };

    for name in &order {
        let mut t = tunnels
            .remove(name)
            .and_then(|b| b.t)
            .expect("tunnel built");
        // Inferred: we kept sending and nothing came back.
        if t.sent >= 2 && t.received == 0 && !found.keys().any(|(g, _)| g == name) {
            found.insert(
                (name.clone(), "no-reply"),
                Finding {
                    rule: "no-reply",
                    severity: Severity::Error,
                    title: "The peer never answered".into(),
                    detail: format!(
                        "This FortiGate sent {} IKE message(s) to {} and received none. Either the packets do not reach the peer (UDP 500/4500 blocked, wrong peer address, ISP or NAT device), the peer has no matching phase 1 and drops them silently, or its replies do not come back.",
                        t.sent,
                        t.remote.as_deref().unwrap_or("the peer")
                    ),
                    fix: "Add the other side's debug to see which way the packets are lost, or capture on the WAN: diagnose sniffer packet any 'host <peer> and (udp port 500 or udp port 4500)' 4".into(),
                    cli: None,
                    tunnel: Some(name.clone()),
                    side: None,
                    lines: t.events.iter().filter(|e| e.kind == "packet").map(|e| e.line).take(MAX_REFS).collect(),
                    count: t.sent,
                },
            );
        }
        let errors = found
            .iter()
            .any(|((g, _), f)| g == name && f.severity == Severity::Error);
        t.outcome = if t.phase2_up && !errors {
            Outcome::Up
        } else if errors {
            Outcome::Failed
        } else if t.phase1_up {
            Outcome::Phase1Only
        } else {
            Outcome::Unknown
        };
        // Our proposal against the peer's, per phase.
        for phase in [1u8, 2] {
            let ours: Vec<&Proposal> = t
                .proposals
                .iter()
                .filter(|p| p.phase == phase && p.origin == Origin::Ours)
                .collect();
            let peer: Vec<&Proposal> = t
                .proposals
                .iter()
                .filter(|p| p.phase == phase && p.origin == Origin::Peer)
                .collect();
            if !ours.is_empty() && !peer.is_empty() {
                out.diff.extend(diff_sets(name, phase, &ours, &peer));
            }
        }
        out.tunnels.push(t);
    }

    let mut findings: Vec<Finding> = found.into_values().collect();
    // Most severe first; within a severity, rule order (most specific first).
    let rank = |f: &Finding| {
        RULES
            .iter()
            .position(|r| r.id == f.rule)
            .unwrap_or(RULES.len())
    };
    findings.sort_by_key(|f| (f.severity, rank(f), f.lines.first().copied().unwrap_or(0)));
    // A PSK mismatch explains the generic authentication failure.
    let psk = findings_tunnels(&findings, "psk");
    findings.retain(|f| f.rule != "auth-failed" || !findings_has(&psk, f));
    out.findings = findings;
    out.headline = headline(&out);
    out
}

fn findings_tunnels(fs: &[Finding], rule: &str) -> Vec<String> {
    fs.iter()
        .filter(|f| f.rule == rule)
        .filter_map(|f| f.tunnel.clone())
        .collect()
}

fn findings_has(tunnels: &[String], f: &Finding) -> bool {
    f.tunnel.as_ref().is_some_and(|t| tunnels.contains(t))
}

/// One sentence describing the side.
pub fn headline(s: &SideResult) -> String {
    if s.ike_lines == 0 {
        return if s.ssl_vpn {
            "This is SSL VPN output. Only IPsec (diagnose debug application ike -1) is supported; SSL VPN is deprecated, move users to IPsec dial-up.".into()
        } else {
            "No IKE debug lines found. Paste the output of diagnose debug application ike -1."
                .into()
        };
    }
    let mut parts = Vec::new();
    for t in &s.tunnels {
        let first = s.findings.iter().find(|f| {
            f.tunnel.as_deref() == Some(t.name.as_str()) && f.severity == Severity::Error
        });
        let state = match (t.outcome, first) {
            (_, Some(f)) => format!(
                "failed: {}",
                f.title
                    .to_ascii_lowercase()
                    .replacen("ike", "IKE", 1)
                    .replacen("dh ", "DH ", 1)
            ),
            (Outcome::Up, None) => "up".into(),
            (Outcome::Phase1Only, None) => "phase 1 up, phase 2 not seen".into(),
            _ => "no outcome in this debug".into(),
        };
        parts.push(format!("{}: {}", t.name, state));
    }
    if parts.is_empty() {
        return "IKE lines found, but none name a tunnel.".into();
    }
    parts.join("; ")
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Synthetic debugs written to the FortiOS format with documentation
    //! addresses. Real samples replace these as they arrive.

    pub const P1_MISMATCH_RESPONDER: &str = "\
ike 0: comes 198.51.100.10:500->203.0.113.20:500,ifindex=5,vrf=0....
ike 0: IKEv1 exchange=Identity Protection id=1a2b3c4d5e6f7a8b/0000000000000000 len=548
ike 0:to-hq:7: responder: main mode get 1st message...
ike 0:to-hq:7: incoming proposal:
ike 0:to-hq:7: proposal id = 0:
ike 0:to-hq:7:   protocol id = ISAKMP:
ike 0:to-hq:7:      trans_id = KEY_IKE.
ike 0:to-hq:7:      encapsulation = IKE/none
ike 0:to-hq:7:         type=OAKLEY_ENCRYPT_ALG, val=AES_CBC, key-len=128
ike 0:to-hq:7:         type=OAKLEY_HASH_ALG, val=SHA.
ike 0:to-hq:7:         type=AUTH_METHOD, val=PRESHARED_KEY.
ike 0:to-hq:7:         type=OAKLEY_GROUP, val=MODP1024.
ike 0:to-hq:7: ISAKMP SA lifetime=86400
ike 0:to-hq:7: my proposal, gw to-hq:
ike 0:to-hq:7: proposal id = 1:
ike 0:to-hq:7:   protocol id = ISAKMP:
ike 0:to-hq:7:      trans_id = KEY_IKE.
ike 0:to-hq:7:      encapsulation = IKE/none
ike 0:to-hq:7:         type=OAKLEY_ENCRYPT_ALG, val=AES_CBC, key-len=256
ike 0:to-hq:7:         type=OAKLEY_HASH_ALG, val=SHA2_256.
ike 0:to-hq:7:         type=AUTH_METHOD, val=PRESHARED_KEY.
ike 0:to-hq:7:         type=OAKLEY_GROUP, val=MODP2048.
ike 0:to-hq:7: ISAKMP SA lifetime=86400
ike 0:to-hq:7: negotiation failure
ike Negotiate ISAKMP SA Error: ike 0:to-hq:7: no SA proposal chosen
";

    pub const P1_MISMATCH_INITIATOR: &str = "\
ike 0:to-branch:3: initiator: main mode is sending 1st message...
ike 0:to-branch:3: cookie 1a2b3c4d5e6f7a8b/0000000000000000
ike 0:to-branch:3: sent IKE msg (ident_i1send): 198.51.100.10:500->203.0.113.20:500, len=548, vrf=0, id=1a2b3c4d5e6f7a8b/0000000000000000
ike 0: comes 203.0.113.20:500->198.51.100.10:500,ifindex=3,vrf=0....
ike 0: IKEv1 exchange=Informational id=1a2b3c4d5e6f7a8b/0000000000000000 len=80
ike 0:to-branch:3: notify msg received: NO-PROPOSAL-CHOSEN
ike 0:to-branch:3: negotiation timeout, deleting
";

    pub const PSK: &str = "\
ike 0:to-branch:9: initiator: main mode is sending 5th message...
ike 0:to-branch:9: sent IKE msg (ident_i3send): 198.51.100.10:500->203.0.113.20:500, len=92, vrf=0, id=0123456789abcdef/fedcba9876543210
ike 0: comes 203.0.113.20:500->198.51.100.10:500,ifindex=3,vrf=0....
ike 0: IKEv1 exchange=Identity Protection id=0123456789abcdef/fedcba9876543210 len=92
ike 0:to-branch:9: probable pre-shared secret mismatch
ike 0:to-branch:9: authentication failed
";

    pub const NO_REPLY: &str = "\
ike 0:to-dc:1: initiating IKEv2 SA
ike 0:to-dc:1: sent IKE msg (SA_INIT): 198.51.100.10:500->203.0.113.30:500, len=532, vrf=0, id=aaaabbbbccccdddd/0000000000000000
ike 0:to-dc:1: sent IKE msg (RETRANSMIT_SA_INIT): 198.51.100.10:500->203.0.113.30:500, len=532, vrf=0, id=aaaabbbbccccdddd/0000000000000000
ike 0:to-dc:1: sent IKE msg (RETRANSMIT_SA_INIT): 198.51.100.10:500->203.0.113.30:500, len=532, vrf=0, id=aaaabbbbccccdddd/0000000000000000
";

    pub const UP_V2: &str = "\
ike V=root:0:to-dc:5: sent IKE msg (SA_INIT): 198.51.100.10:500->203.0.113.30:500, len=532, vrf=0, id=1111222233334444/0000000000000000
ike V=root:0: comes 203.0.113.30:500->198.51.100.10:500,ifindex=3,vrf=0....
ike V=root:0: IKEv2 exchange=SA_INIT_RESPONSE id=1111222233334444/5555666677778888 len=456
ike V=root:0:to-dc:5: NAT detected: ME
ike V=root:0:to-dc:5: sent IKE msg (AUTH): 198.51.100.10:4500->203.0.113.30:4500, len=320, vrf=0, id=1111222233334444/5555666677778888
ike V=root:0: comes 203.0.113.30:4500->198.51.100.10:4500,ifindex=3,vrf=0....
ike V=root:0: IKEv2 exchange=AUTH_RESPONSE id=1111222233334444/5555666677778888 len=256
ike V=root:0:to-dc:5: established IKE SA 1111222233334444/5555666677778888
ike V=root:0:to-dc:5:12: added IPsec SA: SPI 8f2e1a01
";

    pub const NO_POLICY: &str = "\
ike 0:to-branch:4: established IKE SA 0011223344556677/8899aabbccddeeff
ike 0:to-branch:4:20: ignoring request to establish IPsec SA, no policy configured
";

    pub const SELECTORS: &str = "\
ike 0:to-branch:6: established IKE SA 0011223344556677/8899aabbccddeeff
ike 0:to-branch:6:21: peer proposal is: peer:0:10.20.0.0-10.20.0.255:0, me:0:10.10.0.0-10.10.0.255:0
ike 0:to-branch:6:21: no matching phase2 found
ike 0:to-branch:6:21: failed to get responder Quick Mode proposal
";
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    fn rules(s: &SideResult) -> Vec<&'static str> {
        s.findings.iter().map(|f| f.rule).collect()
    }

    #[test]
    fn proposal_mismatch_with_diff() {
        let s = analyze(P1_MISMATCH_RESPONDER);
        assert_eq!(s.tunnels.len(), 1);
        let t = &s.tunnels[0];
        assert_eq!(t.ike_version, Some(1));
        assert_eq!(t.mode.as_deref(), Some("main"));
        assert_eq!(t.role.as_deref(), Some("responder"));
        assert_eq!(t.outcome, Outcome::Failed);
        assert_eq!(t.received, 1);
        assert_eq!(rules(&s), vec!["no-proposal"]);
        assert_eq!(s.findings[0].title, "No proposal chosen (phase 1)");
        let bad: Vec<&str> = s
            .diff
            .iter()
            .filter(|d| !d.matches)
            .map(|d| d.category.as_str())
            .collect();
        assert_eq!(bad, vec!["Encryption", "Integrity", "DH group"]);
        assert!(s.diff.iter().any(|d| d.category == "Encryption"
            && d.left == vec!["AES_CBC-256"]
            && d.right == vec!["AES_CBC-128"]));
        assert!(
            s.diff
                .iter()
                .any(|d| d.category == "Auth method" && d.matches)
        );
        assert!(
            s.headline
                .contains("to-hq: failed: no proposal chosen (phase 1)"),
            "{}",
            s.headline
        );
    }

    #[test]
    fn psk_hides_generic_auth() {
        let s = analyze(PSK);
        assert_eq!(rules(&s), vec!["psk"]);
        assert!(
            s.findings[0]
                .cli
                .as_deref()
                .unwrap()
                .contains("edit \"to-branch\"")
        );
    }

    #[test]
    fn no_reply_inferred() {
        let s = analyze(NO_REPLY);
        assert_eq!(rules(&s), vec!["no-reply"]);
        assert_eq!(s.tunnels[0].sent, 3);
        assert_eq!(s.tunnels[0].ike_version, Some(2));
        assert!(s.findings[0].detail.contains("203.0.113.30"));
    }

    #[test]
    fn tunnel_up() {
        let s = analyze(UP_V2);
        let t = &s.tunnels[0];
        assert_eq!(t.outcome, Outcome::Up);
        assert_eq!(t.nat.as_deref(), Some("NAT detected: ME"));
        assert_eq!((t.sent, t.received), (2, 2));
        assert!(s.findings.is_empty());
        assert_eq!(s.headline, "to-dc: up");
    }

    #[test]
    fn policy_and_selectors() {
        let s = analyze(NO_POLICY);
        assert_eq!(rules(&s), vec!["no-policy"]);
        assert_eq!(s.tunnels[0].outcome, Outcome::Failed);
        let s = analyze(SELECTORS);
        assert_eq!(rules(&s), vec!["p2-selectors"]);
        assert_eq!(s.findings[0].count, 2);
        assert_eq!(s.tunnels[0].selectors.len(), 1);
    }

    #[test]
    fn empty_and_ssl() {
        assert!(analyze("").headline.starts_with("No IKE debug lines"));
        let s =
            analyze("[1234:root:5]sslvpn_login_unknown_user:1\n[1234:root:5]SSL state:fatal alert");
        assert!(s.ssl_vpn);
        assert!(s.headline.contains("deprecated"));
    }
}
