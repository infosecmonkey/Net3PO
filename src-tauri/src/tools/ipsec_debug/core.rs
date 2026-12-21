//! IPsec debug analysis for one FortiGate: lines are grouped per tunnel,
//! proposals and selectors are collected, and known failure messages are
//! turned into findings that point back at their lines. A cause is only
//! reported when a line states it; inferences (for example "the peer never
//! answered") say what they are based on.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use super::parse::{self, Dir, Filter, Line, Packet};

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
/// `TSi_0 0:10.10.1.0-10.10.1.255:0`
static TS: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)^TS(?P<w>[ir])_\d+\s+\d+:(?P<a>\d+\.\d+\.\d+\.\d+)-(?P<b>\d+\.\d+\.\d+\.\d+):\d+")
});
/// `traffic triggered, serial=1 6:10.10.9.141:514->6:10.20.1.11:22530`
static TRIGGER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)traffic triggered, serial=\d+\s+\d+:(?P<s>\d+\.\d+\.\d+\.\d+):\d+->\d+:(?P<d>\d+\.\d+\.\d+\.\d+):\d+",
    )
});
/// `received peer identifier RFC822_ADDR '@branch'`, `peer identifier IPV4_ADDR 203.0.113.20`
static PEER_ID: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)peer identifier\s+\S+\s+'?(?P<v>[^'\s]+)'?"));
static PFS_GROUP: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)pfs enabled, group=(\d+)"));
static MATCHED_GW: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)matched gateway\s+(?P<g>[^\s,]+)"));
static INSTANCE: LazyLock<Regex> = LazyLock::new(|| re(r"^(?P<base>.+)_\d+$"));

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
    /// ID the peer sent, or the dial-up peer ID from the line prefix.
    pub peer_id: Option<String>,
    /// Phase 2 names seen in line prefixes.
    pub phase2: Vec<String>,
    /// enabled, disabled or "group N".
    pub pfs: Option<String>,
    /// Dial-up instances (`name_0`) folded into this tunnel.
    pub instances: Vec<String>,
    /// INFORMATIONAL deletes the peer sent.
    pub peer_deletes: usize,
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
    /// `diagnose vpn ike log filter` settings found in the paste.
    pub filter: Filter,
    /// Lines carrying IKE or ESP session keys (hidden from the timeline).
    pub key_lines: usize,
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
        id: "peer-id",
        severity: Severity::Error,
        any: &[
            "gw validation failed",
            "gateway validation failed",
            "peer id mismatch",
            "peerid mismatch",
            "peer identifier mismatch",
            "peer id does not match",
        ],
        and: &[],
        title: "Peer ID does not match",
        detail: "The peer authenticated with an ID this phase 1 does not accept (FortiOS logs gw validation failed). The peer's localid differs from this side's peerid, or peertype limits the IDs accepted.",
        fix: "Set the peer's localid to the ID this side expects, or change peertype and peerid here to accept the ID the peer sends.",
        cli: Some(
            "config vpn ipsec phase1-interface\n    edit \"{tunnel}\"\n        set peertype one\n        set peerid \"<ID the peer sends>\"\n    next\nend",
        ),
    },
    Rule {
        id: "no-gateway",
        severity: Severity::Error,
        any: &[
            "no matching gateway",
            "no gw found",
            "no gateway found",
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
        id: "invalid-spi",
        severity: Severity::Warning,
        any: &["invalid ike request spi"],
        and: &[],
        title: "A request for an unknown IKE SA was dropped",
        detail: "The request carried IKE SPIs this FortiGate does not hold: the SA was already deleted here, belongs to a phase 1 the debug filter hides, or the peer is retrying an old exchange.",
        fix: "Look for the earlier failure for the same SPI on this side. Run the debug with only the address filters to see every gateway.",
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
    Rule {
        id: "peer-delete",
        severity: Severity::Info,
        any: &["processing delete request"],
        and: &[],
        title: "The peer deleted an SA",
        detail: "The peer sent an INFORMATIONAL delete. Usual causes: a config change on the peer (phase 2, firewall policy, interface), a rekey, or the tunnel being brought down there.",
        fix: "If it repeats, check the peer's event log at the time of each delete.",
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

/// Phase 1 and phase 2 words that mark a line as phase 2.
const P2_WORDS: &[&str] = &[
    "quick", "child", "ipsec sa", "phase2", "phase 2", "esp", "ph2",
];

#[derive(Default)]
struct Build {
    t: Option<Tunnel>,
    current: Option<usize>,
    origin: Option<Origin>,
    /// Exchange of the last packet seen for this tunnel.
    last_kind: String,
    /// A phase 2 proposal was accepted and its response not yet sent.
    p2_accepted: bool,
    /// Reading the TSi / TSr lines after `accepted proposal:`.
    in_accepted: bool,
    accepted: Vec<(char, Ipv4Addr, Ipv4Addr)>,
    subset: bool,
    dynamic: Vec<usize>,
    triggers: Vec<(Ipv4Addr, Ipv4Addr)>,
    /// Last line where phase 2 came up.
    up_line: Option<usize>,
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
        peer_id: None,
        phase2: Vec::new(),
        pfs: None,
        instances: Vec::new(),
        peer_deletes: 0,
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

/// Hex payload dumps (`out`, `in`, `enc`, `dec`).
fn is_dump(msg: &str) -> bool {
    let Some((word, rest)) = msg.split_once(' ') else {
        return false;
    };
    matches!(word, "out" | "in" | "enc" | "dec")
        && rest.len() >= 16
        && rest.bytes().take(64).all(|b| b.is_ascii_hexdigit())
}

/// Lines carrying IKE (`SK_ei 32:...`) or ESP (`key 32:... auth 32:...`) keys.
fn has_keys(low: &str) -> bool {
    (low.contains(" sk_") && low.contains("ike sa "))
        || (low.contains("ipsec sa ") && (low.contains(" key ") || low.contains(" auth ")))
}

fn ip(s: &str) -> Option<Ipv4Addr> {
    s.parse().ok()
}

/// `10.10.1.0-10.10.1.255` as `10.10.1.0/24` when it is one prefix.
fn range_text(a: Ipv4Addr, b: Ipv4Addr) -> String {
    let (x, y) = (u32::from(a), u32::from(b));
    if x <= y {
        let size = u64::from(y - x) + 1;
        if size.is_power_of_two() && u64::from(x) % size == 0 {
            return format!("{a}/{}", 32 - size.trailing_zeros());
        }
    }
    format!("{a}-{b}")
}

fn within(v: Ipv4Addr, a: Ipv4Addr, b: Ipv4Addr) -> bool {
    a <= v && v <= b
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
    if low.starts_with("initiator") || low.contains(" initiator:") || low.starts_with("initiating")
    {
        set_role(t, "initiator");
    } else if low.starts_with("responder") || low.contains(" responder:") {
        set_role(t, "responder");
    }
    if let Some(i) = low.find("nat detected")
        && !low.contains("not detected")
    {
        t.nat = Some(l.msg[i..].trim_end_matches('.').to_string());
    }
    if let Some(p) = &l.p2
        && !t.phase2.contains(p)
        && t.phase2.len() < 50
    {
        t.phase2.push(p.clone());
    }
    if let Some(c) = PEER_ID.captures(&l.msg) {
        t.peer_id = Some(c["v"].to_string());
    } else if t.peer_id.is_none() {
        t.peer_id.clone_from(&l.peer_id);
    }
    if let Some(c) = PFS_GROUP.captures(low) {
        t.pfs = Some(format!("group {}", &c[1]));
    } else if low.contains("pfs enabled") && t.pfs.is_none() {
        t.pfs = Some("enabled".into());
    } else if low.contains("pfs is disabled") {
        t.pfs.get_or_insert_with(|| "disabled".into());
    }
    if low.contains("processing delete request") {
        t.peer_deletes += 1;
    }
    if (low.contains("established") && !low.contains("not established"))
        && !low.contains("establish ipsec sa")
        || low.contains("authentication succeeded")
    {
        t.phase1_up = true;
        if l.child.is_some() && (low.contains("ipsec") || low.contains("child")) {
            t.phase2_up = true;
            b.up_line = Some(l.n);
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
            "static tunnel up event",
            "sending snmp tunnel up trap",
        ],
    ) {
        t.phase2_up = true;
        t.phase1_up = true;
        b.up_line = Some(l.n);
    }
    // Selectors: the accepted set, narrowing and traffic that triggered a negotiation.
    if low.starts_with("accepted proposal") {
        b.in_accepted = true;
        b.p2_accepted = true;
        b.accepted.clear();
    } else if let Some(c) = TS.captures(&l.msg) {
        if b.in_accepted
            && let (Some(x), Some(y)) = (ip(&c["a"]), ip(&c["b"]))
        {
            let w = if c["w"].eq_ignore_ascii_case("i") {
                'i'
            } else {
                'r'
            };
            b.accepted.retain(|(k, _, _)| *k != w);
            b.accepted.push((w, x, y));
        }
    } else {
        b.in_accepted = false;
    }
    if low.contains("matched by subset") {
        b.subset = true;
    }
    if (low.contains("add dynamic ipsec sa selectors")
        || low.contains("added dynamic ipsec sa proxyids"))
        && b.dynamic.len() < MAX_REFS
    {
        b.dynamic.push(l.n);
    }
    if let Some(c) = TRIGGER.captures(&l.msg)
        && let (Some(x), Some(y)) = (ip(&c["s"]), ip(&c["d"]))
        && b.triggers.len() < 2000
        && !b.triggers.contains(&(x, y))
    {
        b.triggers.push((x, y));
    }
    if has_word(
        low,
        &[
            "tsi_",
            "tsr_",
            "tsi ",
            "tsr ",
            "proxy id",
            "proxyid",
            "src-subnet",
            "dst-subnet",
            "peer proposal is",
            "src 0 ",
            "dst 0 ",
        ],
    ) && !low.contains("ts_unacceptable")
        && t.selectors.len() < 200
        && !t.selectors.iter().any(|e| e.text == l.msg)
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
            "incoming child sa proposal",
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
    let phase = if l.child.is_some()
        || l.p2.is_some()
        || has_word(low, &["esp", "ipsec", "quick mode", "child"])
    {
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
    // Repeated negotiations print the same proposal again; keep one copy.
    if t.proposals.len() > 1 && b.current == Some(t.proposals.len() - 1) && header.is_none() {
        let last = &t.proposals[t.proposals.len() - 1];
        let dup = t.proposals[..t.proposals.len() - 1]
            .iter()
            .any(|p| p.origin == last.origin && p.phase == last.phase && p.attrs == last.attrs);
        if dup && low.contains("lifetime") {
            t.proposals.pop();
            b.current = None;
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

/// "Encryption AES_CBC-256; DH group ECP384, ECP521" for a set of proposals.
fn offer_text(ps: &[&Proposal]) -> String {
    CATS.iter()
        .filter(|c| **c != "Lifetime")
        .filter_map(|c| {
            let v = values(ps, c);
            (!v.is_empty()).then(|| format!("{c} {}", v.join(", ")))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

type Found = BTreeMap<(String, &'static str), Finding>;

fn add_finding(
    map: &mut Found,
    rule: &Rule,
    tunnel: &str,
    line: usize,
    phase: u8,
    p2: Option<&str>,
) {
    let key = (tunnel.to_string(), rule.id);
    let f = map.entry(key).or_insert_with(|| {
        let mut f = Finding {
            rule: rule.id,
            severity: rule.severity,
            title: rule.title.to_string(),
            detail: rule.detail.to_string(),
            fix: rule.fix.to_string(),
            cli: rule.cli.map(|c| fill(c, tunnel)),
            tunnel: Some(tunnel.to_string()),
            side: None,
            lines: Vec::new(),
            count: 0,
        };
        if rule.id == "no-proposal" {
            if phase == 2 {
                f.title = "No proposal chosen (phase 2)".into();
                f.detail = "The phase 2 proposals have nothing in common: encryption, integrity, PFS / DH group or ESN differ.".into();
                f.fix = "Set the same phase 2 proposal, PFS setting and DH group on both sides.".into();
                f.cli = Some(format!(
                    "config vpn ipsec phase2-interface\n    edit \"{}\"\n        set proposal <same as the peer>\n        set pfs <enable|disable, same as the peer>\n        set dhgrp <same as the peer>\n    next\nend",
                    p2.unwrap_or(tunnel)
                ));
            } else {
                f.title = "No proposal chosen (phase 1)".into();
            }
        }
        f
    });
    f.count += 1;
    if f.lines.len() < MAX_REFS {
        f.lines.push(line);
    }
}

fn new_finding(rule: &'static str, severity: Severity, tunnel: Option<&str>) -> Finding {
    Finding {
        rule,
        severity,
        title: String::new(),
        detail: String::new(),
        fix: String::new(),
        cli: None,
        tunnel: tunnel.map(str::to_string),
        side: None,
        lines: Vec::new(),
        count: 1,
    }
}

#[derive(Default)]
struct Acc {
    tunnels: BTreeMap<String, Build>,
    order: Vec<String>,
    found: Found,
    last_gw: Option<String>,
    by_remote: BTreeMap<String, String>,
    /// (line, gateway) for every `matched gateway X`.
    matched: Vec<(usize, String)>,
    key_lines: usize,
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
        if let Some(g) = &l.gw
            && g != gw
        {
            let t = b.t.as_mut().expect("tunnel present");
            if !t.instances.contains(g) && t.instances.len() < 50 {
                t.instances.push(g.clone());
            }
        }
        if is_dump(&l.msg) {
            return;
        }
        if has_keys(&low) {
            self.key_lines += 1;
            return;
        }
        if let Some(c) = MATCHED_GW.captures(&l.msg) {
            self.matched.push((l.n, c["g"].to_string()));
        }
        absorb(b, l, &low);
        let mut kind = "";
        if let Some(p) = packet_at.get(&l.n) {
            kind = "packet";
            if !p.kind.is_empty() {
                b.last_kind = p.kind.to_ascii_uppercase();
            }
            let t = b.t.as_mut().expect("tunnel present");
            match p.dir {
                Dir::Sent => {
                    t.sent += 1;
                    t.local.get_or_insert_with(|| p.src.clone());
                    t.remote.get_or_insert_with(|| p.dst.clone());
                    let k = p.kind.to_ascii_uppercase();
                    if b.p2_accepted && (k == "AUTH_RESPONSE" || k == "CREATE_CHILD_RESPONSE") {
                        t.phase1_up = true;
                        t.phase2_up = true;
                        b.up_line = Some(l.n);
                        b.p2_accepted = false;
                    }
                }
                Dir::Received => {
                    t.received += 1;
                    t.local.get_or_insert_with(|| p.dst.clone());
                    t.remote.get_or_insert_with(|| p.src.clone());
                }
            }
        }
        let t = b.t.as_mut().expect("tunnel present");
        for rule in RULES {
            if rule_hit(rule, &low) {
                let phase = if l.child.is_some()
                    || l.p2.is_some()
                    || has_word(&low, P2_WORDS)
                    || b.last_kind.contains("CREATE_CHILD")
                    || b.last_kind.contains("QUICK")
                    || t.phase1_up
                {
                    2
                } else {
                    1
                };
                let p2 = l.p2.as_deref().or(t.phase2.first().map(String::as_str));
                add_finding(&mut self.found, rule, gw, l.n, phase, p2);
                kind = match rule.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                    Severity::Info => "info",
                };
                break;
            }
        }
        if kind.is_empty()
            && (low.contains("established") && !low.contains("not established")
                || low.contains("added ipsec sa"))
        {
            kind = "up";
        }
        push_event(t, l.n, &l.msg, kind);
    }
}

fn has_error(found: &Found, name: &str) -> bool {
    found
        .iter()
        .any(|((g, _), f)| g == name && f.severity == Severity::Error)
}

fn last_line(f: &Finding) -> usize {
    f.lines.iter().copied().max().unwrap_or(0)
}

/// Per IKE SA (initiator SPI): exchanges sent and received by one tunnel.
#[derive(Default)]
struct Sa {
    sent: BTreeSet<String>,
    received: BTreeSet<String>,
    first: Option<usize>,
    auth_line: Option<usize>,
}

fn sas(packets: &[Packet], name: &str, canon: &dyn Fn(&str) -> String) -> BTreeMap<String, Sa> {
    let mut owner: BTreeMap<&str, String> = BTreeMap::new();
    for p in packets {
        if let (Some(s), Some(g)) = (&p.ispi, &p.gw) {
            owner.entry(s.as_str()).or_insert_with(|| canon(g));
        }
    }
    let mut out: BTreeMap<String, Sa> = BTreeMap::new();
    for p in packets {
        let Some(s) = &p.ispi else { continue };
        if owner.get(s.as_str()).map(String::as_str) != Some(name) {
            continue;
        }
        let sa = out.entry(s.clone()).or_default();
        sa.first.get_or_insert(p.line);
        let k = p.kind.to_ascii_uppercase();
        if p.dir == Dir::Sent {
            if k.ends_with("AUTH") && sa.auth_line.is_none() {
                sa.auth_line = Some(p.line);
            }
            sa.sent.insert(k);
        } else {
            sa.received.insert(k);
        }
    }
    out
}

/// Findings that need the whole tunnel: no answer, AUTH ignored, narrowed selectors.
fn infer(t: &Tunnel, b: &Build, sa: &BTreeMap<String, Sa>, found: &mut Found, timeout: bool) {
    let name = t.name.as_str();
    let peer = t.remote.as_deref().unwrap_or("the peer");
    if !t.phase2_up {
        // SA_INIT answered, AUTH never answered.
        let ignored: Vec<&Sa> = sa
            .values()
            .filter(|s| {
                s.auth_line.is_some()
                    && s.received.iter().any(|k| k.starts_with("SA_INIT"))
                    && !s.received.iter().any(|k| k.starts_with("AUTH"))
            })
            .collect();
        if !ignored.is_empty() && !has_error(found, name) {
            let mut f = new_finding("auth-unanswered", Severity::Error, Some(name));
            f.title = "The peer answered SA_INIT but never answered AUTH".into();
            f.detail = format!(
                "{} attempt(s): {peer} answered IKE_SA_INIT, then ignored this side's IKE_AUTH until the negotiation timed out. A FortiGate responder drops AUTH without a reply when it fails there: the peer ID / local ID does not match (gw validation failed), the pre-shared key differs, or the request matched a different phase 1 on the peer (often a dial-up gateway) because this side's proposal, DH groups or IKE settings do not fit the intended one.",
                ignored.len()
            );
            f.fix = "Add the peer's debug for the same attempt as the second side: it names the reason. Meanwhile check the local ID this side sends, the pre-shared key, and the phase 1 proposal and DH groups against the peer's.".into();
            f.cli = Some(fill(
                "config vpn ipsec phase1-interface\n    edit \"{tunnel}\"\n        set localid \"<ID the peer expects>\"\n        set psksecret <same key as the peer>\n    next\nend",
                name,
            ));
            f.lines = ignored
                .iter()
                .filter_map(|s| s.auth_line)
                .take(MAX_REFS)
                .collect();
            f.count = ignored.len();
            found.insert((name.to_string(), "auth-unanswered"), f);
        }
        // Nothing ever came back.
        let retried = sa
            .values()
            .any(|s| s.sent.iter().any(|k| k.starts_with("RETRANSMIT")));
        if t.sent > 0
            && t.received == 0
            && (retried || t.sent >= 2 || timeout)
            && !has_error(found, name)
        {
            let mut f = new_finding("no-reply", Severity::Error, Some(name));
            f.title = "The peer never answered".into();
            f.detail = format!(
                "This FortiGate sent {} IKE message(s) to {peer} and received none. Either the packets do not reach the peer (UDP 500/4500 blocked, wrong peer address, ISP or NAT device), the peer has no matching phase 1 and drops them, or its replies do not come back.",
                t.sent
            );
            f.fix = "Add the other side's debug to see which way the packets are lost, or capture on the WAN: diagnose sniffer packet any 'host <peer> and (udp port 500 or udp port 4500)' 4".into();
            f.lines = t
                .events
                .iter()
                .filter(|e| e.kind == "packet")
                .map(|e| e.line)
                .take(MAX_REFS)
                .collect();
            f.count = t.sent;
            found.insert((name.to_string(), "no-reply"), f);
        }
    }
    // The peer narrowed the selectors and FortiOS installed dynamic ones.
    if b.subset && !b.dynamic.is_empty() {
        let tsi = b.accepted.iter().find(|(w, _, _)| *w == 'i');
        let tsr = b.accepted.iter().find(|(w, _, _)| *w == 'r');
        let (Some(&(_, ia, ib)), Some(&(_, ra, rb))) = (tsi, tsr) else {
            return;
        };
        let outside: Vec<String> = b
            .triggers
            .iter()
            .filter(|(s, d)| {
                !(within(*s, ia, ib) && within(*d, ra, rb)
                    || within(*s, ra, rb) && within(*d, ia, ib))
            })
            .map(|(s, d)| format!("{s} -> {d}"))
            .collect();
        let children = t
            .events
            .iter()
            .filter(|e| e.kind == "packet" && e.text.contains("(CREATE_CHILD)"))
            .count();
        let sev = if outside.is_empty() {
            Severity::Warning
        } else {
            Severity::Error
        };
        let mut f = new_finding("p2-narrowed", sev, Some(name));
        f.title = "The peer narrowed phase 2 to a subset of the selectors".into();
        let mut detail = format!(
            "The negotiation settled on TSi {} <-> TSr {} only (FortiOS logged phase2 matched by subset and installed dynamic selectors). {children} child SA negotiation(s) followed in this debug.",
            range_text(ia, ib),
            range_text(ra, rb),
        );
        if !outside.is_empty() {
            let shown: Vec<&str> = outside.iter().take(5).map(String::as_str).collect();
            detail.push_str(&format!(
                " {} traffic flow(s) outside that range triggered negotiations the SA cannot carry, for example {}.",
                outside.len(),
                shown.join(", ")
            ));
        }
        f.detail = detail;
        f.fix = "Make the selectors identical: this side's src-subnet must be the peer's dst-subnet and the other way round. If one side uses 0.0.0.0/0, use it on both, or set the exact subnets on both.".into();
        f.cli = Some(format!(
            "config vpn ipsec phase2-interface\n    edit \"{}\"\n        set src-subnet <local subnet, same as the peer's dst-subnet>\n        set dst-subnet <remote subnet, same as the peer's src-subnet>\n    next\nend",
            t.phase2.first().map(String::as_str).unwrap_or(name)
        ));
        f.lines = b.dynamic.clone();
        f.count = b.dynamic.len();
        found.insert((name.to_string(), "p2-narrowed"), f);
    }
}

/// Analyze one side's debug.
pub fn analyze(text: &str) -> SideResult {
    let r = parse::read(text, MAX_LINES);
    // Gateway names and their peer addresses, for folding dial-up instances.
    let mut gw_remote: BTreeMap<String, String> = BTreeMap::new();
    for p in r.packets.iter().filter(|p| p.dir == Dir::Sent) {
        if let Some(g) = &p.gw {
            gw_remote.entry(g.clone()).or_insert_with(|| p.dst.clone());
        }
    }
    let names: BTreeSet<&str> = r.lines.iter().filter_map(|l| l.gw.as_deref()).collect();
    let canon = |g: &str| -> String {
        if let Some(c) = INSTANCE.captures(g) {
            let base = &c["base"];
            if names.contains(base) {
                let same = match (gw_remote.get(base), gw_remote.get(g)) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                };
                if same {
                    return base.to_string();
                }
            }
        }
        g.to_string()
    };
    let mut acc = Acc::default();
    for p in r.packets.iter().filter(|p| p.dir == Dir::Sent) {
        if let Some(g) = &p.gw {
            acc.by_remote
                .entry(p.dst.clone())
                .or_insert_with(|| canon(g));
        }
    }
    let packet_at: BTreeMap<usize, &Packet> = r.packets.iter().map(|p| (p.line, p)).collect();
    // Lines seen before any tunnel is named wait for the first one.
    let mut pending: Vec<&Line> = Vec::new();
    for l in r.lines.iter().filter(|l| !l.is_daemon()) {
        let gw = match (&l.gw, packet_at.get(&l.n)) {
            (Some(g), _) => Some(canon(g)),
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
    if !pending.is_empty() {
        // No line ever named a gateway: group under the peer address.
        let name = pending
            .iter()
            .find_map(|l| packet_at.get(&l.n))
            .map(|p| {
                let peer = if p.dir == Dir::Received {
                    &p.src
                } else {
                    &p.dst
                };
                format!("peer {peer}")
            })
            .unwrap_or_else(|| "unnamed".into());
        for p in pending.drain(..) {
            acc.feed(p, &name, &packet_at);
        }
    }
    let Acc {
        mut tunnels,
        order,
        mut found,
        matched,
        key_lines,
        ..
    } = acc;

    let mut out = SideResult {
        total_lines: r.total,
        ike_lines: r.lines.len(),
        other_lines: r.other,
        ssl_vpn: r.ssl_vpn,
        truncated: r.lines.len() >= MAX_LINES,
        packets: r.packets.clone(),
        filter: r.filter.clone(),
        key_lines,
        ..Default::default()
    };

    for name in &order {
        let mut b = tunnels.remove(name).expect("tunnel built");
        let mut t = b.t.take().expect("tunnel built");
        // Failures before the tunnel finally came up were earlier attempts.
        if t.phase2_up
            && let Some(up) = b.up_line
        {
            for ((g, id), f) in found.iter_mut() {
                if g == name
                    && f.severity != Severity::Info
                    && RULES.iter().any(|r| r.id == *id)
                    && last_line(f) < up
                {
                    f.severity = Severity::Info;
                    f.title = format!("Earlier attempt: {}", lower_first(&f.title));
                }
            }
        }
        let timeout = found.contains_key(&(name.clone(), "timeout"));
        let flows = sas(&r.packets, name, &canon);
        infer(&t, &b, &flows, &mut found, timeout);
        let late_error = found.iter().any(|((g, _), f)| {
            g == name
                && f.severity == Severity::Error
                && b.up_line.is_none_or(|up| last_line(f) > up)
        });
        t.outcome = if t.phase2_up && !late_error {
            Outcome::Up
        } else if has_error(&found, name) {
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

    side_findings(&mut out, &mut found, &matched, &r.lines);
    // Facts that make a rule's text specific.
    for t in &mut out.tunnels {
        if let Some(f) = found.get_mut(&(t.name.clone(), "peer-id"))
            && let Some(id) = &t.peer_id
        {
            f.detail.push_str(&format!(" The peer sent ID {id}."));
        }
        if let Some(f) = found.get_mut(&(t.name.clone(), "no-proposal"))
            && f.title.contains("phase 2")
            && let Some(pfs) = &t.pfs
        {
            f.detail.push_str(&format!(
                " This side has PFS {pfs}; check that the peer matches it."
            ));
        }
        if t.outcome != Outcome::Up && has_error(&found, &t.name) {
            t.outcome = Outcome::Failed;
        }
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

fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) if !s.starts_with("IKE") && !s.starts_with("DH") => {
            f.to_lowercase().chain(c).collect()
        }
        _ => s.to_string(),
    }
}

/// Findings about the debug as a whole: filters, wrong gateway, keys, no traffic, healthy tunnels.
fn side_findings(
    out: &mut SideResult,
    found: &mut Found,
    matched: &[(usize, String)],
    lines: &[Line],
) {
    let filter_name = out.filter.name.clone();
    // A dial-up hub logs each peer as an instance `name_0`; a name filter hides it.
    let mut hidden: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for l in lines {
        let Some(g) = l.gw.as_deref() else { continue };
        let Some(c) = INSTANCE.captures(g) else {
            continue;
        };
        let base = c.name("base").map_or("", |m| m.as_str());
        if filter_name.as_deref().is_some_and(|x| x != base) {
            continue;
        }
        let e = hidden.entry(g).or_insert((l.n, 0));
        if !l.msg.to_ascii_lowercase().starts_with("sent ike msg") && !is_dump(&l.msg) {
            e.1 += 1;
        }
    }
    for (inst, (first, detail_lines)) in hidden {
        if detail_lines > 3 {
            continue;
        }
        let owner = out
            .tunnels
            .iter()
            .find(|t| t.name == inst || t.instances.iter().any(|i| i == inst));
        let up = owner.is_some_and(|t| t.outcome == Outcome::Up);
        let tunnel = owner.map_or_else(|| inst.to_string(), |t| t.name.clone());
        let mut f = new_finding(
            "filter-hides",
            if up {
                Severity::Info
            } else {
                Severity::Warning
            },
            Some(&tunnel),
        );
        let base = inst.rsplit_once('_').map_or(inst, |(b, _)| b);
        match &filter_name {
            Some(x) => {
                f.title = format!("The name filter hides the dial-up instance {inst}");
                f.detail = format!(
                    "The debug was filtered with log filter name {x}, but this tunnel runs as the dial-up instance {inst}. Its lines show only the packets it sent, so proposals, selectors and errors for it are missing."
                );
            }
            None => {
                f.title = format!("Only packets are logged for the dial-up instance {inst}");
                f.detail = format!(
                    "{inst} is a dial-up instance of {base}. Its lines show only the packets it sent, so proposals, selectors and errors for it are missing. This happens when the debug is filtered with log filter name {base}."
                );
            }
        }
        f.fix = "Run the debug again with only the address filters (rem-addr4 and loc-addr4), not the name filter.".into();
        f.cli = Some("diagnose vpn ike log filter clear\ndiagnose vpn ike log filter rem-addr4 <peer address>".into());
        f.lines = vec![first];
        found.insert((tunnel, "filter-hides"), f);
    }
    // The responder matched a different phase 1 than the one filtered on.
    if let Some(x) = &filter_name {
        let prefix = format!("{x}_");
        for (line, y) in matched {
            if y == x || y.starts_with(&prefix) || found.contains_key(&(y.clone(), "wrong-gateway"))
            {
                continue;
            }
            let offer = out
                .tunnels
                .iter()
                .find(|t| &t.name == y)
                .map(|t| {
                    let ps: Vec<&Proposal> = t
                        .proposals
                        .iter()
                        .filter(|p| p.phase == 1 && p.origin == Origin::Peer)
                        .collect();
                    offer_text(&ps)
                })
                .unwrap_or_default();
            let mut f = new_finding("wrong-gateway", Severity::Error, Some(y));
            f.title = format!("The peer matched phase 1 {y}, not {x}");
            f.detail = format!(
                "FortiOS takes the first phase 1 whose interface, peer address, IKE version, mode and proposal fit the request. {x} did not fit, so the peer landed on {y} and the negotiation failed there. The name filter ({x}) hides most of {y}'s lines.{}",
                if offer.is_empty() {
                    String::new()
                } else {
                    format!(" The peer offered: {offer}.")
                }
            );
            f.fix = format!(
                "Compare {x}'s proposal, DH groups, IKE version and mode with the peer's offer and make them match. To see the full reason, run the debug with only the address filters."
            );
            f.cli = Some(format!(
                "config vpn ipsec phase1-interface\n    edit \"{x}\"\n        set proposal <a proposal the peer offers>\n        set dhgrp <a group the peer offers>\n    next\nend"
            ));
            f.lines = matched
                .iter()
                .filter(|(_, g)| g == y)
                .map(|(n, _)| *n)
                .take(MAX_REFS)
                .collect();
            f.count = f.lines.len();
            if f.lines.is_empty() {
                f.lines.push(*line);
            }
            found.insert((y.clone(), "wrong-gateway"), f);
        }
    }
    if out.key_lines > 0 {
        let mut f = new_finding("keys", Severity::Info, None);
        f.title = "This debug contains session keys".into();
        f.detail = format!(
            "{} line(s) carry IKE or ESP keys (SK_ei, SK_er, key, auth). With a packet capture from the same time they decrypt the tunnel. They are left out of the timeline here.",
            out.key_lines
        );
        f.fix =
            "Use Redact for a ticket, which strips them, before sending the debug anywhere.".into();
        f.count = out.key_lines;
        found.insert((String::new(), "keys"), f);
    }
    if out.tunnels.is_empty() && out.ike_lines > 0 {
        let mut f = new_finding("no-traffic", Severity::Warning, None);
        f.title = "The debug ran but logged no IKE exchange".into();
        let filt = match (&out.filter.rem_addr, &filter_name) {
            (Some(a), _) => format!(" with the filter on peer {a}"),
            (None, Some(n)) => format!(" with the filter on {n}"),
            _ => String::new(),
        };
        f.detail = format!(
            "{} IKE daemon line(s) show the debug was on{filt}, but no IKE packet was sent or received. If the peer is trying to connect, its packets are dropped before they reach this FortiGate (ISP, upstream firewall, wrong peer address), or the filter excludes them.",
            out.ike_lines
        );
        f.fix = "Capture on this FortiGate's WAN while the peer retries, and check that the peer targets this interface's address.".into();
        f.cli = Some(
            "diagnose sniffer packet any 'host <peer> and (udp port 500 or udp port 4500)' 4"
                .into(),
        );
        found.insert((String::new(), "no-traffic"), f);
    }
    for t in &out.tunnels {
        let quiet = !found.iter().any(|((g, _), f)| {
            g == &t.name && matches!(f.severity, Severity::Error | Severity::Warning)
        });
        if t.outcome == Outcome::Up && quiet {
            let mut f = new_finding("healthy", Severity::Info, Some(&t.name));
            f.title = "IKE is healthy".into();
            f.detail = "Phase 1 and phase 2 came up in this debug. If traffic still fails, the cause is outside IKE: a missing or wrong firewall policy, a route, or the peer's policy. A missing policy does not show in the IKE debug.".into();
            f.fix =
                "Run a flow debug for the failing traffic and open it in Debug Flow Parser.".into();
            f.cli = Some("diagnose debug reset\ndiagnose debug flow filter addr <host>\ndiagnose debug flow show function-name enable\ndiagnose debug flow trace start 20\ndiagnose debug enable".into());
            found.insert((t.name.clone(), "healthy"), f);
        }
    }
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
    if s.tunnels.is_empty() {
        return match &s.filter.rem_addr {
            Some(a) => format!("The debug ran, but no IKE packet to or from {a} was logged."),
            None => "The debug ran, but no IKE exchange was logged.".into(),
        };
    }
    let mut parts = Vec::new();
    for t in &s.tunnels {
        let first = s.findings.iter().find(|f| {
            f.tunnel.as_deref() == Some(t.name.as_str()) && f.severity == Severity::Error
        });
        let state = match (t.outcome, first) {
            (Outcome::Up, Some(f)) => format!("up, but {}", lower_first(&f.title)),
            (_, Some(f)) => format!("failed: {}", lower_first(&f.title)),
            (Outcome::Up, None) => "up".into(),
            (Outcome::Phase1Only, None) => "phase 1 up, phase 2 not seen".into(),
            (Outcome::Failed, None) => "failed, see the other side".into(),
            (Outcome::Unknown, None) => "no outcome in this debug".into(),
        };
        parts.push(format!("{}: {}", t.name, state));
    }
    parts.join("; ")
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Synthetic debugs written to the FortiOS format with documentation
    //! addresses. The IKEv1 samples are synthetic; the IKEv2 cases in
    //! `fixtures/` come from FortiOS 7.x lab debugs rewritten with
    //! documentation addresses, made-up names and SPIs, and zeroed keys.

    /// One sanitized lab debug pair: (head end, remote site).
    macro_rules! pair {
        ($name:literal) => {
            (
                include_str!(concat!("fixtures/", $name, "_he.txt")),
                include_str!(concat!("fixtures/", $name, "_rs.txt")),
            )
        };
    }
    pub const GOOD: (&str, &str) = pair!("good");
    pub const LOCAL_ID: (&str, &str) = pair!("localid");
    pub const BLOCKED: (&str, &str) = pair!("blocked");
    pub const NO_POLICY_LAB: (&str, &str) = pair!("nopolicy");
    pub const P1_LAB: (&str, &str) = pair!("p1");
    pub const P2_PROPOSAL: (&str, &str) = pair!("p2prop");
    pub const P2_SELECTORS: (&str, &str) = pair!("p2sel");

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
        assert_eq!(rules(&s), vec!["healthy"]);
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
