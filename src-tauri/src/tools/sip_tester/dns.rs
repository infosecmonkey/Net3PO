//! RFC 3263 DNS chain for a SIP domain: NAPTR to SRV to A/AAAA. The lookups
//! run in `commands.rs`; the types, SRV name selection and the flagging of
//! problems are pure and unit tested here.

use serde::Serialize;

use super::message::Transport;

/// TTL below which a record is flagged as very low.
pub const TTL_LOW: u32 = 60;
/// TTL above which a record is flagged as very high.
pub const TTL_HIGH: u32 = 86_400;

/// Severity of a flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Level {
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Flag {
    pub level: Level,
    pub message: String,
}

impl Flag {
    fn new(level: Level, message: impl Into<String>) -> Self {
        Flag {
            level,
            message: message.into(),
        }
    }
}

/// One NAPTR record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NaptrRow {
    pub order: u16,
    pub preference: u16,
    pub flags: String,
    pub service: String,
    pub regexp: String,
    pub replacement: String,
    pub ttl: u32,
}

/// One address of an SRV target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddrRow {
    pub ip: String,
    pub ttl: u32,
}

/// One SRV record and its resolved target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SrvRow {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
    pub ttl: u32,
    pub addresses: Vec<AddrRow>,
    pub lookup_ms: u64,
    pub flags: Vec<Flag>,
}

/// One SRV name that was queried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SrvSet {
    pub name: String,
    pub transport: Transport,
    /// The NAPTR service that pointed here, if any.
    pub naptr_service: Option<String>,
    pub lookup_ms: u64,
    pub error: Option<String>,
    pub records: Vec<SrvRow>,
    pub flags: Vec<Flag>,
}

/// Whole chain for a domain.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsChain {
    pub domain: String,
    pub server: String,
    pub naptr: Vec<NaptrRow>,
    pub naptr_ms: u64,
    pub naptr_error: Option<String>,
    pub srv: Vec<SrvSet>,
    /// A/AAAA of the domain itself, used only when no SRV exists.
    pub fallback: Vec<AddrRow>,
    pub fallback_ms: u64,
    pub flags: Vec<Flag>,
}

/// NAPTR services this tool follows, with the default SRV prefix and transport.
pub const SERVICES: [(&str, &str, Transport); 3] = [
    ("SIP+D2U", "_sip._udp", Transport::Udp),
    ("SIP+D2T", "_sip._tcp", Transport::Tcp),
    ("SIPS+D2T", "_sips._tcp", Transport::Tls),
];

/// Which SRV names to query: NAPTR replacements for the SIP services first
/// (lowest order and preference), then any default `_sip._udp` style names
/// the NAPTR set did not cover. Returns (name, transport, naptr service).
pub fn srv_targets(domain: &str, naptr: &[NaptrRow]) -> Vec<(String, Transport, Option<String>)> {
    let mut rows: Vec<&NaptrRow> = naptr.iter().collect();
    rows.sort_by_key(|r| (r.order, r.preference));
    let mut out: Vec<(String, Transport, Option<String>)> = Vec::new();
    for r in rows {
        let Some((svc, prefix, t)) = SERVICES
            .iter()
            .find(|(s, _, _)| s.eq_ignore_ascii_case(&r.service))
        else {
            continue;
        };
        let repl = r.replacement.trim_end_matches('.');
        let name = if repl.is_empty() {
            format!("{prefix}.{domain}")
        } else {
            repl.to_string()
        };
        if !out.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(&name)) {
            out.push((name, *t, Some(svc.to_string())));
        }
    }
    for (_, prefix, t) in SERVICES {
        let name = format!("{prefix}.{domain}");
        if !out.iter().any(|(n, _, _)| n.eq_ignore_ascii_case(&name)) {
            out.push((name, t, None));
        }
    }
    out
}

fn ttl_flag(what: &str, ttl: u32) -> Option<Flag> {
    if ttl < TTL_LOW {
        Some(Flag::new(
            Level::Warn,
            format!(
                "{what} TTL {ttl}s is very low: extra lookups and slow failover if DNS is slow"
            ),
        ))
    } else if ttl > TTL_HIGH {
        Some(Flag::new(
            Level::Info,
            format!(
                "{what} TTL {ttl}s is very high: changes take more than a day to reach clients"
            ),
        ))
    } else {
        None
    }
}

fn is_private_text(ip: &str) -> bool {
    ip.parse().map(super::message::is_private).unwrap_or(false)
}

/// Flags for one SRV record after its target was resolved.
pub fn srv_row_flags(row: &SrvRow, transport: Transport) -> Vec<Flag> {
    let mut f = Vec::new();
    if row.target == "." || row.target.is_empty() {
        f.push(Flag::new(
            Level::Info,
            "target is \".\": the service is explicitly not offered",
        ));
        return f;
    }
    if row.addresses.is_empty() {
        f.push(Flag::new(
            Level::Error,
            format!("target {} does not resolve (no A or AAAA)", row.target),
        ));
    }
    if row.port == 0 {
        f.push(Flag::new(Level::Error, "port 0"));
    } else if row.port != transport.default_port() {
        f.push(Flag::new(
            Level::Info,
            format!(
                "non-standard port {} (usual for {} is {})",
                row.port,
                transport.via_name(),
                transport.default_port()
            ),
        ));
    }
    f.extend(ttl_flag("SRV", row.ttl));
    if let Some(a) = row.addresses.iter().find(|a| is_private_text(&a.ip)) {
        f.push(Flag::new(
            Level::Warn,
            format!(
                "target resolves to private address {}: unreachable from the internet",
                a.ip
            ),
        ));
    }
    if let Some(min) = row.addresses.iter().map(|a| a.ttl).min()
        && let Some(fl) = ttl_flag("A/AAAA", min)
    {
        f.push(fl);
    }
    f
}

/// Flags for one SRV name (set level).
pub fn srv_set_flags(set: &SrvSet) -> Vec<Flag> {
    let mut f = Vec::new();
    if set.records.is_empty() {
        if set.naptr_service.is_some() {
            f.push(Flag::new(
                Level::Error,
                format!("NAPTR points to {} but it has no SRV records", set.name),
            ));
        } else if let Some(e) = &set.error {
            f.push(Flag::new(Level::Info, format!("no records ({e})")));
        } else {
            f.push(Flag::new(Level::Info, "no records"));
        }
        return f;
    }
    let real: Vec<&SrvRow> = set.records.iter().filter(|r| r.target != ".").collect();
    if real.len() > 1 {
        let same_pri = real.iter().all(|r| r.priority == real[0].priority);
        let zero_w = real.iter().all(|r| r.weight == 0);
        if same_pri && zero_w {
            f.push(Flag::new(
                Level::Warn,
                "all records share one priority with weight 0: load is spread at random with no intended split (RFC 2782 suggests non-zero weights)",
            ));
        }
        let mut targets: Vec<String> = real
            .iter()
            .map(|r| format!("{}:{}", r.target.to_ascii_lowercase(), r.port))
            .collect();
        targets.sort();
        targets.dedup();
        if targets.len() < real.len() {
            f.push(Flag::new(Level::Warn, "duplicate target and port"));
        }
    } else if real.len() == 1 {
        f.push(Flag::new(
            Level::Info,
            "a single target: no DNS-level failover",
        ));
    }
    if real.iter().all(|r| r.addresses.is_empty()) && !real.is_empty() {
        f.push(Flag::new(Level::Error, "no target resolves"));
    }
    f
}

/// Flags for the chain as a whole.
pub fn chain_flags(chain: &DnsChain) -> Vec<Flag> {
    let mut f = Vec::new();
    let sip_naptr: Vec<&NaptrRow> = chain
        .naptr
        .iter()
        .filter(|r| {
            SERVICES
                .iter()
                .any(|(s, _, _)| s.eq_ignore_ascii_case(&r.service))
        })
        .collect();
    if chain.naptr.is_empty() {
        f.push(Flag::new(
            Level::Info,
            "no NAPTR records: clients go straight to SRV (RFC 3263 4.1)",
        ));
    } else if sip_naptr.is_empty() {
        f.push(Flag::new(
            Level::Warn,
            "NAPTR records exist but none for SIP+D2U, SIP+D2T or SIPS+D2T",
        ));
    }
    for r in &sip_naptr {
        if !r.flags.eq_ignore_ascii_case("s") {
            f.push(Flag::new(
                Level::Warn,
                format!(
                    "NAPTR {} has flags \"{}\": SIP expects \"S\" (next lookup is SRV)",
                    r.service, r.flags
                ),
            ));
        }
        if r.replacement.trim_end_matches('.').is_empty() {
            f.push(Flag::new(
                Level::Warn,
                format!("NAPTR {} has no replacement", r.service),
            ));
        }
        if let Some(fl) = ttl_flag(&format!("NAPTR {}", r.service), r.ttl) {
            f.push(fl);
        }
    }
    let any_srv = chain.srv.iter().any(|s| !s.records.is_empty());
    if !any_srv {
        if chain.fallback.is_empty() {
            f.push(Flag::new(
                Level::Error,
                "no SRV records and the domain has no A or AAAA: SIP clients cannot find a server",
            ));
        } else {
            f.push(Flag::new(
                Level::Warn,
                "no SRV records: clients fall back to the domain's A/AAAA on port 5060 (5061 for TLS)",
            ));
        }
    }
    if !chain
        .srv
        .iter()
        .any(|s| s.transport == Transport::Tls && !s.records.is_empty())
        && any_srv
    {
        f.push(Flag::new(Level::Info, "no SIPS (TLS) service published"));
    }
    f
}
