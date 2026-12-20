//! WHOIS / RDAP lookup: pure parsing for queries, the IANA RDAP bootstrap
//! registries, RDAP domain and autnum answers, RIPEstat routing data and
//! WHOIS referrals. The network requests live in `commands`. Every answer is
//! untrusted input: list lengths, strings and nesting are bounded.

use std::net::IpAddr;

use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

use crate::tools::email_analyzer::rdap::{
    RdapContact, clip, collect_entities, event_date, push_unique, str_at,
};

/// Longest query accepted.
const MAX_QUERY: usize = 300;
/// Most entries kept from any list in an answer.
const MAX_LIST: usize = 12;
/// Most bootstrap services read.
const MAX_SERVICES: usize = 2000;
/// Most AS paths summarized from the looking glass.
const MAX_PEERS: usize = 5000;
/// Most sample AS paths shown.
const MAX_PATHS: usize = 8;
/// Largest WHOIS text kept.
pub const MAX_WHOIS_TEXT: usize = 256 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum QueryError {
    #[error("enter a domain, IP address, prefix or AS number")]
    Empty,
    #[error("query is too long")]
    TooLong,
    #[error("'{0}' is not a domain, IP address, prefix (CIDR) or AS number")]
    Unrecognized(String),
    #[error("'{0}': prefix length is out of range")]
    BadPrefix(String),
}

/// What the user asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Query {
    Domain(String),
    Ip(IpAddr),
    Prefix(IpAddr, u8),
    Asn(u32),
}

impl Query {
    /// Short kind name for the UI.
    pub fn kind(&self) -> &'static str {
        match self {
            Query::Domain(_) => "domain",
            Query::Ip(_) => "ip",
            Query::Prefix(..) => "prefix",
            Query::Asn(_) => "asn",
        }
    }

    /// The query as shown and as used in RDAP paths.
    pub fn display(&self) -> String {
        match self {
            Query::Domain(d) => d.clone(),
            Query::Ip(ip) => ip.to_string(),
            Query::Prefix(ip, len) => format!("{ip}/{len}"),
            Query::Asn(n) => format!("AS{n}"),
        }
    }

    /// Path below an RDAP base URL (RFC 9082).
    pub fn rdap_path(&self) -> String {
        match self {
            Query::Domain(d) => format!("domain/{d}"),
            Query::Ip(ip) => format!("ip/{ip}"),
            Query::Prefix(ip, len) => format!("ip/{ip}/{len}"),
            Query::Asn(n) => format!("autnum/{n}"),
        }
    }

    /// The address used to pick a registry and to check routing.
    pub fn address(&self) -> Option<IpAddr> {
        match self {
            Query::Ip(ip) | Query::Prefix(ip, _) => Some(*ip),
            _ => None,
        }
    }
}

/// Undo common defanging: hxxp, [.], (.), [:].
fn refang(s: &str) -> String {
    let mut t = s
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[:]", ":");
    if t.len() >= 4 && t[..4].eq_ignore_ascii_case("hxxp") {
        t = format!("http{}", &t[4..]);
    }
    t
}

/// The host of a URL, or the domain of an email address; otherwise the input.
fn strip_wrapping(s: &str) -> &str {
    let s = s.trim().trim_end_matches('.');
    if let Some(i) = s.find("://") {
        let rest = &s[i + 3..];
        let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let host = host.rsplit('@').next().unwrap_or(host);
        // Drop a port, but keep bracketed IPv6 whole.
        if let Some(h) = host.strip_prefix('[') {
            return h.split(']').next().unwrap_or(h);
        }
        return host.split(':').next().unwrap_or(host);
    }
    if let Some((_, domain)) = s.rsplit_once('@') {
        return domain;
    }
    s
}

/// Parse what the user typed: a domain (or URL or email), an IPv4/IPv6
/// address, a prefix, or an AS number (`AS13335` or `13335`).
pub fn parse_query(input: &str) -> Result<Query, QueryError> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err(QueryError::Empty);
    }
    if raw.len() > MAX_QUERY {
        return Err(QueryError::TooLong);
    }
    let refanged = refang(raw);
    let s = strip_wrapping(&refanged);

    let digits = s
        .strip_prefix("AS")
        .or_else(|| s.strip_prefix("as"))
        .or_else(|| s.strip_prefix("As"))
        .unwrap_or(s);
    if !digits.is_empty()
        && digits.len() <= 10
        && digits.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = digits.parse::<u32>()
    {
        return Ok(Query::Asn(n));
    }

    if let Some((addr, len)) = s.split_once('/') {
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| QueryError::Unrecognized(raw.to_string()))?;
        let len: u8 = len
            .parse()
            .map_err(|_| QueryError::BadPrefix(raw.to_string()))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if len > max {
            return Err(QueryError::BadPrefix(raw.to_string()));
        }
        return Ok(Query::Prefix(network(ip, len), len));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(Query::Ip(ip));
    }

    let ascii = idna::domain_to_ascii(s).map_err(|_| QueryError::Unrecognized(raw.to_string()))?;
    if is_domain(&ascii) {
        return Ok(Query::Domain(ascii));
    }
    Err(QueryError::Unrecognized(raw.to_string()))
}

fn is_domain(s: &str) -> bool {
    if s.len() > 253 || !s.contains('.') {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    let tld = labels[labels.len() - 1];
    let tld_ok = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || (tld.starts_with("xn--") && tld.len() > 4);
    tld_ok
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// The network address of `ip/len` (host bits cleared).
pub fn network(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if len == 0 {
                0
            } else {
                u32::MAX << (32 - len as u32)
            };
            IpAddr::V4((bits & mask).into())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len as u32)
            };
            IpAddr::V6((bits & mask).into())
        }
    }
}

// ---------------------------------------------------------------------------
// IANA RDAP bootstrap (RFC 9224)

/// One bootstrap registry: entries (TLDs, CIDRs or ASN ranges) to base URLs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bootstrap {
    pub services: Vec<(Vec<String>, String)>,
}

/// Which bootstrap file a query needs.
pub fn bootstrap_kind(q: &Query) -> &'static str {
    match q {
        Query::Domain(_) => "dns",
        Query::Asn(_) => "asn",
        Query::Ip(IpAddr::V4(_)) | Query::Prefix(IpAddr::V4(_), _) => "ipv4",
        _ => "ipv6",
    }
}

/// Parse a bootstrap file, keeping the first HTTPS URL of each service.
pub fn parse_bootstrap(v: &Value) -> Result<Bootstrap, String> {
    let list = v
        .get("services")
        .and_then(Value::as_array)
        .ok_or("bootstrap file has no services")?;
    let mut services = Vec::new();
    for s in list.iter().take(MAX_SERVICES) {
        let (Some(entries), Some(urls)) = (
            s.get(0).and_then(Value::as_array),
            s.get(1).and_then(Value::as_array),
        ) else {
            continue;
        };
        let Some(url) = urls
            .iter()
            .filter_map(Value::as_str)
            .find(|u| u.starts_with("https://"))
        else {
            continue;
        };
        let entries: Vec<String> = entries
            .iter()
            .filter_map(Value::as_str)
            .take(5000)
            .map(|e| e.trim().to_ascii_lowercase())
            .collect();
        let mut url = clip(url);
        if !url.ends_with('/') {
            url.push('/');
        }
        services.push((entries, url));
    }
    if services.is_empty() {
        return Err("bootstrap file lists no HTTPS servers".into());
    }
    Ok(Bootstrap { services })
}

fn prefix_contains(entry: &str, ip: IpAddr) -> Option<u8> {
    let (addr, len) = entry.split_once('/')?;
    let base: IpAddr = addr.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    if base.is_ipv4() != ip.is_ipv4() || len > if ip.is_ipv4() { 32 } else { 128 } {
        return None;
    }
    (network(ip, len) == network(base, len)).then_some(len)
}

/// RDAP base URL for a query: longest TLD or prefix match, or the ASN range.
pub fn base_url(b: &Bootstrap, q: &Query) -> Option<String> {
    match q {
        Query::Domain(d) => {
            let labels: Vec<&str> = d.split('.').collect();
            // Longest suffix first: "co.uk" before "uk" where both exist.
            (0..labels.len()).find_map(|i| {
                let suffix = labels[i..].join(".");
                b.services
                    .iter()
                    .find(|(e, _)| e.contains(&suffix))
                    .map(|(_, u)| u.clone())
            })
        }
        Query::Ip(ip) | Query::Prefix(ip, _) => b
            .services
            .iter()
            .filter_map(|(e, u)| {
                e.iter()
                    .filter_map(|p| prefix_contains(p, *ip))
                    .max()
                    .map(|l| (l, u))
            })
            .max_by_key(|(l, _)| *l)
            .map(|(_, u)| u.clone()),
        Query::Asn(n) => b
            .services
            .iter()
            .find(|(e, _)| {
                e.iter().any(|r| {
                    let (lo, hi) = r.split_once('-').unwrap_or((r, r));
                    matches!((lo.parse::<u32>(), hi.parse::<u32>()), (Ok(lo), Ok(hi)) if lo <= *n && *n <= hi)
                })
            })
            .map(|(_, u)| u.clone()),
    }
}

// ---------------------------------------------------------------------------
// RDAP answers

/// A dated event from an RDAP answer.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RdapEvent {
    pub action: String,
    pub date: String,
}

/// The parts of a domain or AS registration worth showing.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Registration {
    pub object: String,
    pub handle: String,
    pub name: String,
    pub status: Vec<String>,
    pub events: Vec<RdapEvent>,
    pub registered: String,
    pub expires: String,
    pub last_changed: String,
    /// Domains: name servers.
    pub nameservers: Vec<String>,
    /// Domains: DNSSEC delegation signed at the registry.
    pub dnssec: Option<bool>,
    pub registrar: String,
    pub registrar_iana_id: String,
    /// Registrant or holder organization, when not redacted.
    pub owner: String,
    pub country: String,
    /// ASNs: the registered range, `start - end`.
    pub range: String,
    pub abuse: Vec<RdapContact>,
    pub contacts: Vec<RdapContact>,
    pub remarks: Vec<String>,
    /// The registrar's own RDAP record (`links` rel "related"), when given.
    pub related_url: String,
}

/// RDAP error objects carry a title or description; anything else that is
/// not the expected object class is refused.
fn check_class(v: &Value, want: &[&str]) -> Result<String, String> {
    let class = v
        .get("objectClassName")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if want.contains(&class) {
        return Ok(class.to_string());
    }
    Err(v
        .get("title")
        .or_else(|| v.get("description").and_then(|d| d.get(0)))
        .and_then(Value::as_str)
        .map(clip)
        .unwrap_or_else(|| format!("unexpected answer (not a {} record)", want[0])))
}

fn strings(v: &Value, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(list) = v.get(key).and_then(Value::as_array) {
        for s in list.iter().filter_map(Value::as_str) {
            push_unique(&mut out, clip(s));
        }
    }
    out.truncate(MAX_LIST);
    out
}

fn events(v: &Value) -> Vec<RdapEvent> {
    v.get("events")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .take(MAX_LIST)
                .map(|e| RdapEvent {
                    action: str_at(e, "eventAction"),
                    date: str_at(e, "eventDate"),
                })
                .filter(|e| !e.action.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn remarks(v: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(list) = v.get("remarks").and_then(Value::as_array) {
        for r in list.iter().take(MAX_LIST) {
            if let Some(d) = r.get("description").and_then(Value::as_array) {
                for line in d.iter().filter_map(Value::as_str).take(MAX_LIST) {
                    push_unique(&mut out, clip(line));
                }
            }
        }
    }
    out.truncate(MAX_LIST);
    out
}

fn related_url(v: &Value) -> String {
    v.get("links")
        .and_then(Value::as_array)
        .and_then(|l| {
            l.iter().take(50).find(|x| {
                x.get("rel").and_then(Value::as_str) == Some("related")
                    && x.get("type")
                        .and_then(Value::as_str)
                        .is_none_or(|t| t.contains("rdap"))
            })
        })
        .map(|x| str_at(x, "href"))
        .filter(|u| u.starts_with("https://"))
        .unwrap_or_default()
}

fn is_redacted(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("redacted")
        || l.contains("privacy")
        || l.contains("withheld")
        || l.contains("not disclosed")
}

/// Fill in the parts shared by domain and AS records from `entities`.
fn read_people(v: &Value, r: &mut Registration) {
    let mut people = Vec::new();
    collect_entities(v, 0, &mut people);
    let has = |c: &RdapContact, role: &str| c.roles.iter().any(|x| x == role);
    if let Some(reg) = people.iter().find(|c| has(c, "registrar")) {
        r.registrar = reg.name.clone();
        r.registrar_iana_id = registrar_id(v);
    }
    if r.owner.is_empty() {
        r.owner = people
            .iter()
            .find(|c| has(c, "registrant") && !c.name.is_empty() && !is_redacted(&c.name))
            .map(|c| c.name.clone())
            .unwrap_or_default();
    }
    for c in people {
        let target = if has(&c, "abuse") {
            &mut r.abuse
        } else {
            &mut r.contacts
        };
        let blank = c.name.is_empty() && c.emails.is_empty() && c.phones.is_empty();
        if !blank
            && target.len() < MAX_LIST
            && !target
                .iter()
                .any(|x| x.handle == c.handle && x.name == c.name && x.emails == c.emails)
        {
            target.push(c);
        }
    }
}

/// The IANA registrar ID from the registrar entity's `publicIds`.
fn registrar_id(v: &Value) -> String {
    v.get("entities")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(50)
        .filter(|e| {
            e.get("roles")
                .and_then(Value::as_array)
                .is_some_and(|r| r.iter().any(|x| x.as_str() == Some("registrar")))
        })
        .filter_map(|e| e.get("publicIds").and_then(Value::as_array))
        .flatten()
        .find(|p| str_at(p, "type").to_ascii_lowercase().contains("registrar"))
        .map(|p| str_at(p, "identifier"))
        .unwrap_or_default()
}

/// Parse an RDAP `domain` object.
pub fn parse_domain(v: &Value) -> Result<Registration, String> {
    let object = check_class(v, &["domain"])?;
    let mut r = Registration {
        object,
        handle: str_at(v, "handle"),
        name: str_at(v, "ldhName").to_ascii_lowercase(),
        status: strings(v, "status"),
        events: events(v),
        registered: event_date(v, "registration"),
        expires: event_date(v, "expiration"),
        last_changed: event_date(v, "last changed"),
        remarks: remarks(v),
        related_url: related_url(v),
        ..Default::default()
    };
    if let Some(list) = v.get("nameservers").and_then(Value::as_array) {
        for ns in list.iter().take(MAX_LIST) {
            push_unique(
                &mut r.nameservers,
                str_at(ns, "ldhName").to_ascii_lowercase(),
            );
        }
    }
    r.dnssec = v
        .get("secureDNS")
        .and_then(|s| s.get("delegationSigned"))
        .and_then(Value::as_bool);
    read_people(v, &mut r);
    Ok(r)
}

/// Fill blanks in the registry record from the registrar's record, and add
/// its contacts. The registry's dates, status and name servers win.
pub fn merge_registrar(registry: &mut Registration, registrar: Registration) {
    let fill = |a: &mut String, b: String| {
        if a.is_empty() {
            *a = b;
        }
    };
    fill(&mut registry.registrar, registrar.registrar);
    fill(&mut registry.registrar_iana_id, registrar.registrar_iana_id);
    fill(&mut registry.owner, registrar.owner);
    fill(&mut registry.expires, registrar.expires);
    fill(&mut registry.registered, registrar.registered);
    if registry.dnssec.is_none() {
        registry.dnssec = registrar.dnssec;
    }
    for (dst, src) in [
        (&mut registry.abuse, registrar.abuse),
        (&mut registry.contacts, registrar.contacts),
    ] {
        for c in src {
            if dst.len() < MAX_LIST && !dst.contains(&c) {
                dst.push(c);
            }
        }
    }
    for s in registrar.remarks {
        push_unique(&mut registry.remarks, s);
    }
}

/// Parse an RDAP `autnum` object.
pub fn parse_autnum(v: &Value) -> Result<Registration, String> {
    let object = check_class(v, &["autnum"])?;
    let start = v.get("startAutnum").and_then(Value::as_u64);
    let end = v.get("endAutnum").and_then(Value::as_u64);
    let mut r = Registration {
        object,
        handle: str_at(v, "handle"),
        name: str_at(v, "name"),
        status: strings(v, "status"),
        events: events(v),
        registered: event_date(v, "registration"),
        last_changed: event_date(v, "last changed"),
        country: str_at(v, "country"),
        remarks: remarks(v),
        range: match (start, end) {
            (Some(a), Some(b)) if a == b => format!("AS{a}"),
            (Some(a), Some(b)) => format!("AS{a} - AS{b}"),
            _ => String::new(),
        },
        ..Default::default()
    };
    read_people(v, &mut r);
    Ok(r)
}

// ---------------------------------------------------------------------------
// RIPEstat routing data

/// The `data` member of a RIPEstat answer, after checking its status.
pub fn ripestat_data(v: &Value) -> Result<&Value, String> {
    let status = v.get("status").and_then(Value::as_str).unwrap_or_default();
    if status != "ok" {
        let msg = v
            .get("messages")
            .and_then(Value::as_array)
            .and_then(|m| m.iter().find_map(|x| x.get(1).and_then(Value::as_str)))
            .map(clip)
            .unwrap_or_else(|| format!("status {}", clip(status)));
        return Err(msg);
    }
    v.get("data").ok_or_else(|| "answer has no data".into())
}

fn asn_of(v: &Value) -> Option<u32> {
    v.as_u64().and_then(|n| u32::try_from(n).ok()).or_else(|| {
        v.as_str()
            .and_then(|s| s.trim().trim_start_matches("AS").parse().ok())
    })
}

/// network-info: the covering announced prefix and its origin ASNs.
pub fn parse_network_info(data: &Value) -> (String, Vec<u32>) {
    let prefix = str_at(data, "prefix");
    let asns = data
        .get("asns")
        .and_then(Value::as_array)
        .map(|l| l.iter().take(MAX_LIST).filter_map(asn_of).collect())
        .unwrap_or_default();
    (prefix, asns)
}

/// One ROA that covers the prefix.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Roa {
    pub origin: String,
    pub prefix: String,
    pub max_length: Option<u64>,
    pub validity: String,
}

/// RPKI route origin validation for one origin ASN and prefix.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RpkiResult {
    pub origin: u32,
    pub prefix: String,
    /// "valid", "invalid_asn", "invalid_length", "unknown" (no ROA).
    pub status: String,
    pub roas: Vec<Roa>,
}

pub fn parse_rpki(data: &Value, origin: u32, prefix: &str) -> RpkiResult {
    let roas = data
        .get("validating_roas")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .take(MAX_LIST)
                .map(|r| Roa {
                    origin: r
                        .get("origin")
                        .and_then(asn_of)
                        .map(|a| a.to_string())
                        .unwrap_or_default(),
                    prefix: str_at(r, "prefix"),
                    max_length: r.get("max_length").and_then(Value::as_u64),
                    validity: str_at(r, "validity"),
                })
                .collect()
        })
        .unwrap_or_default();
    RpkiResult {
        origin,
        prefix: prefix.to_string(),
        status: str_at(data, "status").to_ascii_lowercase(),
        roas,
    }
}

/// How the prefix is seen from RIPE RIS.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Visibility {
    pub peers_seeing: u64,
    pub total_peers: u64,
    pub first_seen: String,
    pub first_origin: String,
    /// Origin ASNs seen now; more than one is a MOAS (or a hijack).
    pub origins: Vec<u32>,
    pub more_specifics: usize,
}

pub fn parse_routing_status(data: &Value, v6: bool) -> Visibility {
    let fam = if v6 { "v6" } else { "v4" };
    let vis = data.get("visibility").and_then(|x| x.get(fam));
    let num = |k: &str| {
        vis.and_then(|x| x.get(k))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let first = data.get("first_seen");
    Visibility {
        peers_seeing: num("ris_peers_seeing"),
        total_peers: num("total_ris_peers"),
        first_seen: first.map(|f| str_at(f, "time")).unwrap_or_default(),
        first_origin: first
            .and_then(|f| f.get("origin"))
            .and_then(asn_of)
            .map(|a| a.to_string())
            .unwrap_or_default(),
        origins: data
            .get("origins")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .take(MAX_LIST)
                    .filter_map(|o| o.get("origin").and_then(asn_of))
                    .collect()
            })
            .unwrap_or_default(),
        more_specifics: data
            .get("more_specifics")
            .and_then(Value::as_array)
            .map_or(0, Vec::len),
    }
}

/// An ASN with a count (upstreams seen in paths, or neighbour power).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AsCount {
    pub asn: u32,
    pub count: u64,
}

/// Looking-glass summary over all RIS collectors.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BgpSummary {
    pub collectors: usize,
    pub peers: usize,
    /// The AS just before the origin, by how many peers' paths show it.
    pub upstreams: Vec<AsCount>,
    /// Shortest distinct paths, prepends collapsed.
    pub paths: Vec<String>,
}

/// Path tokens with prepends collapsed; AS sets (`{1,2}`) are kept as text.
fn path_tokens(path: &str) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for t in path.split_whitespace().take(64) {
        if out.last() != Some(&t) {
            out.push(t);
        }
    }
    out
}

pub fn summarize_looking_glass(data: &Value) -> BgpSummary {
    let mut s = BgpSummary::default();
    let mut upstream: Vec<AsCount> = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    let Some(rrcs) = data.get("rrcs").and_then(Value::as_array) else {
        return s;
    };
    'outer: for rrc in rrcs.iter().take(100) {
        let Some(peers) = rrc.get("peers").and_then(Value::as_array) else {
            continue;
        };
        s.collectors += 1;
        for p in peers {
            if s.peers >= MAX_PEERS {
                break 'outer;
            }
            s.peers += 1;
            let raw = p.get("as_path").and_then(Value::as_str).unwrap_or_default();
            let tokens = path_tokens(raw);
            if tokens.len() >= 2
                && let Ok(asn) = tokens[tokens.len() - 2].parse::<u32>()
            {
                if let Some(i) = upstream.iter().position(|u| u.asn == asn) {
                    upstream[i].count += 1;
                } else if upstream.len() < 1000 {
                    upstream.push(AsCount { asn, count: 1 });
                }
            }
            let joined = tokens.join(" ");
            if !joined.is_empty() && paths.len() < 2000 && !paths.contains(&joined) {
                paths.push(joined);
            }
        }
    }
    upstream.sort_by(|a, b| b.count.cmp(&a.count).then(a.asn.cmp(&b.asn)));
    upstream.truncate(MAX_LIST);
    paths.sort_by(|a, b| {
        a.split(' ')
            .count()
            .cmp(&b.split(' ').count())
            .then_with(|| a.cmp(b))
    });
    paths.truncate(MAX_PATHS);
    s.upstreams = upstream;
    s.paths = paths;
    s
}

/// as-overview: the holder name and whether the AS is announced.
pub fn parse_as_overview(data: &Value) -> (String, Option<bool>) {
    (
        str_at(data, "holder"),
        data.get("announced").and_then(Value::as_bool),
    )
}

/// asn-neighbours: upstream ("left") neighbours by power, and counts.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Neighbours {
    pub upstream_count: u64,
    pub downstream_count: u64,
    pub upstreams: Vec<AsCount>,
}

pub fn parse_neighbours(data: &Value) -> Neighbours {
    let counts = data.get("neighbour_counts");
    let n = |k: &str| {
        counts
            .and_then(|c| c.get(k))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    let mut upstreams: Vec<AsCount> = data
        .get("neighbours")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .take(20_000)
                .filter(|x| x.get("type").and_then(Value::as_str) == Some("left"))
                .filter_map(|x| {
                    Some(AsCount {
                        asn: x.get("asn").and_then(asn_of)?,
                        count: x.get("power").and_then(Value::as_u64).unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    upstreams.sort_by(|a, b| b.count.cmp(&a.count).then(a.asn.cmp(&b.asn)));
    upstreams.truncate(MAX_LIST);
    Neighbours {
        upstream_count: n("left"),
        downstream_count: n("right"),
        upstreams,
    }
}

// ---------------------------------------------------------------------------
// WHOIS (port 43), for TLDs without RDAP

/// The server a WHOIS answer refers to (`refer:` from IANA, or `whois:`).
pub fn whois_referral(text: &str) -> Option<String> {
    text.lines().take(500).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        let k = k.trim().to_ascii_lowercase();
        if k != "refer" && k != "whois" {
            return None;
        }
        let host = v.trim().to_ascii_lowercase();
        is_domain(&host).then_some(host)
    })
}

/// Keep printable text and newlines; cap the size.
pub fn clean_whois(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_WHOIS_TEXT)]);
    text.chars()
        .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn queries() {
        assert_eq!(
            parse_query("Example.COM."),
            Ok(Query::Domain("example.com".into()))
        );
        assert_eq!(
            parse_query("https://user@www.example.org:8443/a?b"),
            Ok(Query::Domain("www.example.org".into()))
        );
        assert_eq!(
            parse_query("abuse@example.net"),
            Ok(Query::Domain("example.net".into()))
        );
        assert_eq!(
            parse_query("evil[.]example[.]com"),
            Ok(Query::Domain("evil.example.com".into()))
        );
        assert_eq!(
            parse_query("bücher.example"),
            Ok(Query::Domain("xn--bcher-kva.example".into()))
        );
        assert_eq!(parse_query("AS13335"), Ok(Query::Asn(13335)));
        assert_eq!(
            parse_query("as 1"),
            Err(QueryError::Unrecognized("as 1".into()))
        );
        assert_eq!(parse_query("64512"), Ok(Query::Asn(64512)));
        assert_eq!(
            parse_query("192.0.2.10"),
            Ok(Query::Ip("192.0.2.10".parse().unwrap()))
        );
        assert_eq!(
            parse_query("192.0.2.77/24"),
            Ok(Query::Prefix("192.0.2.0".parse().unwrap(), 24))
        );
        assert_eq!(
            parse_query("2001:db8::1/32"),
            Ok(Query::Prefix("2001:db8::".parse().unwrap(), 32))
        );
        assert_eq!(
            parse_query("http://[2001:db8::1]:80/"),
            Ok(Query::Ip("2001:db8::1".parse().unwrap()))
        );
        assert!(matches!(
            parse_query("10.0.0.0/33"),
            Err(QueryError::BadPrefix(_))
        ));
        assert!(matches!(
            parse_query("not a thing"),
            Err(QueryError::Unrecognized(_))
        ));
        assert!(matches!(
            parse_query("99999999999"),
            Err(QueryError::Unrecognized(_))
        ));
        assert_eq!(parse_query("  "), Err(QueryError::Empty));
        assert_eq!(parse_query(&"a".repeat(400)), Err(QueryError::TooLong));
        assert_eq!(
            Query::Prefix("192.0.2.0".parse().unwrap(), 24).rdap_path(),
            "ip/192.0.2.0/24"
        );
        assert_eq!(Query::Asn(5).rdap_path(), "autnum/5");
    }

    fn boot() -> Bootstrap {
        parse_bootstrap(&json!({"services": [
            [["com", "net"], ["http://rdap.example/com/", "https://rdap.example/com"]],
            [["uk"], ["https://rdap.example/uk/"]],
            [["co.uk"], ["https://rdap.example/co-uk/"]],
            [["192.0.0.0/8"], ["https://rdap.big.example/"]],
            [["192.0.2.0/24"], ["https://rdap.small.example/"]],
            [["2001:db8::/32"], ["https://rdap.v6.example/"]],
            [["1-1876", "13312-15359"], ["https://rdap.asn.example/"]],
            [["xx"], ["http://insecure.example/"]]
        ]}))
        .unwrap()
    }

    #[test]
    fn bootstrap_matching() {
        let b = boot();
        let url = |q: &str| base_url(&b, &parse_query(q).unwrap());
        assert_eq!(
            url("www.example.com").as_deref(),
            Some("https://rdap.example/com/")
        );
        assert_eq!(
            url("bbc.co.uk").as_deref(),
            Some("https://rdap.example/co-uk/")
        );
        assert_eq!(
            url("example.uk").as_deref(),
            Some("https://rdap.example/uk/")
        );
        assert_eq!(url("example.de"), None);
        assert_eq!(
            url("192.0.2.9").as_deref(),
            Some("https://rdap.small.example/")
        );
        assert_eq!(
            url("192.0.3.9").as_deref(),
            Some("https://rdap.big.example/")
        );
        assert_eq!(
            url("2001:db8::5").as_deref(),
            Some("https://rdap.v6.example/")
        );
        assert_eq!(url("AS13335").as_deref(), Some("https://rdap.asn.example/"));
        assert_eq!(url("AS20000"), None);
        // The HTTP-only service was dropped.
        assert_eq!(b.services.len(), 7);
        assert!(parse_bootstrap(&json!({"services": []})).is_err());
        assert!(parse_bootstrap(&json!([1])).is_err());
    }

    fn vcard(name: &str, email: &str) -> Value {
        json!([
            "vcard",
            [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", name],
                ["email", {}, "text", email]
            ]
        ])
    }

    #[test]
    fn domain_answer() {
        let v = json!({
            "objectClassName": "domain",
            "handle": "2336799_DOMAIN_COM-VRSN",
            "ldhName": "EXAMPLE.COM",
            "status": ["client delete prohibited", "client transfer prohibited"],
            "events": [
                {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
                {"eventAction": "last changed", "eventDate": "2026-08-14T08:01:43Z"}
            ],
            "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "B.IANA-SERVERS.NET"}],
            "secureDNS": {"delegationSigned": true},
            "links": [
                {"rel": "self", "href": "https://rdap.example/com/domain/example.com"},
                {"rel": "related", "href": "https://rdap.registrar.example/domain/EXAMPLE.COM", "type": "application/rdap+json"}
            ],
            "entities": [
                {"roles": ["registrar"], "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
                 "vcardArray": vcard("Example Registrar", ""),
                 "entities": [{"roles": ["abuse"], "vcardArray": vcard("", "abuse@registrar.example")}]},
                {"roles": ["registrant"], "vcardArray": vcard("REDACTED REGISTRANT", "")}
            ]
        });
        let r = parse_domain(&v).unwrap();
        assert_eq!(r.name, "example.com");
        assert_eq!(
            r.nameservers,
            vec!["a.iana-servers.net", "b.iana-servers.net"]
        );
        assert_eq!(r.dnssec, Some(true));
        assert_eq!(r.registrar, "Example Registrar");
        assert_eq!(r.registrar_iana_id, "376");
        assert_eq!(r.expires, "2027-08-13T04:00:00Z");
        assert_eq!(
            r.owner, "",
            "a redacted registrant is not shown as the owner"
        );
        assert_eq!(r.abuse.len(), 1);
        assert_eq!(r.abuse[0].emails, vec!["abuse@registrar.example"]);
        assert_eq!(
            r.related_url,
            "https://rdap.registrar.example/domain/EXAMPLE.COM"
        );

        let mut reg = r.clone();
        let mut other = Registration {
            owner: "Example Org".into(),
            contacts: vec![RdapContact {
                name: "NOC".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        other.registrar = "Other".into();
        merge_registrar(&mut reg, other);
        assert_eq!(reg.registrar, "Example Registrar");
        assert_eq!(reg.owner, "Example Org");
        assert!(reg.contacts.iter().any(|c| c.name == "NOC"));

        assert_eq!(
            parse_domain(&json!({"errorCode": 404, "title": "Not Found"})).unwrap_err(),
            "Not Found"
        );
        assert!(parse_domain(&json!({"objectClassName": "autnum"})).is_err());
    }

    #[test]
    fn autnum_answer() {
        let v = json!({
            "objectClassName": "autnum", "handle": "AS64500", "name": "EXAMPLE-AS",
            "startAutnum": 64500, "endAutnum": 64500, "country": "US",
            "remarks": [{"description": ["Example network", "Peering: see website"]}],
            "entities": [
                {"roles": ["registrant"], "vcardArray": vcard("Example Networks", "")},
                {"roles": ["abuse"], "handle": "ABUSE-EX", "vcardArray": vcard("Abuse", "abuse@example.net")}
            ]
        });
        let r = parse_autnum(&v).unwrap();
        assert_eq!(r.range, "AS64500");
        assert_eq!(r.owner, "Example Networks");
        assert_eq!(r.remarks, vec!["Example network", "Peering: see website"]);
        assert_eq!(r.abuse[0].emails, vec!["abuse@example.net"]);
    }

    #[test]
    fn ripestat() {
        assert!(
            ripestat_data(&json!({"status": "error", "messages": [["error", "bad resource"]]}))
                .unwrap_err()
                .contains("bad resource")
        );
        let d =
            json!({"status": "ok", "data": {"asns": ["64500", 64501], "prefix": "192.0.2.0/24"}});
        assert_eq!(
            parse_network_info(ripestat_data(&d).unwrap()),
            ("192.0.2.0/24".to_string(), vec![64500, 64501])
        );

        let rp = parse_rpki(
            &json!({"status": "valid", "validating_roas": [{"origin": "64500", "prefix": "192.0.2.0/24", "max_length": 24, "validity": "valid"}]}),
            64500,
            "192.0.2.0/24",
        );
        assert_eq!(rp.status, "valid");
        assert_eq!(rp.roas[0].max_length, Some(24));

        let vis = parse_routing_status(
            &json!({"first_seen": {"time": "2001-11-14T00:00:00", "origin": "64499"},
                    "visibility": {"v4": {"ris_peers_seeing": 324, "total_ris_peers": 325}},
                    "origins": [{"origin": 64500}], "more_specifics": [{}, {}]}),
            false,
        );
        assert_eq!((vis.peers_seeing, vis.total_peers), (324, 325));
        assert_eq!(vis.first_origin, "64499");
        assert_eq!(vis.origins, vec![64500]);
        assert_eq!(vis.more_specifics, 2);
    }

    #[test]
    fn looking_glass() {
        let lg = json!({"rrcs": [
            {"rrc": "RRC00", "peers": [
                {"as_path": "3356 174 64500"},
                {"as_path": "6939 64500 64500 64500"},
                {"as_path": "2914 174 64500"}
            ]},
            {"rrc": "RRC01", "peers": [{"as_path": "1299 174 64500"}, {"as_path": ""}]}
        ]});
        let s = summarize_looking_glass(&lg);
        assert_eq!((s.collectors, s.peers), (2, 5));
        assert_eq!(s.upstreams[0], AsCount { asn: 174, count: 3 });
        assert_eq!(
            s.upstreams[1],
            AsCount {
                asn: 6939,
                count: 1
            }
        );
        assert_eq!(
            s.paths[0], "6939 64500",
            "prepends are collapsed and short paths first"
        );
        assert_eq!(s.paths.len(), 4);
        assert_eq!(summarize_looking_glass(&json!({})), BgpSummary::default());
    }

    #[test]
    fn neighbours() {
        let n = parse_neighbours(&json!({
            "neighbour_counts": {"left": 2, "right": 7},
            "neighbours": [
                {"asn": 174, "type": "left", "power": 50},
                {"asn": 3356, "type": "left", "power": 80},
                {"asn": 65000, "type": "right", "power": 999}
            ]
        }));
        assert_eq!((n.upstream_count, n.downstream_count), (2, 7));
        assert_eq!(
            n.upstreams.iter().map(|a| a.asn).collect::<Vec<_>>(),
            vec![3356, 174]
        );
    }

    #[test]
    fn whois_text() {
        let iana = "% IANA WHOIS server\n\ndomain:       DE\n\nrefer:        whois.denic.de\n";
        assert_eq!(whois_referral(iana).as_deref(), Some("whois.denic.de"));
        assert_eq!(whois_referral("refer: not a host!"), None);
        assert_eq!(clean_whois(b"a\x1b[31m\r\nb\x00"), "a[31m\nb");
        assert!(clean_whois(&vec![b'x'; MAX_WHOIS_TEXT * 2]).len() <= MAX_WHOIS_TEXT);
    }

    #[test]
    fn hostile_sizes() {
        let many: Vec<Value> = (0..10_000)
            .map(|i| json!({"as_path": format!("{i} 64500")}))
            .collect();
        let s = summarize_looking_glass(&json!({"rrcs": [{"peers": many}]}));
        assert_eq!(s.peers, MAX_PEERS);
        assert!(s.upstreams.len() <= MAX_LIST && s.paths.len() <= MAX_PATHS);
        let huge = json!({"objectClassName": "domain", "ldhName": "x".repeat(10_000),
            "nameservers": (0..1000).map(|i| json!({"ldhName": format!("ns{i}.example")})).collect::<Vec<_>>()});
        let r = parse_domain(&huge).unwrap();
        assert!(r.name.len() <= 310);
        assert!(r.nameservers.len() <= MAX_LIST);
    }
}
