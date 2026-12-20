//! Tauri commands for the WHOIS / RDAP tool. Every request is made only
//! when the user clicks Look up: RDAP over HTTPS (server chosen from the IANA
//! bootstrap files), WHOIS on TCP 43 for TLDs without RDAP, and optionally
//! RIPEstat for routing (RPKI, visibility, AS paths). Each request has a
//! timeout and a size cap.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::Value;

use super::core::{
    self, BgpSummary, Bootstrap, Neighbours, Query, Registration, RpkiResult, Visibility,
};
use crate::tools::email_analyzer::domains::is_non_public;
use crate::tools::email_analyzer::rdap::{self as iprdap, RdapNetwork};

const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const WHOIS_TIMEOUT: Duration = Duration::from_secs(10);
const RDAP_MAX_BYTES: u64 = 1024 * 1024;
const BOOTSTRAP_MAX_BYTES: u64 = 2 * 1024 * 1024;
const RIPESTAT_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Bootstrap files change rarely; fetch each at most once a day.
const BOOTSTRAP_TTL: Duration = Duration::from_secs(24 * 3600);
/// Raw JSON kept for the Raw view.
const RAW_MAX: usize = 200 * 1024;
/// Most origin ASNs checked against RPKI.
const MAX_RPKI_ORIGINS: usize = 3;

const IANA_WHOIS: &str = "whois.iana.org";
const RIPESTAT: &str = "https://stat.ripe.net/data";

static BOOTSTRAP: Mutex<Option<HashMap<&'static str, (Instant, Bootstrap)>>> = Mutex::new(None);

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Routing {
    /// The announced prefix that covers the query.
    pub prefix: String,
    pub origins: Vec<u32>,
    /// AS name (holder) of the first origin, or of the queried ASN.
    pub as_name: String,
    pub announced: Option<bool>,
    pub rpki: Vec<RpkiResult>,
    pub visibility: Option<Visibility>,
    pub bgp: Option<BgpSummary>,
    /// ASN queries: upstream neighbours.
    pub neighbours: Option<Neighbours>,
    /// For example: the queried prefix is covered by a larger announcement.
    pub note: String,
    pub errors: Vec<String>,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LookupResult {
    pub query: String,
    /// "domain", "ip", "prefix" or "asn".
    pub kind: String,
    /// The RDAP URL asked, or the WHOIS server.
    pub source_url: String,
    pub registration: Option<Registration>,
    pub network: Option<RdapNetwork>,
    /// Plain WHOIS text, for TLDs without RDAP.
    pub whois: String,
    pub whois_server: String,
    pub routing: Option<Routing>,
    /// The registry's answer, pretty printed and capped, for the Raw view.
    pub raw: String,
    /// Services contacted, for the record.
    pub sources: Vec<String>,
    pub errors: Vec<String>,
    pub looked_up_ms: u64,
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn host_of(url: &str) -> String {
    url.trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or_default()
        .to_string()
}

/// GET a JSON document over HTTPS only, with a timeout and size cap.
fn get_json(url: &str, max: u64) -> Result<Value, String> {
    let agent = ureq::AgentBuilder::new()
        .https_only(true)
        .redirects(5)
        .timeout(HTTP_TIMEOUT)
        .user_agent(concat!("Net3PO/", env!("CARGO_PKG_VERSION")))
        .build();
    let resp = match agent
        .get(url)
        .set("Accept", "application/rdap+json, application/json")
        .call()
    {
        Ok(r) => r,
        Err(ureq::Error::Status(404, _)) => return Err("no record found (HTTP 404)".into()),
        Err(ureq::Error::Status(429, _)) => {
            return Err("the server is rate limiting requests; try again later".into());
        }
        Err(ureq::Error::Status(code, _)) => return Err(format!("server answered HTTP {code}")),
        Err(e) => return Err(e.to_string()),
    };
    let mut body = Vec::new();
    resp.into_reader()
        .take(max + 1)
        .read_to_end(&mut body)
        .map_err(|e| format!("reading the answer: {e}"))?;
    if body.len() as u64 > max {
        return Err(format!(
            "answer larger than {} MB; ignored",
            max / 1024 / 1024
        ));
    }
    serde_json::from_slice(&body).map_err(|e| format!("answer is not JSON: {e}"))
}

/// The bootstrap registry for `kind`, from the cache or IANA.
fn bootstrap(kind: &'static str) -> Result<Bootstrap, String> {
    if let Ok(guard) = BOOTSTRAP.lock()
        && let Some((at, b)) = guard.as_ref().and_then(|m| m.get(kind))
        && at.elapsed() < BOOTSTRAP_TTL
    {
        return Ok(b.clone());
    }
    let url = format!("https://data.iana.org/rdap/{kind}.json");
    let v = get_json(&url, BOOTSTRAP_MAX_BYTES).map_err(|e| format!("IANA bootstrap: {e}"))?;
    let b = core::parse_bootstrap(&v).map_err(|e| format!("IANA bootstrap: {e}"))?;
    if let Ok(mut guard) = BOOTSTRAP.lock() {
        guard
            .get_or_insert_with(HashMap::new)
            .insert(kind, (Instant::now(), b.clone()));
    }
    Ok(b)
}

/// One WHOIS query on TCP 43 with connect, read and write timeouts.
fn whois_query(server: &str, query: &str) -> Result<String, String> {
    let addr = (server, 43)
        .to_socket_addrs()
        .map_err(|e| format!("{server}: {e}"))?
        .next()
        .ok_or_else(|| format!("{server}: no address"))?;
    let mut s =
        TcpStream::connect_timeout(&addr, WHOIS_TIMEOUT).map_err(|e| format!("{server}: {e}"))?;
    s.set_read_timeout(Some(WHOIS_TIMEOUT)).ok();
    s.set_write_timeout(Some(WHOIS_TIMEOUT)).ok();
    s.write_all(format!("{query}\r\n").as_bytes())
        .map_err(|e| format!("{server}: {e}"))?;
    let mut buf = Vec::new();
    let started = Instant::now();
    let mut chunk = [0u8; 8192];
    loop {
        if buf.len() >= core::MAX_WHOIS_TEXT || started.elapsed() > WHOIS_TIMEOUT * 2 {
            break;
        }
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if buf.is_empty() => return Err(format!("{server}: {e}")),
            Err(_) => break,
        }
    }
    Ok(core::clean_whois(&buf))
}

fn pretty(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).unwrap_or_default();
    if s.len() > RAW_MAX {
        let mut cut = RAW_MAX;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("\n... (cut)");
    }
    s
}

fn ripestat(call: &str, params: &str) -> Result<Value, String> {
    let url = format!("{RIPESTAT}/{call}/data.json?{params}&sourceapp=net3po");
    let v = get_json(&url, RIPESTAT_MAX_BYTES).map_err(|e| format!("RIPEstat {call}: {e}"))?;
    core::ripestat_data(&v)
        .cloned()
        .map_err(|e| format!("RIPEstat {call}: {e}"))
}

/// Origin ASN and holder name for an address: two RIPEstat calls, for tools
/// that only want "which ISP is this". Blocking.
pub(crate) fn origin_name(addr: IpAddr) -> Result<(u32, String), String> {
    let d = ripestat("network-info", &format!("resource={addr}"))?;
    let (_, origins) = core::parse_network_info(&d);
    let asn = *origins.first().ok_or("no route covers this address")?;
    let d = ripestat("as-overview", &format!("resource=AS{asn}"))?;
    Ok((asn, core::parse_as_overview(&d).0))
}

/// Routing view of an address or prefix: origin, RPKI, visibility, paths.
fn route_prefix(addr: IpAddr, asked: Option<String>) -> Routing {
    let mut r = Routing::default();
    let (prefix, mut origins) = match ripestat("network-info", &format!("resource={addr}")) {
        Ok(d) => core::parse_network_info(&d),
        Err(e) => {
            r.errors.push(e);
            (String::new(), Vec::new())
        }
    };
    // Checks use the announced route. A queried prefix that is not announced
    // on its own is reported against the route that covers it.
    let prefix = match asked {
        Some(a) if prefix.is_empty() => a,
        Some(a) if a != prefix => {
            r.note = format!(
                "{a} is not announced on its own; it is covered by {prefix}, which is checked here."
            );
            prefix
        }
        _ => prefix,
    };
    if prefix.is_empty() {
        if r.errors.is_empty() {
            r.errors
                .push("no route covers this address in the global table (not announced)".into());
        }
        return r;
    }
    let p = prefix.clone();
    let (status, lg) = thread::scope(|s| {
        let st = s.spawn(|| ripestat("routing-status", &format!("resource={p}")));
        let lg = s.spawn(|| ripestat("looking-glass", &format!("resource={p}")));
        (st.join(), lg.join())
    });
    match status {
        Ok(Ok(d)) => {
            let vis = core::parse_routing_status(&d, addr.is_ipv6());
            if origins.is_empty() {
                origins = vis.origins.clone();
            }
            r.visibility = Some(vis);
        }
        Ok(Err(e)) => r.errors.push(e),
        Err(_) => r.errors.push("RIPEstat routing-status: task failed".into()),
    }
    match lg {
        Ok(Ok(d)) => r.bgp = Some(core::summarize_looking_glass(&d)),
        Ok(Err(e)) => r.errors.push(e),
        Err(_) => r.errors.push("RIPEstat looking-glass: task failed".into()),
    }
    origins.truncate(MAX_RPKI_ORIGINS);
    let checks: Vec<_> = thread::scope(|s| {
        let handles: Vec<_> = origins
            .iter()
            .map(|&asn| {
                let p = &prefix;
                s.spawn(move || {
                    ripestat("rpki-validation", &format!("resource=AS{asn}&prefix={p}"))
                        .map(|d| core::parse_rpki(&d, asn, p))
                })
            })
            .collect();
        let name = origins
            .first()
            .map(|&asn| s.spawn(move || ripestat("as-overview", &format!("resource=AS{asn}"))));
        let checks = handles.into_iter().map(|h| h.join()).collect();
        if let Some(Ok(Ok(d))) = name.map(|h| h.join()) {
            let (holder, announced) = core::parse_as_overview(&d);
            r.as_name = holder;
            r.announced = announced;
        }
        checks
    });
    for c in checks {
        match c {
            Ok(Ok(x)) => r.rpki.push(x),
            Ok(Err(e)) => r.errors.push(e),
            Err(_) => r
                .errors
                .push("RIPEstat rpki-validation: task failed".into()),
        }
    }
    r.prefix = prefix;
    r.origins = origins;
    r
}

/// Routing view of an ASN: holder, announced, upstream neighbours.
fn route_asn(asn: u32) -> Routing {
    let mut r = Routing {
        origins: vec![asn],
        ..Default::default()
    };
    let (ov, nb) = thread::scope(|s| {
        let ov = s.spawn(|| ripestat("as-overview", &format!("resource=AS{asn}")));
        let nb = s.spawn(|| ripestat("asn-neighbours", &format!("resource=AS{asn}")));
        (ov.join(), nb.join())
    });
    match ov {
        Ok(Ok(d)) => {
            let (holder, announced) = core::parse_as_overview(&d);
            r.as_name = holder;
            r.announced = announced;
        }
        Ok(Err(e)) => r.errors.push(e),
        Err(_) => r.errors.push("RIPEstat as-overview: task failed".into()),
    }
    match nb {
        Ok(Ok(d)) => r.neighbours = Some(core::parse_neighbours(&d)),
        Ok(Err(e)) => r.errors.push(e),
        Err(_) => r.errors.push("RIPEstat asn-neighbours: task failed".into()),
    }
    r
}

fn is_private_asn(n: u32) -> bool {
    n == 0
        || (64512..=65534).contains(&n)
        || (4_200_000_000..=4_294_967_294).contains(&n)
        || n == 23456
        || n == u32::MAX
}

fn lookup_blocking(q: Query, routing: bool) -> LookupResult {
    let mut out = LookupResult {
        query: q.display(),
        kind: q.kind().into(),
        ..Default::default()
    };
    out.sources
        .push("IANA RDAP bootstrap (data.iana.org)".into());

    let base = bootstrap(core::bootstrap_kind(&q)).map(|b| core::base_url(&b, &q));
    match base {
        Err(e) => out.errors.push(e),
        Ok(None) if matches!(q, Query::Domain(_)) => {
            // No RDAP for this TLD: ask IANA's WHOIS which server holds it.
            out.sources.push(format!("WHOIS ({IANA_WHOIS})"));
            let Query::Domain(d) = &q else { unreachable!() };
            let tld = d.rsplit('.').next().unwrap_or(d);
            match whois_query(IANA_WHOIS, tld) {
                Ok(text) => match core::whois_referral(&text) {
                    Some(server) => {
                        out.sources.push(format!("WHOIS ({server})"));
                        out.source_url = format!("whois://{server}");
                        match whois_query(&server, d) {
                            Ok(t) => {
                                out.whois = t;
                                out.whois_server = server;
                            }
                            Err(e) => out.errors.push(format!("WHOIS: {e}")),
                        }
                    }
                    None => out.errors.push(format!(
                        "the .{tld} registry has neither RDAP nor a WHOIS server listed at IANA"
                    )),
                },
                Err(e) => out.errors.push(format!("WHOIS: {e}")),
            }
        }
        Ok(None) => out
            .errors
            .push("no registry RDAP server is listed for this number resource".into()),
        Ok(Some(base)) => {
            let url = format!("{base}{}", q.rdap_path());
            out.sources.push(format!("RDAP ({})", host_of(&url)));
            out.source_url = url.clone();
            match get_json(&url, RDAP_MAX_BYTES) {
                Ok(v) => {
                    out.raw = pretty(&v);
                    let parsed = match &q {
                        Query::Domain(_) => {
                            core::parse_domain(&v).map(|r| out.registration = Some(r))
                        }
                        Query::Asn(_) => core::parse_autnum(&v).map(|r| out.registration = Some(r)),
                        _ => iprdap::parse_network(&v).map(|n| out.network = Some(n)),
                    };
                    if let Err(e) = parsed {
                        out.errors.push(format!("RDAP: {e}"));
                    }
                }
                Err(e) => out.errors.push(format!("RDAP: {e}")),
            }
            // Thin registries (.com, .net) point at the registrar's record,
            // which has the registrar contacts and often more.
            if let Some(reg) = out.registration.as_mut() {
                let related = std::mem::take(&mut reg.related_url);
                if !related.is_empty() && host_of(&related) != host_of(&url) {
                    out.sources.push(format!("RDAP ({})", host_of(&related)));
                    match get_json(&related, RDAP_MAX_BYTES).and_then(|v| core::parse_domain(&v)) {
                        Ok(r) => core::merge_registrar(reg, r),
                        Err(e) => out.errors.push(format!("registrar RDAP: {e}")),
                    }
                    reg.related_url = related;
                }
            }
        }
    }

    if routing {
        match &q {
            Query::Ip(ip) => {
                out.sources.push("RIPEstat (stat.ripe.net)".into());
                out.routing = Some(route_prefix(*ip, None));
            }
            Query::Prefix(ip, len) => {
                out.sources.push("RIPEstat (stat.ripe.net)".into());
                out.routing = Some(route_prefix(*ip, Some(format!("{ip}/{len}"))));
            }
            Query::Asn(n) => {
                out.sources.push("RIPEstat (stat.ripe.net)".into());
                out.routing = Some(route_asn(*n));
            }
            Query::Domain(_) => {}
        }
    }
    out.looked_up_ms = unix_ms();
    out
}

/// Look up registration (RDAP, or WHOIS where a TLD has no RDAP) and,
/// when `routing` is set, routing data from RIPEstat.
#[tauri::command]
pub async fn whois_lookup(query: String, routing: bool) -> Result<LookupResult, String> {
    let q = core::parse_query(&query).map_err(|e| e.to_string())?;
    if let Some(ip) = q.address()
        && is_non_public(&ip)
    {
        return Err(format!(
            "{} is a private, reserved or documentation address; registries have no record of it",
            q.display()
        ));
    }
    if let Query::Asn(n) = q
        && is_private_asn(n)
    {
        return Err(format!(
            "AS{n} is a private or reserved AS number; registries have no record of it"
        ));
    }
    tokio::task::spawn_blocking(move || lookup_blocking(q, routing))
        .await
        .map_err(|_| "lookup task failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::whois::core::AsCount;

    #[test]
    fn private_asns() {
        assert!(is_private_asn(64512));
        assert!(is_private_asn(65000));
        assert!(is_private_asn(4_200_000_001));
        assert!(is_private_asn(0));
        assert!(!is_private_asn(13335));
        assert!(!is_private_asn(65535 + 1));
    }

    #[test]
    fn helpers() {
        assert_eq!(
            host_of("https://rdap.example/com/v1/domain/x"),
            "rdap.example"
        );
        let big = serde_json::json!({"a": "x".repeat(RAW_MAX * 2)});
        assert!(pretty(&big).len() <= RAW_MAX + 20);
    }

    #[test]
    fn unused_types_are_serializable() {
        // AsCount is part of the IPC shape via BgpSummary and Neighbours.
        let _ = serde_json::to_string(&AsCount::default()).unwrap();
    }
}
