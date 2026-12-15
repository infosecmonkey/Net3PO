//! Tauri commands for the SIP tester: DNS chain, OPTIONS ping (streamed and
//! cancellable), REGISTER, ALG check, and the reflector listener.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_net::runtime::TokioRuntimeProvider;
use hickory_proto::rr::{Name, RData, RecordType};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts};
use serde::Serialize;
use tauri::State;
use tauri::ipc::Channel;
use tokio::sync::watch;

use super::client::{
    self, AlgOptions, AlgReport, PingOptions, PingReport, RegisterOptions, RegisterReport,
    TryResult,
};
use super::dns::{self, AddrRow, DnsChain, NaptrRow, SrvRow, SrvSet};
use super::message::{self, Transport};
use super::reflector::{self, ReflectorEvent};
use crate::tools::http_server::commands::{LocalAddr, http_server_host_info};

/// Most SRV records followed per name.
const MAX_SRV: usize = 16;
/// Most NAPTR records kept.
const MAX_NAPTR: usize = 32;

/// Running pings and reflectors by id, each with its stop signal.
#[derive(Default)]
pub struct SipRegistry {
    inner: Arc<Mutex<HashMap<u32, watch::Sender<bool>>>>,
}

impl SipRegistry {
    fn add(&self, id: u32) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        if let Ok(mut m) = self.inner.lock() {
            m.insert(id, tx);
        }
        rx
    }

    fn remove(&self, id: u32) {
        if let Ok(mut m) = self.inner.lock() {
            m.remove(&id);
        }
    }
}

/// Stop a running ping or reflector.
#[tauri::command]
pub fn sip_stop(registry: State<'_, SipRegistry>, id: u32) {
    if let Ok(m) = registry.inner.lock()
        && let Some(tx) = m.get(&id)
    {
        let _ = tx.send(true);
    }
}

// ---------------------------------------------------------------- DNS

fn build_resolver(server: &str) -> Result<(TokioResolver, String), String> {
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(4);
    opts.attempts = 2;
    opts.cache_size = 0;
    if server.is_empty() {
        let resolver = TokioResolver::builder_tokio()
            .and_then(|mut b| {
                b.options_mut().cache_size = 0;
                b.build()
            })
            .map_err(|e| format!("could not read system DNS config: {e}"))?;
        return Ok((resolver, "system resolver".to_string()));
    }
    let addr: SocketAddr = match server.parse::<SocketAddr>() {
        Ok(a) => a,
        Err(_) => SocketAddr::new(
            server.parse::<IpAddr>().map_err(|_| {
                format!("server '{server}' must be an IP address, optionally with :port")
            })?,
            53,
        ),
    };
    let connections = [ConnectionConfig::udp(), ConnectionConfig::tcp()]
        .into_iter()
        .map(|mut c| {
            c.port = addr.port();
            c
        })
        .collect();
    let config = ResolverConfig::from_name_servers(vec![NameServerConfig::new(
        addr.ip(),
        true,
        connections,
    )]);
    let resolver = TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(opts)
        .build()
        .map_err(|e| format!("could not build resolver: {e}"))?;
    Ok((resolver, addr.to_string()))
}

fn fqdn(name: &str) -> Result<Name, String> {
    let n = name.trim().trim_end_matches('.');
    Name::from_str(&format!("{n}.")).map_err(|_| format!("'{n}' is not a valid DNS name"))
}

fn ms(t: Instant) -> u64 {
    t.elapsed().as_millis() as u64
}

fn lookup_error(e: &hickory_net::NetError) -> Option<String> {
    if e.is_no_records_found() {
        None
    } else {
        Some(e.to_string())
    }
}

async fn addresses(resolver: &TokioResolver, host: &str) -> Vec<AddrRow> {
    let Ok(name) = fqdn(host) else {
        return Vec::new();
    };
    let (v4, v6) = tokio::join!(
        resolver.lookup(name.clone(), RecordType::A),
        resolver.lookup(name, RecordType::AAAA)
    );
    let mut out = Vec::new();
    for l in [v4, v6].into_iter().flatten() {
        for r in l.answers() {
            let ip = match &r.data {
                RData::A(a) => a.0.to_string(),
                RData::AAAA(a) => a.0.to_string(),
                _ => continue,
            };
            if !out.iter().any(|x: &AddrRow| x.ip == ip) {
                out.push(AddrRow { ip, ttl: r.ttl });
            }
        }
    }
    out
}

async fn srv_set(
    resolver: &TokioResolver,
    name: String,
    transport: Transport,
    naptr_service: Option<String>,
) -> SrvSet {
    let mut set = SrvSet {
        name: name.clone(),
        transport,
        naptr_service,
        lookup_ms: 0,
        error: None,
        records: Vec::new(),
        flags: Vec::new(),
    };
    let t = Instant::now();
    let res = match fqdn(&name) {
        Ok(n) => resolver.lookup(n, RecordType::SRV).await,
        Err(e) => {
            set.error = Some(e);
            set.flags = dns::srv_set_flags(&set);
            return set;
        }
    };
    set.lookup_ms = ms(t);
    match res {
        Ok(l) => {
            let mut rows: Vec<(u16, u16, u16, String, u32)> = l
                .answers()
                .iter()
                .filter_map(|r| match &r.data {
                    RData::SRV(s) => Some((
                        s.priority,
                        s.weight,
                        s.port,
                        s.target.to_string().trim_end_matches('.').to_string(),
                        r.ttl,
                    )),
                    _ => None,
                })
                .take(MAX_SRV)
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
            for (priority, weight, port, target, ttl) in rows {
                let target = if target.is_empty() {
                    ".".to_string()
                } else {
                    target
                };
                let t = Instant::now();
                let addrs = if target == "." {
                    Vec::new()
                } else {
                    addresses(resolver, &target).await
                };
                let mut row = SrvRow {
                    priority,
                    weight,
                    port,
                    target,
                    ttl,
                    addresses: addrs,
                    lookup_ms: ms(t),
                    flags: Vec::new(),
                };
                row.flags = dns::srv_row_flags(&row, transport);
                set.records.push(row);
            }
        }
        Err(e) => set.error = lookup_error(&e),
    }
    set.flags = dns::srv_set_flags(&set);
    set
}

/// Resolve the RFC 3263 chain for a SIP domain.
#[tauri::command]
pub async fn sip_dns_chain(domain: String, server: String) -> Result<DnsChain, String> {
    let domain = message::strip_uri(&domain)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if domain.is_empty() {
        return Err("enter a SIP domain".into());
    }
    let root = fqdn(&domain)?;
    let (resolver, server_label) = build_resolver(server.trim())?;

    let t = Instant::now();
    let (naptr, naptr_error) = match resolver.lookup(root.clone(), RecordType::NAPTR).await {
        Ok(l) => (
            l.answers()
                .iter()
                .filter_map(|r| match &r.data {
                    RData::NAPTR(n) => Some(NaptrRow {
                        order: n.order,
                        preference: n.preference,
                        flags: String::from_utf8_lossy(&n.flags).into_owned(),
                        service: String::from_utf8_lossy(&n.services).into_owned(),
                        regexp: String::from_utf8_lossy(&n.regexp).into_owned(),
                        replacement: n.replacement.to_string(),
                        ttl: r.ttl,
                    }),
                    _ => None,
                })
                .take(MAX_NAPTR)
                .collect::<Vec<_>>(),
            None,
        ),
        Err(e) => (Vec::new(), lookup_error(&e)),
    };
    let naptr_ms = ms(t);
    let mut naptr = naptr;
    naptr.sort_by_key(|r| (r.order, r.preference));

    let mut srv = Vec::new();
    for (name, transport, svc) in dns::srv_targets(&domain, &naptr) {
        srv.push(srv_set(&resolver, name, transport, svc).await);
    }

    let any_srv = srv.iter().any(|s| !s.records.is_empty());
    let t = Instant::now();
    let fallback = if any_srv {
        Vec::new()
    } else {
        addresses(&resolver, &domain).await
    };
    let fallback_ms = if any_srv { 0 } else { ms(t) };

    let mut chain = DnsChain {
        domain,
        server: server_label,
        naptr,
        naptr_ms,
        naptr_error,
        srv,
        fallback,
        fallback_ms,
        flags: Vec::new(),
    };
    chain.flags = dns::chain_flags(&chain);
    Ok(chain)
}

// ---------------------------------------------------------------- targets

/// Resolved target, for the "public address" warning in the UI.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedTarget {
    pub host: String,
    pub address: String,
    pub private: bool,
}

/// Resolve a target so the UI can warn before probing a public address.
#[tauri::command]
pub async fn sip_resolve(
    target: String,
    transport: Transport,
    port: Option<u16>,
) -> Result<ResolvedTarget, String> {
    let t = client::target(&target, port, transport)?;
    let addr = client::resolve(&t.host, t.port).await?;
    Ok(ResolvedTarget {
        host: t.host,
        address: addr.to_string(),
        private: message::is_private(addr.ip()),
    })
}

/// Local addresses for the reflector bind list.
#[tauri::command]
pub fn sip_local_addrs() -> Vec<LocalAddr> {
    http_server_host_info().addresses
}

// ---------------------------------------------------------------- ping

/// Run an OPTIONS ping, streaming each try. Cancel with `sip_stop(id)`.
#[tauri::command]
pub async fn sip_ping(
    registry: State<'_, SipRegistry>,
    id: u32,
    options: PingOptions,
    on_try: Channel<TryResult>,
) -> Result<PingReport, String> {
    let stop = registry.add(id);
    let res = client::ping(&options, stop, |t| {
        let _ = on_try.send(t.clone());
    })
    .await;
    registry.remove(id);
    res
}

/// Run the REGISTER test.
#[tauri::command]
pub async fn sip_register(options: RegisterOptions) -> Result<RegisterReport, String> {
    client::register(&options).await
}

/// Run the ALG / NAT check.
#[tauri::command]
pub async fn sip_alg_check(options: AlgOptions) -> Result<AlgReport, String> {
    client::alg_check(&options).await
}

// ---------------------------------------------------------------- reflector

/// Start the reflector; returns when it is stopped with `sip_stop(id)`.
#[tauri::command]
pub async fn sip_reflector_start(
    registry: State<'_, SipRegistry>,
    id: u32,
    bind: String,
    ports: String,
    udp: bool,
    tcp: bool,
    on_event: Channel<ReflectorEvent>,
) -> Result<(), String> {
    let ip: IpAddr = bind
        .trim()
        .parse()
        .map_err(|_| format!("'{bind}' is not an IP address"))?;
    let ports = reflector::parse_ports(&ports)?;
    let sockets = reflector::bind(ip, &ports, udp, tcp).await?;
    let stop = registry.add(id);
    let emit: reflector::Emit = Arc::new(move |e| {
        let _ = on_event.send(e);
    });
    reflector::run(sockets, stop, emit).await;
    registry.remove(id);
    Ok(())
}
