//! Tauri commands for the ping sweep. Hosts are probed with bounded
//! concurrency (ICMP and TCP in parallel per host, first answer wins),
//! results stream to the UI in batches, then the neighbor table and reverse
//! DNS fill in MAC, vendor and name. Cancellable throughout.

use std::collections::{BTreeMap, HashMap};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hickory_proto::rr::RData;
use hickory_resolver::TokioResolver;
use serde::{Deserialize, Serialize};
use tauri::State;
use tauri::ipc::Channel;
use tokio::net::TcpSocket;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use rand::RngExt;

use super::broadcast;
use super::core::{self, HostResult};
use crate::tools::mac_vendor;
use crate::tools::traceroute::core::Outcome;
use crate::tools::traceroute::probe::{self as icmp, ProbeSpec};

/// Most TCP ports probed per host.
const MAX_PORTS: usize = 8;
/// Results sent per batch, and the longest a batch waits.
const BATCH: usize = 128;
const BATCH_WAIT: Duration = Duration::from_millis(250);
/// Reverse DNS: per lookup timeout, parallel lookups, and most hosts named.
const RDNS_TIMEOUT: Duration = Duration::from_millis(1500);
const RDNS_PARALLEL: usize = 32;
const RDNS_MAX: usize = 4096;
/// Longest hostname kept (DNS limit); PTR data is untrusted.
const MAX_HOSTNAME: usize = 253;

#[derive(Default)]
pub struct PingSweepRegistry {
    inner: Arc<Mutex<HashMap<u32, Arc<AtomicBool>>>>,
}

impl PingSweepRegistry {
    fn register(&self, id: u32) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id, flag.clone());
        flag
    }

    fn remove(&self, id: u32) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepRequest {
    pub targets: String,
    pub icmp: bool,
    /// TCP connect ports; empty turns TCP off.
    #[serde(default)]
    pub tcp_ports: Vec<u16>,
    pub arp: bool,
    pub rdns: bool,
    pub concurrency: u32,
    pub timeout_ms: u64,
    pub retries: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastRequest {
    pub target: String,
    pub wait_ms: u64,
    pub arp: bool,
    pub rdns: bool,
}

#[derive(Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum SweepEvent {
    Started {
        total: usize,
        icmp_method: String,
        /// Where a broadcast echo was sent.
        broadcast: Option<String>,
    },
    /// New or updated rows, keyed by IP.
    Hosts { hosts: Vec<HostResult> },
    Progress {
        done: usize,
        total: usize,
        up: usize,
    },
    /// "probing", "neighbors", "dns".
    Phase { phase: String },
    Done {
        total: usize,
        up: usize,
        elapsed_ms: u64,
        cancelled: bool,
        notes: Vec<String>,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SweepInfo {
    pub icmp_method: String,
    pub broadcast_supported: bool,
    pub broadcast_reason: String,
    pub max_hosts: usize,
    pub warn_hosts: usize,
}

/// Probe methods available on this OS.
#[tauri::command]
pub fn ping_sweep_info() -> SweepInfo {
    let b = broadcast::support();
    SweepInfo {
        icmp_method: icmp::method(),
        broadcast_supported: b.is_ok(),
        broadcast_reason: b.err().unwrap_or_default(),
        max_hosts: core::MAX_HOSTS,
        warn_hosts: core::WARN_HOSTS,
    }
}

/// Count the addresses a target spec covers, for the size warning.
#[tauri::command]
pub fn ping_sweep_count(targets: String) -> Result<usize, String> {
    core::parse_targets(&targets)
        .map(|t| t.len())
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn ping_sweep_cancel(registry: State<'_, PingSweepRegistry>, id: u32) {
    if let Some(f) = registry
        .inner
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&id)
    {
        f.store(true, Ordering::Relaxed);
    }
}

/// Sweep the targets until done or cancelled.
#[tauri::command]
pub async fn ping_sweep(
    registry: State<'_, PingSweepRegistry>,
    id: u32,
    req: SweepRequest,
    on_event: Channel<SweepEvent>,
) -> Result<(), String> {
    let hosts = core::parse_targets(&req.targets).map_err(|e| e.to_string())?;
    let mut ports = req.tcp_ports.clone();
    ports.retain(|p| *p != 0);
    ports.dedup();
    if ports.len() > MAX_PORTS {
        return Err(format!("at most {MAX_PORTS} TCP ports"));
    }
    if !req.icmp && ports.is_empty() {
        return Err("turn on ICMP echo or TCP connect".into());
    }
    let cancel = registry.register(id);
    let result = run_sweep(hosts, req, ports, &on_event, &cancel).await;
    registry.remove(id);
    result
}

struct Probe {
    icmp: bool,
    ports: Vec<u16>,
    timeout: Duration,
    attempts: u32,
    ident: u16,
    seq: AtomicU16,
}

async fn run_sweep(
    hosts: Vec<IpAddr>,
    req: SweepRequest,
    ports: Vec<u16>,
    ev: &Channel<SweepEvent>,
    cancel: &Arc<AtomicBool>,
) -> Result<(), String> {
    let start = Instant::now();
    let total = hosts.len();
    let probe = Arc::new(Probe {
        icmp: req.icmp,
        ports,
        timeout: Duration::from_millis(req.timeout_ms.clamp(100, 10_000)),
        attempts: req.retries.min(5) + 1,
        ident: rand::rng().random::<u16>() | 1,
        seq: AtomicU16::new(1),
    });
    let _ = ev.send(SweepEvent::Started {
        total,
        icmp_method: icmp::method(),
        broadcast: None,
    });
    let _ = ev.send(SweepEvent::Phase {
        phase: "probing".into(),
    });

    let sem = Arc::new(Semaphore::new(req.concurrency.clamp(1, 256) as usize));
    let mut set: JoinSet<HostResult> = JoinSet::new();
    let mut results: BTreeMap<IpAddr, HostResult> = BTreeMap::new();
    let mut batch = Batch::new(ev, total);

    for ip in hosts.iter().copied() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(permit) = sem.clone().acquire_owned().await else {
            break;
        };
        let p = probe.clone();
        let c = cancel.clone();
        set.spawn(async move {
            let _permit = permit;
            probe_host(ip, &p, &c).await
        });
        while let Some(r) = set.try_join_next() {
            if let Ok(r) = r {
                batch.push(&mut results, r);
            }
        }
    }
    while let Some(r) = set.join_next().await {
        if let Ok(r) = r {
            batch.push(&mut results, r);
        }
    }
    batch.flush();

    let mut notes = Vec::new();
    if !cancel.load(Ordering::Relaxed) {
        let in_targets = |_: &IpAddr| false;
        enrich(&mut results, &req, ev, cancel, in_targets, &mut notes).await;
    }
    let cancelled = cancel.load(Ordering::Relaxed);
    let up = results.values().filter(|r| r.up).count();
    let _ = ev.send(SweepEvent::Progress {
        done: batch.done,
        total,
        up,
    });
    let _ = ev.send(SweepEvent::Done {
        total,
        up,
        elapsed_ms: start.elapsed().as_millis() as u64,
        cancelled,
        notes,
    });
    Ok(())
}

/// Groups results into batched events with progress.
struct Batch<'a> {
    ev: &'a Channel<SweepEvent>,
    buf: Vec<HostResult>,
    last: Instant,
    done: usize,
    up: usize,
    total: usize,
}

impl<'a> Batch<'a> {
    fn new(ev: &'a Channel<SweepEvent>, total: usize) -> Self {
        Self {
            ev,
            buf: Vec::new(),
            last: Instant::now(),
            done: 0,
            up: 0,
            total,
        }
    }

    fn push(&mut self, results: &mut BTreeMap<IpAddr, HostResult>, r: HostResult) {
        self.done += 1;
        if r.up {
            self.up += 1;
        }
        if let Ok(ip) = r.ip.parse::<IpAddr>() {
            results.insert(ip, r.clone());
        }
        self.buf.push(r);
        if self.buf.len() >= BATCH || self.last.elapsed() >= BATCH_WAIT {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if !self.buf.is_empty() {
            let _ = self.ev.send(SweepEvent::Hosts {
                hosts: std::mem::take(&mut self.buf),
            });
        }
        let _ = self.ev.send(SweepEvent::Progress {
            done: self.done,
            total: self.total,
            up: self.up,
        });
        self.last = Instant::now();
    }
}

/// Probe one host: every enabled method in parallel, first answer wins,
/// repeated up to the attempt count.
async fn probe_host(ip: IpAddr, p: &Probe, cancel: &AtomicBool) -> HostResult {
    for _ in 0..p.attempts {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut set: JoinSet<Option<(String, f64)>> = JoinSet::new();
        if p.icmp
            && let IpAddr::V4(dst) = ip
        {
            let spec = ProbeSpec {
                dst,
                ttl: 64,
                ident: p.ident,
                seq: p.seq.fetch_add(1, Ordering::Relaxed),
                size: 64,
                df: false,
                timeout: p.timeout,
            };
            set.spawn(async move {
                let r = tokio::task::spawn_blocking(move || icmp::probe(&spec))
                    .await
                    .ok()?
                    .ok()?;
                (r.outcome == Outcome::Reached)
                    .then(|| ("icmp".to_string(), r.rtt_ms.unwrap_or(0.0)))
            });
        }
        for &port in &p.ports {
            let timeout = p.timeout;
            set.spawn(async move { tcp(ip, port, timeout).await });
        }
        while let Some(r) = set.join_next().await {
            if let Ok(Some((method, rtt))) = r {
                set.abort_all();
                return HostResult::up(ip, method, Some((rtt * 100.0).round() / 100.0));
            }
        }
    }
    HostResult::down(ip)
}

/// TCP connect: an accepted connection or a refusal (RST) both prove the
/// host is up. Timeouts and unreachable errors do not.
async fn tcp(ip: IpAddr, port: u16, timeout: Duration) -> Option<(String, f64)> {
    let start = Instant::now();
    let connect = async {
        let socket = if ip.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        #[cfg(windows)]
        crate::tools::port_scanner::commands::fast_refusal(&socket);
        socket.connect(SocketAddr::new(ip, port)).await
    };
    let rtt = || start.elapsed().as_secs_f64() * 1000.0;
    match tokio::time::timeout(timeout, connect).await {
        Ok(Ok(_)) => Some((format!("tcp/{port}"), rtt())),
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
            Some((format!("tcp/{port} rst"), rtt()))
        }
        _ => None,
    }
}

/// After probing: neighbor table (MAC, vendor, ARP-only hosts) and reverse
/// DNS for hosts that are up. Sends updated rows.
async fn enrich(
    results: &mut BTreeMap<IpAddr, HostResult>,
    req_arp_rdns: &impl ArpDns,
    ev: &Channel<SweepEvent>,
    cancel: &AtomicBool,
    in_scope: impl Fn(&IpAddr) -> bool,
    notes: &mut Vec<String>,
) {
    if req_arp_rdns.arp() {
        let _ = ev.send(SweepEvent::Phase {
            phase: "neighbors".into(),
        });
        match crate::tools::net_snapshot::collect::neighbors().await {
            Ok(list) => {
                let pairs: Vec<(String, String)> =
                    list.into_iter().map(|n| (n.ip, n.mac)).collect();
                let db = mac_vendor::database();
                let changed = core::merge_neighbors(results, &pairs, in_scope, |mac| {
                    core::mac_bytes(mac).and_then(|b| db.db.lookup(&b).map(|(org, _)| org))
                });
                send_rows(results, &changed, ev);
            }
            Err(e) => notes.push(format!("neighbor table not read: {e}")),
        }
    }
    if req_arp_rdns.rdns() && !cancel.load(Ordering::Relaxed) {
        let _ = ev.send(SweepEvent::Phase {
            phase: "dns".into(),
        });
        let up: Vec<IpAddr> = results
            .iter()
            .filter(|(_, r)| r.up)
            .map(|(ip, _)| *ip)
            .collect();
        if up.len() > RDNS_MAX {
            notes.push(format!(
                "reverse DNS looked up for the first {RDNS_MAX} of {} hosts up",
                up.len()
            ));
        }
        match TokioResolver::builder_tokio().and_then(|b| b.build()) {
            Ok(resolver) => {
                let names = reverse_names(&resolver, &up[..up.len().min(RDNS_MAX)], cancel).await;
                let mut changed = Vec::new();
                for (ip, name) in names {
                    if let Some(r) = results.get_mut(&ip) {
                        r.hostname = name;
                        changed.push(ip);
                    }
                }
                send_rows(results, &changed, ev);
            }
            Err(e) => notes.push(format!("reverse DNS skipped: {e}")),
        }
    }
}

/// The two enrichment switches, shared by sweep and broadcast requests.
trait ArpDns {
    fn arp(&self) -> bool;
    fn rdns(&self) -> bool;
}

impl ArpDns for SweepRequest {
    fn arp(&self) -> bool {
        self.arp
    }
    fn rdns(&self) -> bool {
        self.rdns
    }
}

impl ArpDns for BroadcastRequest {
    fn arp(&self) -> bool {
        self.arp
    }
    fn rdns(&self) -> bool {
        self.rdns
    }
}

fn send_rows(results: &BTreeMap<IpAddr, HostResult>, ips: &[IpAddr], ev: &Channel<SweepEvent>) {
    for chunk in ips.chunks(BATCH) {
        let hosts: Vec<HostResult> = chunk
            .iter()
            .filter_map(|ip| results.get(ip).cloned())
            .collect();
        if !hosts.is_empty() {
            let _ = ev.send(SweepEvent::Hosts { hosts });
        }
    }
}

/// PTR names for the given addresses, a bounded number at a time.
async fn reverse_names(
    resolver: &TokioResolver,
    ips: &[IpAddr],
    cancel: &AtomicBool,
) -> Vec<(IpAddr, String)> {
    let mut out = Vec::new();
    for chunk in ips.chunks(RDNS_PARALLEL) {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut set = JoinSet::new();
        for &ip in chunk {
            let r = resolver.clone();
            set.spawn(async move {
                let name = tokio::time::timeout(RDNS_TIMEOUT, r.reverse_lookup(ip))
                    .await
                    .ok()
                    .and_then(|res| res.ok())
                    .and_then(|lookup| {
                        lookup.answers().iter().find_map(|r| match &r.data {
                            RData::PTR(ptr) => Some(ptr.0.to_utf8()),
                            _ => None,
                        })
                    })
                    .map(|s| {
                        s.trim_end_matches('.')
                            .chars()
                            .filter(|c| !c.is_control())
                            .take(MAX_HOSTNAME)
                            .collect::<String>()
                    });
                (ip, name)
            });
        }
        while let Some(Ok((ip, name))) = set.join_next().await {
            if let Some(n) = name.filter(|n| !n.is_empty()) {
                out.push((ip, n));
            }
        }
    }
    out
}

/// Broadcast echo: one request to the broadcast address, every reply in the
/// wait window listed, then the same enrichment as a sweep.
#[tauri::command]
pub async fn ping_broadcast(
    registry: State<'_, PingSweepRegistry>,
    id: u32,
    req: BroadcastRequest,
    on_event: Channel<SweepEvent>,
) -> Result<(), String> {
    broadcast::support()?;
    let target = core::broadcast_target(&req.target)?;
    let wait = Duration::from_millis(req.wait_ms.clamp(500, 10_000));
    let cancel = registry.register(id);
    let start = Instant::now();
    let _ = on_event.send(SweepEvent::Started {
        total: 0,
        icmp_method: icmp::method(),
        broadcast: Some(target.addr.to_string()),
    });
    let _ = on_event.send(SweepEvent::Phase {
        phase: "listening".into(),
    });
    let c = cancel.clone();
    let ident = rand::rng().random::<u16>() | 1;
    let seq = rand::rng().random::<u16>();
    let replies =
        tokio::task::spawn_blocking(move || broadcast::ping(target.addr, wait, ident, seq, &c))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);
    let replies = match replies {
        Ok(r) => r,
        Err(e) => {
            registry.remove(id);
            return Err(e);
        }
    };

    let mut notes = Vec::new();
    if replies.len() >= broadcast::MAX_RESPONDERS {
        notes.push(format!(
            "stopped at {} responders",
            broadcast::MAX_RESPONDERS
        ));
    }
    let mut results: BTreeMap<IpAddr, HostResult> = BTreeMap::new();
    for r in &replies {
        let ip = IpAddr::V4(r.ip);
        results.insert(
            ip,
            HostResult::up(ip, "broadcast", Some((r.rtt_ms * 100.0).round() / 100.0)),
        );
    }
    let ips: Vec<IpAddr> = results.keys().copied().collect();
    send_rows(&results, &ips, &on_event);

    if !cancel.load(Ordering::Relaxed) {
        let scope = |ip: &IpAddr| match ip {
            IpAddr::V4(v4) => target.contains(*v4),
            IpAddr::V6(_) => false,
        };
        enrich(&mut results, &req, &on_event, &cancel, scope, &mut notes).await;
    }
    let up = results.len();
    let _ = on_event.send(SweepEvent::Done {
        total: up,
        up,
        elapsed_ms: start.elapsed().as_millis() as u64,
        cancelled: cancel.load(Ordering::Relaxed),
        notes,
    });
    registry.remove(id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(ports: Vec<u16>, icmp: bool) -> Probe {
        Probe {
            icmp,
            ports,
            timeout: Duration::from_millis(1500),
            attempts: 1,
            ident: 0x4e33,
            seq: AtomicU16::new(1),
        }
    }

    #[tokio::test]
    async fn tcp_accept_and_refusal_both_mean_up() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let stop = AtomicBool::new(false);
        let r = probe_host(ip, &probe(vec![port], false), &stop).await;
        assert!(r.up);
        assert_eq!(r.method, format!("tcp/{port}"));
        drop(l);
        let r = probe_host(ip, &probe(vec![port], false), &stop).await;
        assert!(r.up);
        assert_eq!(r.method, format!("tcp/{port} rst"));
    }

    #[tokio::test]
    async fn cancelled_host_is_down() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let stop = AtomicBool::new(true);
        assert!(!probe_host(ip, &probe(vec![1], false), &stop).await.up);
    }

    /// Manual check against a real LAN: PING_BCAST=192.168.1.255 cargo test
    /// broadcast_live -- --ignored --nocapture
    #[test]
    #[ignore]
    fn broadcast_live() {
        let Ok(addr) = std::env::var("PING_BCAST") else {
            return;
        };
        let r = broadcast::ping(
            addr.parse().unwrap(),
            Duration::from_secs(2),
            0x4e33,
            7,
            &AtomicBool::new(false),
        );
        println!("{r:?}");
    }
}
