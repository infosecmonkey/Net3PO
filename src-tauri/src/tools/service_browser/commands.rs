//! Tauri commands for the mDNS / UPnP browser. One browse sends mDNS
//! queries (DNS-SD service enumeration plus common types) and SSDP
//! M-SEARCHes on the chosen interface, listens for a few seconds, fetches
//! UPnP descriptions from the devices that answered, and streams devices as
//! they are heard. No admin rights: queries go out from an ephemeral port,
//! which responders answer directly, and port 5353 is shared when the OS
//! allows it.

use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tauri::State;
use tauri::ipc::Channel;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::core::{self, Device, Inventory, UpnpInfo};

#[derive(Default)]
pub struct BrowseRegistry {
    inner: Arc<Mutex<HashMap<u32, Arc<AtomicBool>>>>,
}

const TICK: Duration = Duration::from_millis(250);
/// When the enumeration and known types are asked again.
const REQUERY_AT: [Duration; 2] = [Duration::from_millis(1000), Duration::from_millis(3000)];
const SSDP_AT: [Duration; 2] = [Duration::from_millis(0), Duration::from_millis(1500)];
const FETCH_TIMEOUT: Duration = Duration::from_secs(3);
/// UPnP descriptions fetched per browse at most.
const MAX_FETCHES: usize = 48;
/// Names per mDNS query packet.
const NAMES_PER_QUERY: usize = 12;
/// Datagrams handled per browse at most.
const MAX_PACKETS: u32 = 20_000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BrowseConfig {
    /// Interface name; empty uses the one the OS picks for multicast.
    pub interface: String,
    /// How long to listen.
    pub seconds: u64,
    pub mdns: bool,
    pub ssdp: bool,
}

impl Default for BrowseConfig {
    fn default() -> Self {
        BrowseConfig {
            interface: String::new(),
            seconds: 6,
            mdns: true,
            ssdp: true,
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum BrowseEvent {
    Started {
        interface: String,
        address: String,
        /// Port 5353 could be shared, so multicast-only devices are heard too.
        listening: bool,
    },
    Device {
        device: Box<Device>,
    },
    Warning {
        message: String,
    },
    Stopped {
        devices: usize,
        packets: u32,
        service_types: Vec<String>,
        error: Option<String>,
    },
}

/// Stop a running browse.
#[tauri::command]
pub fn service_browse_stop(registry: State<'_, BrowseRegistry>, run_id: u32) {
    if let Some(flag) = registry.inner.lock().unwrap().get(&run_id) {
        flag.store(true, Ordering::Relaxed);
    }
}

/// The IPv4 address of `name`, or of the interface the OS uses for multicast.
fn local_address(name: &str) -> Result<(String, Ipv4Addr), String> {
    if name.is_empty() {
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
        probe
            .connect((core::MDNS_GROUP, core::MDNS_PORT))
            .map_err(|e| format!("no route for multicast: {e}"))?;
        return match probe.local_addr() {
            Ok(SocketAddr::V4(a)) if !a.ip().is_unspecified() => {
                let ip = *a.ip();
                let label = if_addrs::get_if_addrs()
                    .ok()
                    .and_then(|l| l.into_iter().find(|i| i.ip() == IpAddr::V4(ip)))
                    .map(|i| i.name)
                    .unwrap_or_else(|| "default".into());
                Ok((label, ip))
            }
            _ => Err("no IPv4 interface is up for multicast".into()),
        };
    }
    if_addrs::get_if_addrs()
        .map_err(|e| format!("could not list interfaces: {e}"))?
        .into_iter()
        .filter(|i| i.name == name)
        .find_map(|i| match i.addr {
            if_addrs::IfAddr::V4(v4) => Some((name.to_string(), v4.ip)),
            if_addrs::IfAddr::V6(_) => None,
        })
        .ok_or_else(|| format!("interface {name} has no IPv4 address"))
}

fn tokio_socket(s: Socket) -> Result<UdpSocket, String> {
    s.set_nonblocking(true)
        .map_err(|e| format!("socket setup failed: {e}"))?;
    let std_sock: std::net::UdpSocket = s.into();
    UdpSocket::from_std(std_sock).map_err(|e| format!("socket setup failed: {e}"))
}

/// An ephemeral-port socket that sends multicast out of `local`.
fn query_socket(local: Ipv4Addr, ttl: u32) -> Result<UdpSocket, String> {
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("could not create socket: {e}"))?;
    s.set_multicast_if_v4(&local)
        .map_err(|e| format!("could not use {local} for multicast: {e}"))?;
    let _ = s.set_multicast_ttl_v4(ttl);
    let _ = s.set_multicast_loop_v4(false);
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())
        .map_err(|e| format!("could not bind: {e}"))?;
    tokio_socket(s)
}

/// Share UDP 5353 with the OS's own mDNS service and join the group, so
/// multicast answers are heard. Fails cleanly where the port is exclusive.
fn listen_socket(local: Ipv4Addr) -> Result<UdpSocket, String> {
    let s =
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(|e| e.to_string())?;
    s.set_reuse_address(true).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    s.set_reuse_port(true).map_err(|e| e.to_string())?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, core::MDNS_PORT)).into())
        .map_err(|e| e.to_string())?;
    s.join_multicast_v4(&core::MDNS_GROUP, &local)
        .map_err(|e| e.to_string())?;
    let _ = s.set_multicast_if_v4(&local);
    let _ = s.set_multicast_ttl_v4(255);
    let _ = s.set_multicast_loop_v4(false);
    tokio_socket(s)
}

async fn recv_on(s: &Option<UdpSocket>, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
    match s {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

/// GET a UPnP description from the device itself: plain HTTP, no redirects,
/// short timeout, size cap.
fn fetch_description(url: &str) -> Result<UpnpInfo, String> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(FETCH_TIMEOUT)
        .user_agent(concat!("Net3PO/", env!("CARGO_PKG_VERSION")))
        .build();
    let resp = agent.get(url).call().map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    resp.into_reader()
        .take(core::MAX_XML as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| e.to_string())?;
    if body.len() > core::MAX_XML {
        return Err("description larger than 256 KB".into());
    }
    core::parse_description(&String::from_utf8_lossy(&body))
}

/// Browse the local link for mDNS and SSDP devices, streaming them.
#[tauri::command]
pub async fn service_browse(
    registry: State<'_, BrowseRegistry>,
    run_id: u32,
    config: BrowseConfig,
    on_event: Channel<BrowseEvent>,
) -> Result<(), String> {
    if !config.mdns && !config.ssdp {
        return Err("turn on mDNS, SSDP or both".into());
    }
    let (label, local) = local_address(config.interface.trim())?;
    let mdns_q = if config.mdns {
        Some(query_socket(local, 255)?)
    } else {
        None
    };
    let ssdp_q = if config.ssdp {
        Some(query_socket(local, 2)?)
    } else {
        None
    };
    let (mdns_l, listen_err) = if config.mdns {
        match listen_socket(local) {
            Ok(s) => (Some(s), None),
            Err(e) => (None, Some(e)),
        }
    } else {
        (None, None)
    };

    let cancel = Arc::new(AtomicBool::new(false));
    let reg = registry.inner.clone();
    reg.lock().unwrap().insert(run_id, cancel.clone());

    let _ = on_event.send(BrowseEvent::Started {
        interface: label,
        address: local.to_string(),
        listening: mdns_l.is_some(),
    });
    if let Some(e) = listen_err {
        let _ = on_event.send(BrowseEvent::Warning {
            message: format!(
                "could not share UDP 5353 ({e}); devices that only answer by multicast may be missed"
            ),
        });
    }

    let seconds = config.seconds.clamp(2, 30);
    let mut inv = Inventory::default();
    let result = run(
        &mut inv,
        Sockets {
            mdns_q,
            mdns_l,
            ssdp_q,
        },
        Duration::from_secs(seconds),
        &|e| {
            let _ = on_event.send(e);
        },
        &cancel,
    )
    .await;

    reg.lock().unwrap().remove(&run_id);
    let (packets, error) = match result {
        Ok(p) => (p, None),
        Err((p, e)) => (p, Some(e)),
    };
    let _ = on_event.send(BrowseEvent::Stopped {
        devices: inv.addresses().len(),
        packets,
        service_types: inv.service_types.clone(),
        error,
    });
    Ok(())
}

struct Sockets {
    mdns_q: Option<UdpSocket>,
    mdns_l: Option<UdpSocket>,
    ssdp_q: Option<UdpSocket>,
}

async fn run(
    inv: &mut Inventory,
    s: Sockets,
    listen: Duration,
    emit: &(dyn Fn(BrowseEvent) + Sync),
    cancel: &AtomicBool,
) -> Result<u32, (u32, String)> {
    let mdns_dst = SocketAddr::V4(SocketAddrV4::new(core::MDNS_GROUP, core::MDNS_PORT));
    let ssdp_dst = SocketAddr::V4(SocketAddrV4::new(core::SSDP_GROUP, core::SSDP_PORT));
    let start = Instant::now();
    let deadline = start + listen;
    let mut packets = 0u32;
    let mut dirty: BTreeSet<IpAddr> = BTreeSet::new();
    let mut asked: BTreeSet<String> = BTreeSet::new();
    let mut to_ask: Vec<String> = Vec::new();
    let mut requery_done = 0usize;
    let mut ssdp_done = 0usize;
    let mut fetched: BTreeSet<IpAddr> = BTreeSet::new();
    let mut pending_fetches = 0usize;
    let (tx, mut rx) = mpsc::channel::<(IpAddr, Result<UpnpInfo, String>)>(MAX_FETCHES);
    let mut buf_q = vec![0u8; core::MAX_PACKET + 1];
    let mut buf_l = vec![0u8; core::MAX_PACKET + 1];
    let mut buf_s = vec![0u8; core::MAX_PACKET + 1];
    let mut ticker = tokio::time::interval(TICK);
    let mut send_failed = false;

    // First round: enumeration plus the common types.
    if s.mdns_q.is_some() {
        to_ask.push(core::SERVICE_ENUM.to_string());
        to_ask.extend(core::COMMON_TYPES.iter().map(|t| core::type_fqdn(t)));
    }

    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let now = Instant::now();
        let elapsed = now - start;
        let listening = now < deadline;
        if !listening && pending_fetches == 0 {
            break;
        }
        // Hard stop for slow description fetches.
        if now > deadline + FETCH_TIMEOUT + Duration::from_secs(1) {
            break;
        }

        if listening {
            if requery_done < REQUERY_AT.len() && elapsed >= REQUERY_AT[requery_done] {
                requery_done += 1;
                to_ask.push(core::SERVICE_ENUM.to_string());
                to_ask.extend(inv.service_types.iter().map(|t| core::type_fqdn(t)));
                asked.clear();
            }
            if let Some(q) = &s.mdns_q {
                let names: Vec<String> = to_ask
                    .drain(..)
                    .filter(|n| asked.insert(n.to_ascii_lowercase()))
                    .collect();
                for chunk in names.chunks(NAMES_PER_QUERY) {
                    // QU from an ephemeral port: responders answer it directly.
                    if let Some(pkt) = core::build_ptr_query(chunk, true)
                        && let Err(e) = q.send_to(&pkt, mdns_dst).await
                        && !send_failed
                    {
                        send_failed = true;
                        emit(BrowseEvent::Warning {
                            message: format!("mDNS query could not be sent: {e}"),
                        });
                    }
                    // QM from 5353: standard responders answer by multicast,
                    // which the listener hears.
                    if let (Some(l), Some(pkt)) = (&s.mdns_l, core::build_ptr_query(chunk, false)) {
                        let _ = l.send_to(&pkt, mdns_dst).await;
                    }
                }
            }
            if let Some(q) = &s.ssdp_q
                && ssdp_done < SSDP_AT.len()
                && elapsed >= SSDP_AT[ssdp_done]
            {
                ssdp_done += 1;
                if let Err(e) = q.send_to(&core::build_msearch(2), ssdp_dst).await {
                    emit(BrowseEvent::Warning {
                        message: format!("SSDP search could not be sent: {e}"),
                    });
                }
            }
        }

        tokio::select! {
            r = recv_on(&s.mdns_q, &mut buf_q), if listening => {
                if let Ok((n, from)) = r {
                    packets += 1;
                    let (new, touched) = inv.add_mdns(from.ip(), core::parse_mdns(&buf_q[..n]));
                    to_ask.extend(new.iter().map(|t| core::type_fqdn(t)));
                    dirty.extend(touched);
                }
            }
            r = recv_on(&s.mdns_l, &mut buf_l), if listening => {
                if let Ok((n, from)) = r {
                    packets += 1;
                    let (new, touched) = inv.add_mdns(from.ip(), core::parse_mdns(&buf_l[..n]));
                    to_ask.extend(new.iter().map(|t| core::type_fqdn(t)));
                    dirty.extend(touched);
                }
            }
            r = recv_on(&s.ssdp_q, &mut buf_s), if listening => {
                if let Ok((n, from)) = r {
                    packets += 1;
                    let ip = from.ip();
                    if let Some(hit) = core::parse_ssdp(&buf_s[..n]) {
                        let location = core::safe_location(&hit.location, ip);
                        if inv.add_ssdp(ip, hit) {
                            dirty.insert(ip);
                        }
                        if let Some(url) = location
                            && fetched.len() < MAX_FETCHES && fetched.insert(ip) {
                                pending_fetches += 1;
                                let tx = tx.clone();
                                tokio::task::spawn_blocking(move || {
                                    let r = fetch_description(&url);
                                    let _ = tx.blocking_send((ip, r));
                                });
                            }
                    }
                }
            }
            Some((ip, r)) = rx.recv(), if pending_fetches > 0 => {
                pending_fetches -= 1;
                match r {
                    Ok(mut info) => {
                        let location = inv.device(ip).map(|d| d.location).unwrap_or_default();
                        info.presentation_url = core::safe_presentation(&info.presentation_url, &location, ip);
                        inv.add_upnp(ip, info);
                        dirty.insert(ip);
                    }
                    Err(e) => {
                        emit(BrowseEvent::Warning {
                            message: format!("{ip}: UPnP description could not be read: {e}"),
                        });
                    }
                }
            }
            _ = ticker.tick() => {
                for ip in std::mem::take(&mut dirty) {
                    if let Some(device) = inv.device(ip) {
                        emit(BrowseEvent::Device { device: Box::new(device) });
                    }
                }
            }
        }
        if packets >= MAX_PACKETS {
            return Err((packets, "too many packets; stopped early".into()));
        }
    }

    // Final refresh: an instance may have moved to its host's address.
    for ip in inv.addresses() {
        if let Some(device) = inv.device(ip) {
            emit(BrowseEvent::Device {
                device: Box::new(device),
            });
        }
    }
    Ok(packets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_chunks_fit() {
        let names: Vec<String> = (0..30).map(|i| format!("_t{i}._tcp.local.")).collect();
        let pkts: Vec<Vec<u8>> = names
            .chunks(NAMES_PER_QUERY)
            .filter_map(|c| core::build_ptr_query(c, true))
            .collect();
        assert_eq!(pkts.len(), 3);
        assert!(pkts.iter().all(|p| p.len() < 1400));
    }

    /// Live browse of the local network: `cargo test live_browse -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn live_browse() {
        let (label, local) = local_address("").unwrap();
        println!("interface {label} {local}");
        let sockets = Sockets {
            mdns_q: Some(query_socket(local, 255).unwrap()),
            mdns_l: listen_socket(local)
                .map_err(|e| println!("listen: {e}"))
                .ok(),
            ssdp_q: Some(query_socket(local, 2).unwrap()),
        };
        let mut inv = Inventory::default();
        let cancel = AtomicBool::new(false);
        let r = run(
            &mut inv,
            sockets,
            Duration::from_secs(5),
            &|e| {
                if let BrowseEvent::Warning { message } = e {
                    println!("warning: {message}");
                }
            },
            &cancel,
        )
        .await;
        println!("result {r:?} types {:?}", inv.service_types);
        for ip in inv.addresses() {
            println!("{}", serde_json::to_string(&inv.device(ip)).unwrap());
        }
    }

    #[test]
    fn config_defaults() {
        let c: BrowseConfig = serde_json::from_str("{}").unwrap();
        assert!(c.mdns && c.ssdp);
        assert_eq!(c.seconds, 6);
    }
}
