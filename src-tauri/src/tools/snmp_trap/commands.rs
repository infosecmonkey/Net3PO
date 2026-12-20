//! Tauri commands for the SNMP trap receiver: listen on a UDP port (IPv4,
//! plus IPv6 when available), decode every datagram against the configured
//! communities and v3 users, acknowledge v2c informs, and stream records to
//! the UI until stopped. Also sends a v2c test trap to the listener.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tauri::State;
use tauri::ipc::Channel;
use tokio::net::UdpSocket;
use tokio::sync::watch;

use super::core::{self, KeyCache, Policy, TrapRecord, V3User};
use crate::tools::snmp_walk::commands::MibState;

#[derive(Default)]
pub struct TrapRegistry {
    inner: Arc<Mutex<HashMap<u32, watch::Sender<bool>>>>,
}

/// Datagrams decoded per second at most; the rest are counted and dropped.
const MAX_PER_SEC: u32 = 200;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrapConfig {
    pub port: u16,
    /// Accepted communities, comma or whitespace separated; empty accepts any.
    pub communities: String,
    pub users: Vec<V3User>,
}

impl Default for TrapConfig {
    fn default() -> Self {
        TrapConfig {
            port: 162,
            communities: String::new(),
            users: Vec::new(),
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum TrapEvent {
    Started {
        port: u16,
        ipv6: bool,
    },
    Trap {
        at_ms: u64,
        source: String,
        record: Box<TrapRecord>,
    },
    Warning {
        message: String,
    },
    Stopped {
        received: u64,
        dropped: u64,
    },
}

/// Stop a running receiver.
#[tauri::command]
pub fn snmp_trap_stop(registry: State<'_, TrapRegistry>, listener_id: u32) {
    if let Some(tx) = registry.inner.lock().unwrap().get(&listener_id) {
        let _ = tx.send(true);
    }
}

/// Send a v2c test trap (coldStart, sysDescr "Net3PO test trap") to
/// 127.0.0.1 on `port`.
#[tauri::command]
pub async fn snmp_trap_test(port: u16, community: String) -> Result<(), String> {
    let community = if community.trim().is_empty() {
        "public".to_string()
    } else {
        community.trim().to_string()
    };
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|e| format!("could not open a socket: {e}"))?;
    let uptime = (unix_ms() / 10 % u32::MAX as u64) as u32;
    let pkt = core::encode_test_trap(
        &community,
        (unix_ms() & 0x7fff_ffff) as i32,
        uptime,
        "Net3PO test trap",
    );
    sock.send_to(&pkt, (Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|e| format!("could not send the test trap: {e}"))?;
    Ok(())
}

fn split_list(s: &str) -> Vec<String> {
    s.split([',', ' ', '\n', '\t', ';'])
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .take(64)
        .map(str::to_string)
        .collect()
}

fn bind_error(port: u16, e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::PermissionDenied => {
            if cfg!(target_os = "linux") {
                let exe = std::env::current_exe()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| "<path to omnipacket>".to_string());
                format!(
                    "binding UDP {port} needs permission to use ports below 1024. Grant only that \
                     capability to the app binary:\n  sudo setcap cap_net_bind_service=+ep {exe}\n\
                     or use a port above 1024 (for example 1162) and point the devices at it."
                )
            } else {
                format!(
                    "cannot bind UDP {port}: permission denied. Use a port above 1024 (for example 1162) and point the devices at it."
                )
            }
        }
        io::ErrorKind::AddrInUse => format!(
            "UDP {port} is already in use, usually by another trap receiver (snmptrapd, an NMS). Stop it or pick another port."
        ),
        _ => format!("cannot bind UDP {port}: {e}"),
    }
}

fn bind_v6(port: u16) -> io::Result<UdpSocket> {
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_only_v6(true)?;
    s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    s.set_nonblocking(true)?;
    UdpSocket::from_std(s.into())
}

async fn recv_opt(s: &Option<UdpSocket>, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
    match s {
        Some(s) => s.recv_from(buf).await,
        None => std::future::pending().await,
    }
}

/// Listen for traps until stopped.
#[tauri::command]
pub async fn snmp_trap_start(
    registry: State<'_, TrapRegistry>,
    mib: State<'_, MibState>,
    listener_id: u32,
    config: TrapConfig,
    on_event: Channel<TrapEvent>,
) -> Result<(), String> {
    if config.port == 0 {
        return Err("pick a port from 1 to 65535".into());
    }
    let users: Vec<V3User> = config
        .users
        .into_iter()
        .filter(|u| !u.name.trim().is_empty())
        .take(32)
        .collect();
    for u in &users {
        let needs_auth =
            !u.auth_protocol.eq_ignore_ascii_case("none") && !u.auth_protocol.is_empty();
        let needs_priv =
            !u.priv_protocol.eq_ignore_ascii_case("none") && !u.priv_protocol.is_empty();
        if needs_auth && u.auth_password.len() < 8 {
            return Err(format!(
                "user \"{}\": the auth password must be at least 8 characters",
                u.name
            ));
        }
        if needs_priv && u.priv_password.len() < 8 {
            return Err(format!(
                "user \"{}\": the privacy password must be at least 8 characters",
                u.name
            ));
        }
        if needs_priv && !needs_auth {
            return Err(format!(
                "user \"{}\": privacy needs an auth protocol too",
                u.name
            ));
        }
    }
    let policy = Policy {
        communities: split_list(&config.communities),
        users,
    };

    let v4 = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, config.port))
        .await
        .map_err(|e| bind_error(config.port, &e))?;
    let v6 = bind_v6(config.port).ok();

    let (tx, mut rx) = watch::channel(false);
    let reg = registry.inner.clone();
    reg.lock().unwrap().insert(listener_id, tx);
    let _ = on_event.send(TrapEvent::Started {
        port: config.port,
        ipv6: v6.is_some(),
    });

    let mut keys = KeyCache::default();
    let mut buf4 = vec![0u8; core::MAX_PACKET];
    let mut buf6 = vec![0u8; core::MAX_PACKET];
    let mut received = 0u64;
    let mut dropped = 0u64;
    let mut window = (Instant::now(), 0u32);
    let mut warned = false;

    loop {
        let (n, src, from_v6) = tokio::select! {
            r = v4.recv_from(&mut buf4) => match r {
                Ok((n, s)) => (n, s, false),
                Err(_) => continue,
            },
            r = recv_opt(&v6, &mut buf6) => match r {
                Ok((n, s)) => (n, s, true),
                Err(_) => continue,
            },
            _ = rx.changed() => break,
        };
        received += 1;
        if window.0.elapsed() >= Duration::from_secs(1) {
            window = (Instant::now(), 0);
        }
        window.1 += 1;
        if window.1 > MAX_PER_SEC {
            dropped += 1;
            if !warned {
                warned = true;
                let _ = on_event.send(TrapEvent::Warning {
                    message: format!("more than {MAX_PER_SEC} traps per second; extra traps are counted but not shown"),
                });
            }
            continue;
        }
        let data = if from_v6 { &buf6[..n] } else { &buf4[..n] };
        let decoded = {
            let mib = mib.0.lock().unwrap();
            core::decode(data, &policy, &mut keys, &mib)
        };
        if let Some(reply) = decoded.reply {
            let sock = if from_v6 { v6.as_ref() } else { Some(&v4) };
            if let Some(s) = sock {
                let _ = s.send_to(&reply, src).await;
            }
        }
        let _ = on_event.send(TrapEvent::Trap {
            at_ms: unix_ms(),
            source: src.to_string(),
            record: Box::new(decoded.record),
        });
    }

    reg.lock().unwrap().remove(&listener_id);
    let _ = on_event.send(TrapEvent::Stopped { received, dropped });
    Ok(())
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::snmp_walk::core::Mib;

    #[test]
    fn lists_split() {
        assert_eq!(
            split_list("public, private\nops;  "),
            vec!["public", "private", "ops"]
        );
        assert!(split_list("  ").is_empty());
    }

    #[tokio::test]
    async fn test_trap_reaches_a_listener() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = server.local_addr().unwrap().port();
        snmp_trap_test(port, String::new()).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let d = core::decode(
            &buf[..n],
            &Policy::default(),
            &mut KeyCache::default(),
            &Mib::with_builtins(),
        );
        assert!(d.record.ok);
        assert_eq!(d.record.community, "public");
        assert_eq!(d.record.trap_name, "coldStart");
    }
}
