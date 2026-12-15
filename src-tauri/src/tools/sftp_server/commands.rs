//! Tauri commands for the SFTP/SCP server: start (binds every port on the
//! chosen address, then serves until stopped), stop, host key info and
//! regeneration, local addresses for the bind picker, and log export.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tauri::ipc::Channel;
use tauri::{AppHandle, State};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

use super::core::{self, AccessMode};
use super::hostkey;
use super::server::{self, Settings, SftpdEvent, Shared};
use crate::store::commands::app_data_dir;

/// Largest log export accepted.
const MAX_LOG_EXPORT: usize = 20 * 1024 * 1024;
const MAX_USER_LEN: usize = 64;
const MAX_PASSWORD_LEN: usize = 256;
/// Largest file size limit, in MB (1 TB).
const MAX_FILE_MB: u64 = 1024 * 1024;

#[derive(Default)]
pub struct SftpdRegistry {
    inner: Arc<Mutex<HashMap<u32, watch::Sender<bool>>>>,
}

impl SftpdRegistry {
    fn running(&self) -> bool {
        !self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SftpdConfig {
    pub ports: String,
    /// Empty for all interfaces, else one local IP.
    pub bind: String,
    pub root: String,
    pub mode: AccessMode,
    pub user: String,
    pub password: String,
    pub max_file_mb: u64,
    pub idle_secs: u64,
    /// 0 for no limit.
    pub session_minutes: u64,
    pub max_sessions: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostKeyInfo {
    pub fingerprint: String,
    pub path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalAddr {
    pub name: String,
    pub ip: String,
}

/// Host key fingerprint, creating the key on first use.
#[tauri::command]
pub async fn sftpd_host_key(app: AppHandle) -> Result<HostKeyInfo, String> {
    let dir = app_data_dir(&app)?;
    tokio::task::spawn_blocking(move || {
        let key = hostkey::load_or_create(&dir).map_err(|e| e.to_string())?;
        Ok(HostKeyInfo {
            fingerprint: hostkey::fingerprint(&key),
            path: hostkey::key_path(&dir).display().to_string(),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Replace the host key. Refused while the server runs.
#[tauri::command]
pub async fn sftpd_regenerate_key(
    app: AppHandle,
    registry: State<'_, SftpdRegistry>,
) -> Result<HostKeyInfo, String> {
    if registry.running() {
        return Err("stop the server before changing its host key".into());
    }
    let dir = app_data_dir(&app)?;
    tokio::task::spawn_blocking(move || {
        let key = hostkey::regenerate(&dir).map_err(|e| e.to_string())?;
        Ok(HostKeyInfo {
            fingerprint: hostkey::fingerprint(&key),
            path: hostkey::key_path(&dir).display().to_string(),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Local addresses to offer in the bind picker (IPv4 first, loopback last).
#[tauri::command]
pub fn sftpd_local_addrs() -> Vec<LocalAddr> {
    let mut list: Vec<(bool, bool, LocalAddr)> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| match i.ip() {
            // Link-local v6 needs a scope id to bind; leave it out.
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
            IpAddr::V4(_) => true,
        })
        .map(|i| {
            let ip = i.ip();
            (
                i.is_loopback(),
                ip.is_ipv6(),
                LocalAddr {
                    name: i.name.clone(),
                    ip: ip.to_string(),
                },
            )
        })
        .collect();
    list.sort_by(|a, b| (a.0, a.1, &a.2.name).cmp(&(b.0, b.1, &b.2.name)));
    list.into_iter().map(|(_, _, a)| a).collect()
}

/// Stop a running server by id.
#[tauri::command]
pub fn sftpd_stop(registry: State<'_, SftpdRegistry>, server_id: u32) {
    if let Some(tx) = registry
        .inner
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&server_id)
    {
        let _ = tx.send(true);
    }
}

/// Write the exported activity log.
#[tauri::command]
pub async fn sftpd_save_log(path: String, contents: String) -> Result<(), String> {
    if contents.len() > MAX_LOG_EXPORT {
        return Err("export larger than 20 MB".into());
    }
    tokio::fs::write(&path, contents)
        .await
        .map_err(|e| format!("could not write {path}: {e}"))
}

/// Check the config and build the run settings.
fn settings_from(cfg: SftpdConfig) -> Result<(Settings, Vec<u16>, Option<IpAddr>), String> {
    let ports = core::parse_ports(&cfg.ports)?;
    let bind = match cfg.bind.trim() {
        "" => None,
        s => Some(
            s.parse::<IpAddr>()
                .map_err(|_| "pick a listen address from the list".to_string())?,
        ),
    };
    let root = PathBuf::from(cfg.root.trim());
    if cfg.root.trim().is_empty() || !root.is_dir() {
        return Err("choose a folder to serve".into());
    }
    let root = std::fs::canonicalize(&root).map_err(|e| format!("cannot open the folder: {e}"))?;
    let user = cfg.user.trim().to_string();
    if user.is_empty() || user.len() > MAX_USER_LEN || user.chars().any(|c| c.is_control()) {
        return Err(format!(
            "enter a user name (1 to {MAX_USER_LEN} characters)"
        ));
    }
    let password = Zeroizing::new(cfg.password);
    if password.is_empty() || password.len() > MAX_PASSWORD_LEN {
        return Err(format!(
            "enter a password (1 to {MAX_PASSWORD_LEN} characters)"
        ));
    }
    if !(1..=MAX_FILE_MB).contains(&cfg.max_file_mb) {
        return Err(format!("max file size must be 1 to {MAX_FILE_MB} MB"));
    }
    if !(10..=86_400).contains(&cfg.idle_secs) {
        return Err("idle timeout must be 10 to 86400 seconds".into());
    }
    if cfg.session_minutes > 1440 {
        return Err("session limit must be 0 (none) to 1440 minutes".into());
    }
    if !(1..=64).contains(&cfg.max_sessions) {
        return Err("max sessions must be 1 to 64".into());
    }
    Ok((
        Settings {
            root,
            mode: cfg.mode,
            max_file_size: cfg.max_file_mb * 1024 * 1024,
            user,
            password,
            idle_timeout: Duration::from_secs(cfg.idle_secs),
            session_limit: (cfg.session_minutes > 0)
                .then(|| Duration::from_secs(cfg.session_minutes * 60)),
            max_sessions: cfg.max_sessions as usize,
        },
        ports,
        bind,
    ))
}

/// Bind one TCP listener. `v6_only` keeps an IPv6 wildcard from also
/// claiming IPv4 (which the IPv4 wildcard holds).
fn bind_one(addr: SocketAddr, v6_only: bool) -> std::io::Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        sock.set_only_v6(v6_only)?;
    }
    // Lets a restart reuse the port while old connections sit in TIME_WAIT.
    // On Windows this flag would allow stealing a port in use, so skip it.
    #[cfg(unix)]
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(64)?;
    TcpListener::from_std(sock.into())
}

/// Bind every port on the chosen address. All or nothing.
pub fn bind_all(ports: &[u16], bind: Option<IpAddr>) -> Result<Vec<TcpListener>, String> {
    let mut out = Vec::new();
    for &port in ports {
        match bind {
            Some(ip) => {
                let l = bind_one(SocketAddr::new(ip, port), true).map_err(|e| {
                    core::bind_error_message(&ip.to_string(), port, e.kind(), &e.to_string())
                })?;
                out.push(l);
            }
            None => {
                let l = bind_one(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                    true,
                )
                .map_err(|e| core::bind_error_message("0.0.0.0", port, e.kind(), &e.to_string()))?;
                out.push(l);
                // IPv6 too when the OS has it; IPv4 alone is still useful.
                if let Ok(l6) = bind_one(
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
                    true,
                ) {
                    out.push(l6);
                }
            }
        }
    }
    Ok(out)
}

/// Start the server. Runs until stopped.
#[tauri::command]
pub async fn sftpd_start(
    app: AppHandle,
    registry: State<'_, SftpdRegistry>,
    server_id: u32,
    config: SftpdConfig,
    on_event: Channel<SftpdEvent>,
) -> Result<(), String> {
    if registry.running() {
        return Err("the SFTP server is already running".into());
    }
    let (settings, ports, bind) = settings_from(config)?;
    let dir = app_data_dir(&app)?;
    let key = tokio::task::spawn_blocking(move || hostkey::load_or_create(&dir))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    let fingerprint = hostkey::fingerprint(&key);
    let listeners = bind_all(&ports, bind)?;
    let shown: Vec<String> = listeners
        .iter()
        .filter_map(|l| l.local_addr().ok())
        .map(|a| a.to_string())
        .collect();

    let ssh = Arc::new(server::ssh_config(&settings, key));
    let (tx, rx) = watch::channel(false);
    let reg = registry.inner.clone();
    reg.lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(server_id, tx);

    let _ = on_event.send(SftpdEvent::Started {
        listeners: shown,
        root: settings.root.display().to_string(),
        mode: settings.mode.label().into(),
        fingerprint,
    });
    let events = on_event.clone();
    let shared = Arc::new(Shared::new(
        settings,
        Arc::new(move |ev| {
            let _ = events.send(ev);
        }),
    ));
    server::serve(listeners, ssh, shared, rx).await;

    reg.lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&server_id);
    let _ = on_event.send(SftpdEvent::Stopped);
    Ok(())
}

#[cfg(test)]
mod tests;
