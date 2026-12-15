//! Tauri commands for the HTTP server: host details for the example commands,
//! the self-signed certificate (load, generate, regenerate), checking a user
//! certificate, start and stop, and saving the access log.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tauri::ipc::Channel;
use tauri::{AppHandle, State};
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::cert::{self, CertInfo};
use super::core::{self, Credentials};
use super::server::{self, Config, HttpEvent, Listener, ListenerInfo};
use crate::store::commands::app_data_dir;

/// Largest upload limit accepted from the UI, in MB (1 TB).
const MAX_UPLOAD_MB: u64 = 1024 * 1024;
/// Highest connection cap accepted from the UI.
const MAX_CONNECTIONS: u32 = 4096;

/// Running servers by id, each with its stop signal.
#[derive(Default)]
pub struct HttpRegistry {
    inner: Arc<Mutex<HashMap<u32, watch::Sender<bool>>>>,
}

/// One local address.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalAddr {
    pub ip: String,
    pub iface: String,
    pub v6: bool,
}

/// Host details for the bind list and example commands.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostInfo {
    pub hostname: String,
    pub addresses: Vec<LocalAddr>,
}

/// Start settings from the panel.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartOptions {
    pub bind: String,
    pub http_ports: String,
    pub https_ports: String,
    pub root: String,
    pub upload: bool,
    pub max_upload_mb: u64,
    pub auth_user: String,
    pub auth_pass: String,
    pub max_connections: u32,
    /// "auto" (self-signed) or "custom".
    pub cert_mode: String,
    pub cert_path: String,
    pub key_path: String,
    pub cert_password: String,
}

/// The machine's host name, or empty.
fn hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: the buffer is valid for its length; gethostname writes at
        // most that many bytes.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
        if rc != 0 {
            return String::new();
        }
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    }
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").unwrap_or_default()
    }
    #[cfg(not(any(unix, windows)))]
    {
        String::new()
    }
}

/// Usable local addresses: not loopback, not IPv6 link-local.
fn local_addrs() -> Vec<LocalAddr> {
    let mut out: Vec<LocalAddr> = Vec::new();
    for i in if_addrs::get_if_addrs().unwrap_or_default() {
        let ip = i.ip();
        if ip.is_loopback() {
            continue;
        }
        if let IpAddr::V6(v6) = ip
            && (v6.segments()[0] & 0xffc0) == 0xfe80
        {
            continue;
        }
        if out.iter().any(|a| a.ip == ip.to_string()) {
            continue;
        }
        out.push(LocalAddr {
            ip: ip.to_string(),
            iface: i.name.clone(),
            v6: ip.is_ipv6(),
        });
    }
    // IPv4 first; it is what most devices will use.
    out.sort_by_key(|a| a.v6);
    out
}

/// Host name and local addresses.
#[tauri::command]
pub fn http_server_host_info() -> HostInfo {
    HostInfo {
        hostname: hostname(),
        addresses: local_addrs(),
    }
}

fn cert_dir(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app_data_dir(app)?.join("http-server"))
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn generate_into(dir: &std::path::Path) -> Result<(), String> {
    let ips: Vec<IpAddr> = local_addrs()
        .iter()
        .filter_map(|a| a.ip.parse().ok())
        .collect();
    let (dns, ips) = cert::default_names(&hostname(), &ips);
    cert::regenerate(dir, &dns, &ips, unix_now())
}

/// Load the stored self-signed certificate, generating it on first use.
fn auto_identity(dir: &std::path::Path) -> Result<cert::Identity, String> {
    let (c, k) = cert::stored_paths(dir);
    if !c.exists() || !k.exists() {
        generate_into(dir)?;
    }
    cert::load_stored(dir)
}

/// The self-signed certificate's details (generated on first use).
#[tauri::command]
pub async fn http_server_cert(app: AppHandle) -> Result<CertInfo, String> {
    let dir = cert_dir(&app)?;
    tokio::task::spawn_blocking(move || cert::info(&auto_identity(&dir)?))
        .await
        .map_err(|e| e.to_string())?
}

/// Replace the self-signed certificate with a new one for the current host
/// name and addresses.
#[tauri::command]
pub async fn http_server_regenerate_cert(app: AppHandle) -> Result<CertInfo, String> {
    let dir = cert_dir(&app)?;
    tokio::task::spawn_blocking(move || {
        generate_into(&dir)?;
        cert::info(&cert::load_stored(&dir)?)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Check a user certificate and key (or PFX) and describe it.
#[tauri::command]
pub async fn http_server_check_cert(
    cert_path: String,
    key_path: String,
    password: String,
) -> Result<CertInfo, String> {
    tokio::task::spawn_blocking(move || {
        let id = cert::load_custom(&cert_path, &key_path, &password)?;
        let info = cert::info(&id)?;
        cert::server_config(id)?;
        Ok(info)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Save exported access log text to a path from the save dialog.
#[tauri::command]
pub fn http_server_save_log(path: String, contents: String) -> Result<(), String> {
    std::fs::write(&path, contents).map_err(|e| format!("could not write {path}: {e}"))
}

/// Stop a running server.
#[tauri::command]
pub fn http_server_stop(registry: State<'_, HttpRegistry>, server_id: u32) {
    if let Some(tx) = registry
        .inner
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&server_id)
    {
        let _ = tx.send(true);
    }
}

fn bind_error(ip: IpAddr, port: u16, tls: bool, e: std::io::Error) -> String {
    use std::io::ErrorKind::*;
    let alt = if tls { 8443 } else { 8080 };
    match e.kind() {
        PermissionDenied => format!(
            "cannot bind TCP port {port}: permission denied. Ports below 1024 need admin/root on this OS; try a high port such as {alt}."
        ),
        AddrInUse => format!("cannot bind TCP port {port}: already in use by another program."),
        AddrNotAvailable => format!("cannot bind {ip}: that address is not on this machine."),
        _ => format!("cannot bind TCP port {port}: {e}"),
    }
}

/// Validated settings, before binding.
#[derive(Debug)]
struct Plan {
    ip: IpAddr,
    http: Vec<u16>,
    https: Vec<u16>,
    root: PathBuf,
    max_upload: u64,
    max_connections: usize,
    auth: Option<Credentials>,
}

fn plan(o: &StartOptions) -> Result<Plan, String> {
    if o.root.trim().is_empty() {
        return Err("choose a folder to serve".into());
    }
    let root = std::fs::canonicalize(o.root.trim())
        .map_err(|_| "the chosen folder does not exist".to_string())?;
    if !root.is_dir() {
        return Err("choose a folder to serve".into());
    }
    let http = core::parse_port_list(&o.http_ports).map_err(|e| format!("HTTP ports: {e}"))?;
    let https = core::parse_port_list(&o.https_ports).map_err(|e| format!("HTTPS ports: {e}"))?;
    if http.is_empty() && https.is_empty() {
        return Err("enter at least one HTTP or HTTPS port".into());
    }
    if let Some(p) = http.iter().find(|p| https.contains(p)) {
        return Err(format!("port {p} is in both the HTTP and HTTPS lists"));
    }
    let ip: IpAddr = if o.bind.trim().is_empty() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        o.bind
            .trim()
            .parse()
            .map_err(|_| format!("not an IP address: {}", o.bind.trim()))?
    };
    let user = o.auth_user.trim();
    let auth = match (user.is_empty(), o.auth_pass.is_empty()) {
        (true, true) => None,
        (false, false) => Some(Credentials::new(user, &o.auth_pass)),
        _ => return Err("Basic auth needs both a user name and a password".into()),
    };
    Ok(Plan {
        ip,
        http,
        https,
        root,
        max_upload: o.max_upload_mb.clamp(1, MAX_UPLOAD_MB) * 1024 * 1024,
        max_connections: o.max_connections.clamp(1, MAX_CONNECTIONS) as usize,
        auth,
    })
}

/// Start the server. Binds every port first, so a permission or in-use
/// error comes back before anything listens; runs until stopped.
#[tauri::command]
pub async fn http_server_start(
    app: AppHandle,
    registry: State<'_, HttpRegistry>,
    server_id: u32,
    options: StartOptions,
    on_event: Channel<HttpEvent>,
) -> Result<(), String> {
    let p = plan(&options)?;

    let tls = if p.https.is_empty() {
        None
    } else {
        let id = if options.cert_mode == "custom" {
            let (c, k, pw) = (
                options.cert_path.clone(),
                options.key_path.clone(),
                options.cert_password.clone(),
            );
            tokio::task::spawn_blocking(move || cert::load_custom(&c, &k, &pw))
                .await
                .map_err(|e| e.to_string())??
        } else {
            let dir = cert_dir(&app)?;
            tokio::task::spawn_blocking(move || auto_identity(&dir))
                .await
                .map_err(|e| e.to_string())??
        };
        Some(cert::server_config(id)?)
    };

    let mut listeners = Vec::new();
    let mut infos = Vec::new();
    for (port, is_tls) in p
        .http
        .iter()
        .map(|p| (*p, false))
        .chain(p.https.iter().map(|p| (*p, true)))
    {
        let l = TcpListener::bind(SocketAddr::new(p.ip, port))
            .await
            .map_err(|e| bind_error(p.ip, port, is_tls, e))?;
        infos.push(ListenerInfo { port, tls: is_tls });
        listeners.push(Listener {
            listener: l,
            tls: is_tls,
        });
    }

    let (tx, rx) = watch::channel(false);
    let reg = registry.inner.clone();
    reg.lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(server_id, tx);

    let _ = on_event.send(HttpEvent::Started {
        bind: p.ip.to_string(),
        listeners: infos,
        root: p.root.display().to_string(),
        upload: options.upload,
        auth: p.auth.is_some(),
    });

    let cfg = Config {
        root: p.root,
        upload: options.upload,
        max_upload: p.max_upload,
        auth: p.auth,
        max_connections: p.max_connections,
        tls,
    };
    let events = on_event.clone();
    server::serve(listeners, cfg, rx, move |ev| {
        let _ = events.send(ev);
    })
    .await;

    reg.lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&server_id);
    let _ = on_event.send(HttpEvent::Stopped);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(root: &str) -> StartOptions {
        StartOptions {
            bind: String::new(),
            http_ports: "8080".into(),
            https_ports: "8443".into(),
            root: root.into(),
            upload: false,
            max_upload_mb: 0,
            auth_user: String::new(),
            auth_pass: String::new(),
            max_connections: 0,
            cert_mode: "auto".into(),
            cert_path: String::new(),
            key_path: String::new(),
            cert_password: String::new(),
        }
    }

    #[test]
    fn plans_validate_inputs() {
        let tmp = std::env::temp_dir();
        let root = tmp.to_string_lossy().into_owned();
        let p = plan(&opts(&root)).unwrap();
        assert_eq!(p.ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(p.max_upload, 1024 * 1024, "clamped to at least 1 MB");
        assert_eq!(p.max_connections, 1);
        assert!(p.auth.is_none());

        assert!(plan(&opts("")).is_err());
        let mut o = opts(&root);
        o.http_ports = String::new();
        o.https_ports = " ".into();
        assert!(plan(&o).unwrap_err().contains("at least one"));
        let mut o = opts(&root);
        o.https_ports = "8080".into();
        assert!(plan(&o).unwrap_err().contains("both"));
        let mut o = opts(&root);
        o.bind = "lab-host".into();
        assert!(plan(&o).is_err());
        let mut o = opts(&root);
        o.auth_user = "ops".into();
        assert!(plan(&o).unwrap_err().contains("password"));
        o.auth_pass = "pw".into();
        assert!(plan(&o).unwrap().auth.is_some());
    }

    #[test]
    fn bind_errors_explain_low_ports() {
        let e = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let msg = bind_error(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443, true, e);
        assert!(
            msg.contains("permission denied") && msg.contains("8443"),
            "{msg}"
        );
    }
}
