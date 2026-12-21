//! Gathers the facts for a health report: the network configuration (from
//! Network Snapshot), the Wi-Fi link, gateway ping, DNS lookups, target
//! probes, the clock, proxy settings and, when asked, the public IP, ISP and
//! captive portal. Every step has a timeout and none needs admin rights.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::core::{
    self, CaptiveFacts, ClockFacts, Facts, HealthRequest, Lookup, MAX_FIELD, MAX_TARGETS, Probe,
    ProxyFacts, WifiFacts,
};
use crate::tools::conn_monitor::probes::{self, Kind, Target};
use crate::tools::http_client::client::{self as http, HttpRequest};
use crate::tools::net_snapshot::collect::{run as run_cmd, take};

/// Public IP service (Cloudflare's trace page, plain text, no account).
pub const PUBLIC_IP_URL: &str = "https://1.1.1.1/cdn-cgi/trace";
/// Captive portal probe: answers a fixed "Success" page when nothing intercepts.
pub const CAPTIVE_URL: &str = "http://captive.apple.com/hotspot-detect.html";

const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const WIFI_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_DNS_SERVERS: usize = 6;

/// Set by `health_cancel`; checked between steps.
pub static CANCEL: AtomicBool = AtomicBool::new(false);

fn cancelled() -> bool {
    CANCEL.load(Ordering::Relaxed)
}

fn clip(s: &str) -> String {
    s.trim().chars().take(MAX_FIELD).collect()
}

/// OS version and uptime, from the OS's own commands.
async fn os_info() -> (String, Option<u64>) {
    #[cfg(target_os = "macos")]
    {
        let ver = run_cmd("sw_vers", &["-productVersion"])
            .await
            .unwrap_or_default();
        let boot = run_cmd("sysctl", &["-n", "kern.boottime"])
            .await
            .unwrap_or_default();
        // "{ sec = 1797700000, usec = 0 } Sun Dec 20 ..."
        let up = boot
            .split("sec =")
            .nth(1)
            .and_then(|s| s.split(',').next())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .and_then(|b| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .map(|n| n.as_secs().saturating_sub(b))
            });
        (ver.trim().to_string(), up)
    }
    #[cfg(target_os = "linux")]
    {
        let rel = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        let ver = rel
            .lines()
            .find_map(|l| l.strip_prefix("PRETTY_NAME="))
            .map(|v| v.trim_matches('"').to_string())
            .unwrap_or_default();
        let up = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
            })
            .map(|v| v as u64);
        (ver, up)
    }
    #[cfg(windows)]
    {
        let out = run_cmd(
            "powershell",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Environment]::OSVersion.VersionString; [Environment]::TickCount64",
            ],
        )
        .await
        .unwrap_or_default();
        let mut lines = out.lines().map(str::trim).filter(|l| !l.is_empty());
        let ver = lines
            .next()
            .unwrap_or("")
            .replace("Microsoft Windows NT ", "");
        let up = lines
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|ms| ms / 1000);
        (ver, up)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        (String::new(), None)
    }
}

/// Proxy settings for this user (and WinHTTP on Windows).
async fn proxy() -> ProxyFacts {
    let env = core::proxy_env(std::env::vars());
    #[cfg(target_os = "macos")]
    let mut p = match run_cmd("scutil", &["--proxy"]).await {
        Ok(t) => core::parse_scutil(&t),
        Err(e) => ProxyFacts {
            error: Some(format!("Could not read proxy settings: {e}")),
            ..Default::default()
        },
    };
    #[cfg(windows)]
    let mut p = {
        let mut p = match run_cmd(
            "reg",
            &[
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            ],
        )
        .await
        {
            Ok(t) => core::parse_reg_internet_settings(&t),
            Err(e) => ProxyFacts {
                error: Some(format!("Could not read proxy settings: {e}")),
                ..Default::default()
            },
        };
        if let Ok(t) = run_cmd("netsh", &["winhttp", "show", "proxy"]).await {
            p.winhttp = core::parse_winhttp(&t);
        }
        p
    };
    #[cfg(target_os = "linux")]
    let mut p = {
        let g = |k: &'static str| async move {
            run_cmd("gsettings", &["get", "org.gnome.system.proxy", k])
                .await
                .unwrap_or_default()
        };
        let mode = g("mode").await;
        if mode.trim().is_empty() {
            ProxyFacts::default()
        } else {
            let pac = g("autoconfig-url").await;
            let host = run_cmd("gsettings", &["get", "org.gnome.system.proxy.http", "host"])
                .await
                .unwrap_or_default();
            let port = run_cmd("gsettings", &["get", "org.gnome.system.proxy.http", "port"])
                .await
                .unwrap_or_default();
            core::parse_gsettings(&mode, &pac, &host, &port)
        }
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    let mut p = ProxyFacts::default();
    p.env = env;
    p
}

fn wifi_blocking() -> Result<WifiFacts, String> {
    let scan = crate::tools::wifi_scan::commands::run()?;
    let link = scan.link.ok_or_else(|| {
        scan.warning
            .clone()
            .unwrap_or_else(|| "Not connected to Wi-Fi.".into())
    })?;
    let connected = scan.networks.iter().find(|b| b.connected);
    Ok(WifiFacts {
        interface: scan.interface.unwrap_or_default(),
        ssid: link.ssid.or_else(|| connected.map(|b| b.ssid.clone())),
        bssid: link.bssid.or_else(|| connected.map(|b| b.bssid.clone())),
        rssi_dbm: link.rssi_dbm,
        noise_dbm: link.noise_dbm,
        tx_rate_mbps: link.tx_rate_mbps,
        channel: link.channel,
        band: link.band.map(str::to_string),
        width_mhz: link.width_mhz,
        security: connected
            .map(|b| b.security.clone())
            .filter(|s| !s.is_empty()),
        generation: connected.and_then(|b| b.generation.map(str::to_string)),
    })
}

async fn blocking_probe(t: Target, ident: u16) -> Probe {
    let label = t.address.clone();
    match tokio::task::spawn_blocking(move || probes::run(&t, 1, PROBE_TIMEOUT, ident)).await {
        Ok(s) => Probe {
            target: label,
            ok: s.ok,
            ms: s.ms,
            status: s.status,
            detail: s.detail,
        },
        Err(e) => Probe {
            target: label,
            status: "failed".into(),
            detail: e.to_string(),
            ..Default::default()
        },
    }
}

/// Ping the gateway three times; keep the best answer.
async fn ping_gateway(gw: &str) -> Probe {
    let mut best: Option<Probe> = None;
    let ident = (std::process::id() & 0xffff) as u16;
    for i in 0..3u16 {
        let t = Target {
            id: i as u32,
            kind: Kind::Icmp,
            address: gw.to_string(),
            port: 0,
        };
        let p = blocking_probe(t, ident.wrapping_add(i)).await;
        let better = match (&best, p.ms) {
            (None, _) => true,
            (Some(b), Some(v)) => !b.ok || b.ms.is_none_or(|bm| v < bm),
            (Some(_), None) => false,
        };
        if better && (p.ok || best.is_none()) {
            best = Some(p);
        }
    }
    best.unwrap_or_default()
}

/// A target string as a probe: URLs get an HTTP check, `host:port` a TCP connect, a host TCP 443.
fn target_of(s: &str, id: u32) -> Option<Target> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with("http://") || s.starts_with("https://") {
        return Some(Target {
            id,
            kind: Kind::Http,
            address: s.to_string(),
            port: 0,
        });
    }
    // [v6]:port, host:port, or a bare host.
    if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        return Some(Target {
            id,
            kind: Kind::Tcp,
            address: h.to_string(),
            port: p.parse().ok()?,
        });
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some(Target {
            id,
            kind: Kind::Tcp,
            address: h.to_string(),
            port: p.parse().ok()?,
        }),
        _ => Some(Target {
            id,
            kind: Kind::Tcp,
            address: s.to_string(),
            port: 443,
        }),
    }
}

async fn system_lookup(name: &str) -> Lookup {
    let start = Instant::now();
    let res = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host(format!("{name}:0"))).await;
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    let mut l = Lookup {
        server: "system resolver".into(),
        name: name.into(),
        ..Default::default()
    };
    match res {
        Ok(Ok(addrs)) => {
            let mut ips: Vec<String> = addrs.map(|a| a.ip().to_string()).collect();
            ips.dedup();
            l.ok = !ips.is_empty();
            l.ms = Some((ms * 10.0).round() / 10.0);
            l.answer = ips.into_iter().take(4).collect::<Vec<_>>().join(", ");
            if !l.ok {
                l.error = "No addresses returned.".into();
            }
        }
        Ok(Err(e)) => l.error = format!("Does not resolve: {e}"),
        Err(_) => l.error = format!("No answer in {} s.", DNS_TIMEOUT.as_secs()),
    }
    l
}

async fn server_lookup(server: &str, name: &str) -> Lookup {
    use crate::tools::dig::core as dig;
    let mut l = Lookup {
        server: server.into(),
        name: name.into(),
        ..Default::default()
    };
    let ip: IpAddr = match server.split('%').next().unwrap_or(server).parse() {
        Ok(ip) => ip,
        Err(_) => {
            l.error = "Not an IP address.".into();
            return l;
        }
    };
    let rtype = match dig::parse_record_type("A") {
        Ok(t) => t,
        Err(e) => {
            l.error = e.to_string();
            return l;
        }
    };
    let qname = match dig::query_name(name, rtype) {
        Ok(n) => n,
        Err(e) => {
            l.error = e.to_string();
            return l;
        }
    };
    let start = Instant::now();
    match tokio::time::timeout(
        DNS_TIMEOUT,
        crate::tools::dig::commands::run_query(SocketAddr::new(ip, 53), qname, rtype),
    )
    .await
    {
        Ok(Ok((resp, _))) => {
            l.ms = Some(((start.elapsed().as_secs_f64() * 1000.0) * 10.0).round() / 10.0);
            let rcode = dig::rcode_str(resp.metadata.response_code);
            let answers: Vec<String> = resp
                .answers
                .iter()
                .map(|r| dig::to_record(r).data)
                .take(4)
                .collect();
            l.ok = rcode == "NOERROR" && !answers.is_empty();
            l.answer = answers.join(", ");
            if !l.ok {
                l.error = if rcode == "NOERROR" {
                    "No A records in the answer.".into()
                } else {
                    format!("Answered {rcode}.")
                };
            }
        }
        Ok(Err(e)) => l.error = e,
        Err(_) => l.error = format!("No answer in {} s.", DNS_TIMEOUT.as_secs()),
    }
    l
}

async fn clock(server: &str) -> ClockFacts {
    let mut k = ClockFacts {
        server: server.into(),
        ..Default::default()
    };
    let host = server.trim();
    let addr =
        match tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host(format!("{host}:123")))
            .await
        {
            Ok(Ok(mut a)) => match a.find(|x| x.is_ipv4()) {
                Some(a) => a,
                None => {
                    k.error = "No IPv4 address for the NTP server.".into();
                    return k;
                }
            },
            _ => {
                k.error = "The NTP server name does not resolve.".into();
                return k;
            }
        };
    match crate::tools::ntp_check::commands::query(addr, Duration::from_secs(3)).await {
        Ok((_, offset_ns, _)) => k.offset_ms = Some((offset_ns as f64 / 1e6 * 10.0).round() / 10.0),
        Err(e) => k.error = e,
    }
    k
}

fn http_get(url: &str, follow: bool) -> Result<http::HttpResult, String> {
    let req = HttpRequest {
        url: url.into(),
        method: "GET".into(),
        headers: Vec::new(),
        body: String::new(),
        connect_ip: String::new(),
        follow_redirects: follow,
        max_redirects: 3,
        insecure: false,
        timeout_secs: 8,
    };
    http::run(&req)
}

/// Public IP from Cloudflare's trace page, and its ISP from routing data.
async fn public_ip() -> Result<(String, Option<String>), String> {
    let res = tokio::task::spawn_blocking(|| http_get(PUBLIC_IP_URL, false))
        .await
        .map_err(|e| e.to_string())??;
    if let Some(e) = res.error {
        return Err(e);
    }
    let body = res
        .hops
        .last()
        .and_then(|h| h.body_text.clone())
        .unwrap_or_default();
    let ip = body
        .lines()
        .find_map(|l| l.strip_prefix("ip="))
        .map(|s| s.trim().to_string())
        .filter(|s| s.parse::<IpAddr>().is_ok())
        .ok_or("The public IP service did not return an address.")?;
    let addr: IpAddr = ip.parse().map_err(|_| "bad address")?;
    let isp = match tokio::time::timeout(
        Duration::from_secs(10),
        tokio::task::spawn_blocking(move || crate::tools::whois::commands::origin_name(addr)),
    )
    .await
    {
        Ok(Ok(Ok((asn, name)))) if !name.is_empty() => Some(format!("{name} (AS{asn})")),
        Ok(Ok(Ok((asn, _)))) => Some(format!("AS{asn}")),
        _ => None,
    };
    Ok((ip, isp))
}

async fn captive() -> CaptiveFacts {
    let res = tokio::task::spawn_blocking(|| http_get(CAPTIVE_URL, false)).await;
    let mut c = CaptiveFacts {
        url: CAPTIVE_URL.into(),
        ..Default::default()
    };
    match res {
        Ok(Ok(r)) => match (r.error, r.hops.first()) {
            (Some(e), _) => {
                c.clear = true;
                c.detail = format!("The check did not complete ({e}); no portal seen.");
            }
            (None, Some(h)) => {
                let body = h.body_text.clone().unwrap_or_default();
                if h.status == 200 && body.contains("Success") {
                    c.clear = true;
                    c.detail = "The expected page came back untouched.".into();
                } else {
                    let loc = h
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                        .map(|(_, v)| format!(" to {}", clip(v)))
                        .unwrap_or_default();
                    c.detail = format!("Got HTTP {}{loc} instead of the expected page.", h.status);
                }
            }
            (None, None) => c.detail = "No response.".into(),
        },
        Ok(Err(e)) => {
            c.clear = true;
            c.detail = format!("The check did not complete ({e}); no portal seen.");
        }
        Err(e) => c.detail = e.to_string(),
    }
    c
}

/// 5 s each way to Cloudflare, 4 streams, at most 250 MB.
fn quick_speed() -> Result<crate::tools::speed_test::core::SpeedResult, String> {
    use crate::tools::speed_test::{core::RunRequest, net, servers};
    let cf = servers::builtin()
        .into_iter()
        .find(|s| s.id == "cloudflare")
        .ok_or("no Cloudflare server")?;
    let req = RunRequest {
        servers: vec![cf],
        seconds: 5,
        streams: 4,
        cap_mb: 250,
        ..Default::default()
    };
    net::run(&req, &CANCEL, &|_| {})
}

/// Progress callback: (step label, steps done, total steps).
pub type OnStep<'a> = dyn Fn(&str, usize, usize) + Send + Sync + 'a;

/// Gather everything. Stops early (with what it has) when cancelled.
pub async fn gather(req: &HealthRequest, on_step: &OnStep<'_>) -> Facts {
    let total = if req.speed { 9 } else { 8 };
    let mut f = Facts::default();

    on_step("Reading network configuration", 0, total);
    let snap = take().await;
    f.host = snap.host;
    f.os = snap.os;
    f.interfaces = snap.interfaces;
    f.routes = snap.routes;
    f.dns = snap.dns;
    f.neighbors = snap.neighbors;
    for s in snap.sources.iter().filter(|s| !s.ok) {
        f.problems.push(format!("{}: {}", s.section, clip(&s.note)));
    }
    let (ver, up) = os_info().await;
    f.os_version = ver;
    f.uptime_secs = up;
    if cancelled() {
        return f;
    }

    on_step("Reading proxy settings", 1, total);
    f.proxy = proxy().await;

    if req.wifi {
        on_step("Reading the Wi-Fi link", 2, total);
        match tokio::time::timeout(WIFI_TIMEOUT, tokio::task::spawn_blocking(wifi_blocking)).await {
            Ok(Ok(Ok(w))) => f.wifi = Some(w),
            Ok(Ok(Err(e))) => f.wifi_note = clip(&e),
            Ok(Err(e)) => f.wifi_note = clip(&e.to_string()),
            Err(_) => f.wifi_note = "The Wi-Fi scan did not finish in time.".into(),
        }
    }
    if cancelled() {
        return f;
    }

    on_step("Pinging the gateway", 3, total);
    if let Some((gw, _)) = core::default_gateways(&f.routes).first() {
        f.gateway = Some(ping_gateway(gw).await);
    }
    if cancelled() {
        return f;
    }

    on_step("Testing DNS", 4, total);
    let external = if req.external_name.trim().is_empty() {
        "example.com".to_string()
    } else {
        clip(&req.external_name)
    };
    let mut lookups = vec![system_lookup(&external).await];
    if !req.internal_name.trim().is_empty() {
        lookups.push(system_lookup(&clip(&req.internal_name)).await);
    }
    let servers: Vec<String> = core::dns_servers(&f.dns)
        .into_iter()
        .take(MAX_DNS_SERVERS)
        .collect();
    let mut set = tokio::task::JoinSet::new();
    for (i, s) in servers.iter().enumerate() {
        let (s, n) = (s.clone(), external.clone());
        set.spawn(async move { (i, server_lookup(&s, &n).await) });
    }
    let mut per: Vec<(usize, Lookup)> = set.join_all().await;
    per.sort_by_key(|(i, _)| *i);
    lookups.extend(per.into_iter().map(|(_, l)| l));
    f.lookups = lookups;
    if cancelled() {
        return f;
    }

    on_step("Checking targets", 5, total);
    let targets: Vec<Target> = req
        .targets
        .iter()
        .take(MAX_TARGETS)
        .enumerate()
        .filter_map(|(i, t)| target_of(&clip(t), i as u32))
        .collect();
    let mut set = tokio::task::JoinSet::new();
    for (i, t) in targets.into_iter().enumerate() {
        let shown = if t.kind == Kind::Tcp {
            format!("{}:{}", t.address, t.port)
        } else {
            t.address.clone()
        };
        set.spawn(async move {
            let mut p = blocking_probe(t, 0).await;
            p.target = shown;
            (i, p)
        });
    }
    let mut probed: Vec<(usize, Probe)> = set.join_all().await;
    probed.sort_by_key(|(i, _)| *i);
    f.targets = probed.into_iter().map(|(_, p)| p).collect();
    if cancelled() {
        return f;
    }

    if !req.ntp_server.trim().is_empty() {
        on_step("Checking the clock", 6, total);
        f.clock = Some(clock(&clip(&req.ntp_server)).await);
    }

    if req.internet && !cancelled() {
        on_step("Checking public IP and captive portal", 7, total);
        let (ip, cp) = tokio::join!(public_ip(), captive());
        match ip {
            Ok((ip, isp)) => {
                f.public_ip = Some(ip);
                f.isp = isp;
            }
            Err(e) => f.internet_error = clip(&e),
        }
        f.captive = Some(cp);
    }
    if req.speed && !cancelled() {
        on_step("Running a quick speed test", 8, total);
        match tokio::task::spawn_blocking(quick_speed).await {
            Ok(Ok(r)) if !r.cancelled => f.speed = Some(super::core::SpeedFacts::from_result(&r)),
            Ok(Ok(_)) => {}
            Ok(Err(e)) => f.speed_error = clip(&e),
            Err(e) => f.speed_error = clip(&e.to_string()),
        }
    }
    on_step("Done", total, total);
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_parse() {
        let t = target_of("https://www.example.com", 1).unwrap();
        assert_eq!(
            (t.kind, t.address.as_str()),
            (Kind::Http, "https://www.example.com")
        );
        let t = target_of("192.0.2.10:3389", 2).unwrap();
        assert_eq!(
            (t.kind, t.address.as_str(), t.port),
            (Kind::Tcp, "192.0.2.10", 3389)
        );
        let t = target_of("intranet.example.com", 3).unwrap();
        assert_eq!((t.address.as_str(), t.port), ("intranet.example.com", 443));
        let t = target_of("[2001:db8::1]:22", 4).unwrap();
        assert_eq!((t.address.as_str(), t.port), ("2001:db8::1", 22));
        let t = target_of("2001:db8::1", 5).unwrap();
        assert_eq!((t.address.as_str(), t.port), ("2001:db8::1", 443));
        assert!(target_of("  ", 6).is_none());
        assert!(target_of("host:notaport", 7).is_none());
    }
}

#[cfg(test)]
mod live {
    use super::*;

    /// Runs every check on this computer. `cargo test -- --ignored health_live --nocapture`
    #[tokio::test]
    #[ignore = "touches the network"]
    async fn health_live() {
        let req = HealthRequest {
            targets: vec!["https://www.example.com".into(), "example.com:80".into()],
            external_name: "example.com".into(),
            ntp_server: "pool.ntp.org".into(),
            wifi: true,
            internet: true,
            ..Default::default()
        };
        let f = gather(&req, &|s, d, t| eprintln!("[{d}/{t}] {s}")).await;
        for c in core::evaluate(&f) {
            eprintln!(
                "{:?} {} / {}: {} | {}",
                c.status, c.section, c.title, c.value, c.detail
            );
        }
    }
}
