//! Client health report: the facts gathered from this computer, the rules
//! that turn them into pass, warn and fail checks, the proxy setting parsers
//! for each OS, and a short plain-text summary for a ticket. No I/O here.

use std::fmt::Write as _;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::tools::net_snapshot::model::{DnsScope, Interface, Neighbor, Route};

/// Most reachability targets per run.
pub const MAX_TARGETS: usize = 20;
/// Longest target, name or server string.
pub const MAX_FIELD: usize = 300;

/// What the user asked to check.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct HealthRequest {
    /// URLs (HTTP check), `host:port` (TCP) or a host (TCP 443).
    pub targets: Vec<String>,
    /// A name that should resolve inside the company network.
    pub internal_name: String,
    /// A public name every resolver should answer.
    pub external_name: String,
    /// NTP server for the clock check; empty skips it.
    pub ntp_server: String,
    /// Read the current Wi-Fi link.
    pub wifi: bool,
    /// Public IP, ISP and captive portal checks (outside services).
    pub internet: bool,
    /// A quick speed test against Cloudflare (uses data, takes about 20 s).
    pub speed: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Fail,
    Warn,
    Pass,
    Info,
    Skip,
}

/// One line of the report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Check {
    pub section: String,
    pub title: String,
    pub status: Status,
    /// The measured value, short ("12 ms", "-58 dBm").
    pub value: String,
    /// What it means or what to do.
    pub detail: String,
}

/// The current Wi-Fi link.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct WifiFacts {
    pub interface: String,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub tx_rate_mbps: Option<f64>,
    pub channel: Option<u32>,
    pub band: Option<String>,
    pub width_mhz: Option<u32>,
    pub security: Option<String>,
    pub generation: Option<String>,
}

/// One timed probe (ping, TCP, HTTP).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Probe {
    pub target: String,
    pub ok: bool,
    pub ms: Option<f64>,
    pub status: String,
    pub detail: String,
}

/// One DNS lookup.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Lookup {
    /// Server asked, or "system resolver".
    pub server: String,
    pub name: String,
    pub ok: bool,
    pub ms: Option<f64>,
    pub answer: String,
    pub error: String,
}

/// Proxy settings found on this computer. Passwords in proxy URLs are removed.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxyFacts {
    pub http: Option<String>,
    pub https: Option<String>,
    pub socks: Option<String>,
    /// PAC (auto-config) URL.
    pub pac: Option<String>,
    pub auto_detect: bool,
    pub bypass: Vec<String>,
    /// Proxy environment variables (name, value).
    pub env: Vec<(String, String)>,
    /// Windows WinHTTP (services) proxy, when set.
    pub winhttp: Option<String>,
    pub error: Option<String>,
}

impl ProxyFacts {
    pub fn any(&self) -> bool {
        self.http.is_some()
            || self.https.is_some()
            || self.socks.is_some()
            || self.pac.is_some()
            || self.auto_detect
            || !self.env.is_empty()
            || self.winhttp.is_some()
    }
}

/// The clock check.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct ClockFacts {
    pub server: String,
    pub offset_ms: Option<f64>,
    pub error: String,
}

/// The captive portal check.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct CaptiveFacts {
    pub url: String,
    /// True when the answer was the expected one (no portal).
    pub clear: bool,
    pub detail: String,
}

/// Quick speed test result.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SpeedFacts {
    pub server: String,
    pub down_mbps: f64,
    pub up_mbps: Option<f64>,
    pub idle_ms: f64,
    pub jitter_ms: f64,
    /// Worst median latency while loaded.
    pub loaded_ms: Option<f64>,
    /// Bufferbloat grade (A+ to F).
    pub grade: String,
    pub data_mb: f64,
}

impl SpeedFacts {
    /// Summarize a speed test result.
    pub fn from_result(r: &crate::tools::speed_test::core::SpeedResult) -> SpeedFacts {
        use crate::tools::speed_test::core as st;
        let loaded = [&r.download, &r.upload]
            .iter()
            .filter_map(|t| t.as_ref()?.loaded.as_ref())
            .filter(|l| l.samples > 0)
            .map(|l| l.median_ms)
            .fold(None, |a: Option<f64>, m| Some(a.map_or(m, |a| a.max(m))));
        SpeedFacts {
            server: r.server.name.clone(),
            down_mbps: r.download.as_ref().map(|d| d.mbps).unwrap_or(0.0),
            up_mbps: r.upload.as_ref().map(|u| u.mbps),
            idle_ms: r.idle.median_ms,
            jitter_ms: r.idle.jitter_ms,
            loaded_ms: loaded,
            grade: st::result_grade(r).unwrap_or("").to_string(),
            data_mb: r.data_bytes as f64 / 1_000_000.0,
        }
    }
}

/// Everything gathered in one run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Facts {
    pub host: String,
    pub os: String,
    pub os_version: String,
    pub uptime_secs: Option<u64>,
    pub interfaces: Vec<Interface>,
    pub routes: Vec<Route>,
    pub dns: Vec<DnsScope>,
    pub neighbors: Vec<Neighbor>,
    pub wifi: Option<WifiFacts>,
    pub wifi_note: String,
    pub gateway: Option<Probe>,
    pub lookups: Vec<Lookup>,
    pub targets: Vec<Probe>,
    pub clock: Option<ClockFacts>,
    pub proxy: ProxyFacts,
    pub public_ip: Option<String>,
    pub isp: Option<String>,
    pub internet_error: String,
    pub captive: Option<CaptiveFacts>,
    pub speed: Option<SpeedFacts>,
    pub speed_error: String,
    /// Sections that could not be read, with the reason.
    pub problems: Vec<String>,
}

/// The finished report.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub facts: Facts,
    pub checks: Vec<Check>,
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    /// Unix time in milliseconds.
    pub started_ms: u64,
    pub took_ms: u64,
}

fn check(
    section: &str,
    title: &str,
    status: Status,
    value: impl Into<String>,
    detail: impl Into<String>,
) -> Check {
    Check {
        section: section.into(),
        title: title.into(),
        status,
        value: value.into(),
        detail: detail.into(),
    }
}

fn ms(v: f64) -> String {
    if v < 10.0 {
        format!("{v:.1} ms")
    } else {
        format!("{v:.0} ms")
    }
}

/// Address part of a CIDR string.
fn addr_of(cidr: &str) -> Option<IpAddr> {
    cidr.split('/')
        .next()
        .and_then(|a| a.split('%').next())
        .and_then(|a| a.parse().ok())
}

fn is_link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => (a.segments()[0] & 0xffc0) == 0xfe80,
    }
}

/// Interfaces that are up and have a usable (not loopback, not link-local) address.
pub fn active_interfaces(ifs: &[Interface]) -> Vec<&Interface> {
    ifs.iter()
        .filter(|i| i.up != Some(false))
        .filter(|i| {
            i.addrs
                .iter()
                .filter_map(|a| addr_of(a))
                .any(|ip| !ip.is_loopback() && !is_link_local(&ip))
        })
        .collect()
}

/// Interfaces whose only IPv4 address is 169.254.x.x (DHCP gave up).
pub fn apipa_interfaces(ifs: &[Interface]) -> Vec<String> {
    ifs.iter()
        .filter(|i| i.up != Some(false))
        .filter(|i| {
            let v4: Vec<IpAddr> = i
                .addrs
                .iter()
                .filter_map(|a| addr_of(a))
                .filter(|ip| ip.is_ipv4())
                .collect();
            !v4.is_empty() && v4.iter().all(is_link_local)
        })
        .map(|i| i.name.clone())
        .collect()
}

/// IPv4 default gateways as (gateway, interface), lowest metric first.
pub fn default_gateways(routes: &[Route]) -> Vec<(String, String)> {
    let mut d: Vec<&Route> = routes
        .iter()
        .filter(|r| {
            r.family == "IPv4"
                && (r.dest == "default" || r.dest == "0.0.0.0/0")
                && !r.gateway.is_empty()
        })
        .filter(|r| r.gateway.parse::<std::net::Ipv4Addr>().is_ok())
        .collect();
    d.sort_by_key(|r| r.metric.unwrap_or(u32::MAX));
    let mut out: Vec<(String, String)> = Vec::new();
    for r in d {
        if !out.iter().any(|(g, _)| g == &r.gateway) {
            out.push((r.gateway.clone(), r.iface.clone()));
        }
    }
    out
}

/// Interfaces that look like VPN tunnels and carry an address.
pub fn vpn_interfaces(ifs: &[Interface]) -> Vec<String> {
    const HINTS: &[&str] = &[
        "utun",
        "tun",
        "tap",
        "ppp",
        "wg",
        "ipsec",
        "gpd",
        "vpn",
        "fortissl",
        "forti",
        "cscotun",
        "wintun",
        "zt",
        "tailscale",
        "nordlynx",
        "pangp",
    ];
    ifs.iter()
        .filter(|i| {
            let n = i.name.to_ascii_lowercase();
            HINTS
                .iter()
                .any(|h| n.starts_with(h) || n.contains(&format!(" {h}")) || n.contains("vpn"))
        })
        .filter(|i| {
            i.addrs
                .iter()
                .filter_map(|a| addr_of(a))
                .any(|ip| !is_link_local(&ip) && !ip.is_loopback())
        })
        .map(|i| i.name.clone())
        .collect()
}

/// Unique DNS servers in the order the OS lists them.
pub fn dns_servers(scopes: &[DnsScope]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in scopes {
        for srv in &s.servers {
            let srv = srv.trim().to_string();
            if !srv.is_empty() && !out.contains(&srv) {
                out.push(srv);
            }
        }
    }
    out
}

/// Remove a password (and user) from a proxy URL such as http://u:p@host:8080.
pub fn strip_userinfo(s: &str) -> String {
    let s = s.trim();
    let (scheme, rest) = match s.find("://") {
        Some(i) => (&s[..i + 3], &s[i + 3..]),
        None => ("", s),
    };
    let host_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..host_end].rfind('@') {
        Some(at) => format!("{scheme}***@{}", &rest[at + 1..]),
        None => s.to_string(),
    }
}

/// Proxy variables from an environment.
pub fn proxy_env(vars: impl Iterator<Item = (String, String)>) -> Vec<(String, String)> {
    let names = [
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "ftp_proxy",
        "no_proxy",
    ];
    let mut out: Vec<(String, String)> = vars
        .filter(|(k, v)| names.contains(&k.to_ascii_lowercase().as_str()) && !v.trim().is_empty())
        .map(|(k, v)| (k, strip_userinfo(&v)))
        .collect();
    out.sort();
    out
}

fn host_port(host: &str, port: &str) -> Option<String> {
    let h = host.trim();
    if h.is_empty() {
        return None;
    }
    let p = port.trim();
    Some(if p.is_empty() || p == "0" {
        h.to_string()
    } else {
        format!("{h}:{p}")
    })
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
/// Parse `scutil --proxy` (macOS).
pub fn parse_scutil(text: &str) -> ProxyFacts {
    let mut kv: Vec<(String, String)> = Vec::new();
    let mut bypass = Vec::new();
    let mut in_exceptions = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("ExceptionsList") {
            in_exceptions = true;
            continue;
        }
        if in_exceptions {
            if t.starts_with('}') {
                in_exceptions = false;
            } else if let Some((_, v)) = t.split_once(" : ") {
                bypass.push(v.trim().to_string());
            }
            continue;
        }
        if let Some((k, v)) = t.split_once(" : ") {
            kv.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let get = |k: &str| {
        kv.iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    let on = |k: &str| get(k) == "1";
    ProxyFacts {
        http: if on("HTTPEnable") {
            host_port(get("HTTPProxy"), get("HTTPPort"))
        } else {
            None
        },
        https: if on("HTTPSEnable") {
            host_port(get("HTTPSProxy"), get("HTTPSPort"))
        } else {
            None
        },
        socks: if on("SOCKSEnable") {
            host_port(get("SOCKSProxy"), get("SOCKSPort"))
        } else {
            None
        },
        pac: if on("ProxyAutoConfigEnable") {
            Some(get("ProxyAutoConfigURLString").to_string()).filter(|s| !s.is_empty())
        } else {
            None
        },
        auto_detect: on("ProxyAutoDiscoveryEnable"),
        bypass,
        ..Default::default()
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
/// Parse `reg query "HKCU\...\Internet Settings"` (Windows, per user).
pub fn parse_reg_internet_settings(text: &str) -> ProxyFacts {
    let mut p = ProxyFacts::default();
    let mut enabled = false;
    let mut server = String::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 || !parts[1].starts_with("REG_") {
            continue;
        }
        let value = parts[2..].join(" ");
        match parts[0] {
            "ProxyEnable" => enabled = value.trim() == "0x1",
            "ProxyServer" => server = value,
            "AutoConfigURL" => p.pac = Some(value).filter(|v| !v.is_empty()),
            "ProxyOverride" => {
                p.bypass = value
                    .split(';')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
            _ => {}
        }
    }
    if enabled && !server.is_empty() {
        // "proxy:8080" for all, or "http=a:1;https=b:2;socks=c:3".
        if server.contains('=') {
            for part in server.split(';') {
                if let Some((k, v)) = part.split_once('=') {
                    let v = Some(strip_userinfo(v));
                    match k.trim().to_ascii_lowercase().as_str() {
                        "http" => p.http = v,
                        "https" => p.https = v,
                        "socks" => p.socks = v,
                        _ => {}
                    }
                }
            }
        } else {
            let v = strip_userinfo(&server);
            p.http = Some(v.clone());
            p.https = Some(v);
        }
    }
    p
}

#[cfg_attr(not(windows), allow(dead_code))]
/// Parse `netsh winhttp show proxy` (Windows, services). None means direct.
pub fn parse_winhttp(text: &str) -> Option<String> {
    if text.to_ascii_lowercase().contains("direct access") {
        return None;
    }
    text.lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.trim().eq_ignore_ascii_case("Proxy Server(s)"))
        })
        .map(|(_, v)| strip_userinfo(v.trim()))
        .filter(|v| !v.is_empty())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Build proxy facts from the GNOME `gsettings get` values the caller read.
pub fn parse_gsettings(mode: &str, pac: &str, http_host: &str, http_port: &str) -> ProxyFacts {
    let unq = |s: &str| s.trim().trim_matches('\'').to_string();
    let mut p = ProxyFacts::default();
    match unq(mode).as_str() {
        "manual" => {
            p.http = host_port(&unq(http_host), http_port.trim());
            p.https = p.http.clone();
        }
        "auto" => {
            let u = unq(pac);
            if u.is_empty() {
                p.auto_detect = true;
            } else {
                p.pac = Some(u);
            }
        }
        _ => {}
    }
    p
}

fn uptime_text(secs: u64) -> String {
    let d = secs / 86_400;
    let h = (secs % 86_400) / 3600;
    let m = (secs % 3600) / 60;
    if d > 0 {
        format!("{d} d {h} h")
    } else if h > 0 {
        format!("{h} h {m} min")
    } else {
        format!("{m} min")
    }
}

/// Turn facts into checks.
pub fn evaluate(f: &Facts) -> Vec<Check> {
    let mut c = Vec::new();

    // This computer.
    let os = if f.os_version.is_empty() {
        f.os.clone()
    } else {
        format!("{} {}", f.os, f.os_version)
    };
    c.push(check("Computer", "Host", Status::Info, f.host.clone(), os));
    if let Some(u) = f.uptime_secs {
        let (st, d) = if u > 30 * 86_400 {
            (
                Status::Warn,
                "Up for over 30 days; updates and driver fixes may be waiting for a restart.",
            )
        } else {
            (Status::Info, "")
        };
        c.push(check("Computer", "Uptime", st, uptime_text(u), d));
    }

    // Addressing.
    let active = active_interfaces(&f.interfaces);
    let apipa = apipa_interfaces(&f.interfaces);
    if active.is_empty() {
        c.push(check(
            "Network",
            "IP address",
            Status::Fail,
            "none",
            "No interface has a usable IP address. Check the cable or Wi-Fi connection and DHCP.",
        ));
    } else {
        for i in &active {
            let addrs: Vec<&str> = i
                .addrs
                .iter()
                .map(String::as_str)
                .filter(|a| addr_of(a).is_some_and(|ip| !is_link_local(&ip) && !ip.is_loopback()))
                .collect();
            c.push(check(
                "Network",
                &format!("Interface {}", i.name),
                Status::Pass,
                addrs.join(", "),
                i.mac
                    .clone()
                    .map(|m| format!("MAC {m}"))
                    .unwrap_or_default(),
            ));
        }
    }
    for a in &apipa {
        c.push(check(
            "Network",
            &format!("Interface {a}"),
            Status::Fail,
            "169.254.x.x",
            "Self-assigned address: DHCP did not answer on this interface.",
        ));
    }
    let vpn = vpn_interfaces(&f.interfaces);
    c.push(check(
        "Network",
        "VPN",
        Status::Info,
        if vpn.is_empty() {
            "none seen".to_string()
        } else {
            vpn.join(", ")
        },
        if vpn.is_empty() {
            ""
        } else {
            "A tunnel interface with an address is up; traffic may go through the VPN."
        },
    ));

    // Gateway.
    let gws = default_gateways(&f.routes);
    match gws.first() {
        None => c.push(check(
            "Gateway",
            "Default gateway",
            Status::Fail,
            "none",
            "No IPv4 default route. Nothing outside the local subnet is reachable.",
        )),
        Some((gw, iface)) => {
            let arp = f
                .neighbors
                .iter()
                .find(|n| &n.ip == gw && !n.mac.is_empty());
            c.push(check(
                "Gateway",
                "Default gateway",
                Status::Pass,
                gw.clone(),
                format!(
                    "via {iface}{}",
                    arp.map(|n| format!(", MAC {}", n.mac)).unwrap_or_default()
                ),
            ));
            if gws.len() > 1 {
                let others: Vec<&str> = gws[1..].iter().map(|(g, _)| g.as_str()).collect();
                c.push(check(
                    "Gateway",
                    "Other default routes",
                    Status::Info,
                    others.join(", "),
                    "More than one default route; the lowest metric wins.",
                ));
            }
            if let Some(p) = &f.gateway {
                let (st, d) = match (p.ok, p.ms) {
                    (true, Some(v)) if v <= 20.0 => (Status::Pass, String::new()),
                    (true, Some(v)) if v <= 100.0 => (
                        Status::Warn,
                        "Slow for a local gateway (over 20 ms). Check Wi-Fi signal or a busy link."
                            .into(),
                    ),
                    (true, _) => (
                        Status::Fail,
                        "Very slow for a local gateway (over 100 ms).".into(),
                    ),
                    (false, _) if arp.is_some() => (
                        Status::Warn,
                        "No ping reply, but the gateway is in the ARP table. It may block ping."
                            .into(),
                    ),
                    (false, _) => (
                        Status::Fail,
                        format!("No ping reply and no ARP entry. {}", p.detail),
                    ),
                };
                c.push(check(
                    "Gateway",
                    "Gateway ping",
                    st,
                    p.ms.map(ms).unwrap_or_else(|| p.status.clone()),
                    d,
                ));
            }
        }
    }

    // DNS.
    let servers = dns_servers(&f.dns);
    if servers.is_empty() {
        c.push(check(
            "DNS",
            "DNS servers",
            Status::Fail,
            "none",
            "No DNS servers are configured.",
        ));
    } else {
        c.push(check(
            "DNS",
            "DNS servers",
            Status::Info,
            servers.join(", "),
            "",
        ));
    }
    for l in &f.lookups {
        let title = format!("{} via {}", l.name, l.server);
        let (st, d) = match (l.ok, l.ms) {
            (true, Some(v)) if v <= 200.0 => (Status::Pass, l.answer.clone()),
            (true, _) => (
                Status::Warn,
                format!("Slow answer (over 200 ms). {}", l.answer),
            ),
            (false, _) => (Status::Fail, l.error.clone()),
        };
        c.push(check(
            "DNS",
            &title,
            st,
            l.ms.map(ms).unwrap_or_else(|| "no answer".into()),
            d,
        ));
    }

    // Wi-Fi.
    if let Some(w) = &f.wifi {
        let name = w.ssid.clone().unwrap_or_else(|| "(name hidden)".into());
        let band = match (&w.band, w.channel) {
            (Some(b), Some(ch)) => format!(
                "{b} GHz channel {ch}{}",
                w.width_mhz
                    .map(|x| format!(", {x} MHz"))
                    .unwrap_or_default()
            ),
            _ => String::new(),
        };
        c.push(check(
            "Wi-Fi",
            "Network",
            Status::Info,
            name,
            [
                w.bssid
                    .clone()
                    .map(|b| format!("BSSID {b}"))
                    .unwrap_or_default(),
                band,
            ]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        ));
        if let Some(r) = w.rssi_dbm {
            let (st, d) = if r >= -67 {
                (Status::Pass, "")
            } else if r >= -75 {
                (
                    Status::Warn,
                    "Weak: under -67 dBm, voice and video may suffer. Move closer to the AP.",
                )
            } else {
                (
                    Status::Fail,
                    "Very weak: under -75 dBm. Expect drops and low speed.",
                )
            };
            c.push(check("Wi-Fi", "Signal", st, format!("{r} dBm"), d));
            if let Some(n) = w.noise_dbm {
                let snr = r - n;
                let (st, d) = if snr >= 25 {
                    (Status::Pass, "")
                } else if snr >= 15 {
                    (
                        Status::Warn,
                        "Low signal-to-noise (under 25 dB): interference or a weak signal.",
                    )
                } else {
                    (Status::Fail, "Very low signal-to-noise (under 15 dB).")
                };
                c.push(check(
                    "Wi-Fi",
                    "SNR",
                    st,
                    format!("{snr} dB"),
                    format!("noise {n} dBm. {d}")
                        .trim()
                        .trim_end_matches('.')
                        .to_string(),
                ));
            }
        }
        if let Some(t) = w.tx_rate_mbps {
            let (st, d) = if t < 24.0 {
                (
                    Status::Warn,
                    "Low link rate; the client is far from the AP or on an old standard.",
                )
            } else {
                (Status::Info, "")
            };
            c.push(check("Wi-Fi", "Link rate", st, format!("{t:.0} Mbps"), d));
        }
        if let Some(s) = &w.security {
            let open = s.to_ascii_lowercase().contains("open") || s.eq_ignore_ascii_case("none");
            let wep = s.to_ascii_uppercase().contains("WEP");
            let st = if open || wep {
                Status::Warn
            } else {
                Status::Info
            };
            let d = if open {
                "Open network: traffic is not encrypted over the air."
            } else if wep {
                "WEP is broken; move to WPA2 or WPA3."
            } else {
                ""
            };
            c.push(check("Wi-Fi", "Security", st, s.clone(), d));
        }
    } else if !f.wifi_note.is_empty() {
        c.push(check(
            "Wi-Fi",
            "Wi-Fi",
            Status::Skip,
            "",
            f.wifi_note.clone(),
        ));
    }

    // Proxy.
    let p = &f.proxy;
    if let Some(e) = &p.error {
        c.push(check(
            "Proxy",
            "Proxy settings",
            Status::Skip,
            "",
            e.clone(),
        ));
    } else if !p.any() {
        c.push(check(
            "Proxy",
            "Proxy settings",
            Status::Info,
            "direct",
            "No proxy is set.",
        ));
    } else {
        let mut parts = Vec::new();
        if let Some(v) = &p.http {
            parts.push(format!("HTTP {v}"));
        }
        if let Some(v) = &p.https {
            parts.push(format!("HTTPS {v}"));
        }
        if let Some(v) = &p.socks {
            parts.push(format!("SOCKS {v}"));
        }
        if let Some(v) = &p.pac {
            parts.push(format!("PAC {v}"));
        }
        if p.auto_detect {
            parts.push("auto-detect (WPAD)".into());
        }
        if let Some(v) = &p.winhttp {
            parts.push(format!("WinHTTP {v}"));
        }
        for (k, v) in &p.env {
            parts.push(format!("{k}={v}"));
        }
        let bypass = if p.bypass.is_empty() {
            String::new()
        } else {
            format!("Bypass: {}", p.bypass.join(", "))
        };
        c.push(check(
            "Proxy",
            "Proxy settings",
            Status::Info,
            parts.join("; "),
            bypass,
        ));
    }

    // Reachability.
    for t in &f.targets {
        let (st, d) = match (t.ok, t.ms) {
            (true, Some(v)) if v <= 500.0 => (Status::Pass, t.detail.clone()),
            (true, _) => (
                Status::Warn,
                format!("Slow (over 500 ms). {}", t.detail)
                    .trim()
                    .to_string(),
            ),
            (false, _) => (Status::Fail, t.detail.clone()),
        };
        let value = match t.ms {
            Some(v) => format!("{} {}", t.status, ms(v)),
            None => t.status.clone(),
        };
        c.push(check("Reachability", &t.target, st, value, d));
    }

    // Clock.
    if let Some(k) = &f.clock {
        match k.offset_ms {
            Some(o) => {
                let a = o.abs() / 1000.0;
                let (st, d) = if a < 2.0 {
                    (Status::Pass, String::new())
                } else if a < 300.0 {
                    (Status::Warn, "The clock is off. Logs, certificates and one-time codes depend on the time.".into())
                } else {
                    (
                        Status::Fail,
                        "Off by more than 5 minutes: Kerberos (domain logon) and TLS can fail."
                            .into(),
                    )
                };
                let v = if a < 1.0 {
                    format!("{o:+.0} ms")
                } else {
                    format!("{:+.1} s", o / 1000.0)
                };
                c.push(check(
                    "Clock",
                    &format!("Offset from {}", k.server),
                    st,
                    v,
                    d,
                ));
            }
            None => c.push(check(
                "Clock",
                &format!("Offset from {}", k.server),
                Status::Warn,
                "no answer",
                k.error.clone(),
            )),
        }
    }

    // Internet.
    if let Some(ip) = &f.public_ip {
        c.push(check(
            "Internet",
            "Public IP",
            Status::Info,
            ip.clone(),
            f.isp.clone().unwrap_or_default(),
        ));
    } else if !f.internet_error.is_empty() {
        c.push(check(
            "Internet",
            "Public IP",
            Status::Warn,
            "unknown",
            f.internet_error.clone(),
        ));
    }
    if let Some(cp) = &f.captive {
        if cp.clear {
            c.push(check(
                "Internet",
                "Captive portal",
                Status::Pass,
                "none",
                cp.detail.clone(),
            ));
        } else {
            c.push(check(
                "Internet",
                "Captive portal",
                Status::Fail,
                "intercepted",
                format!("A login page or filter answered instead. {}", cp.detail)
                    .trim()
                    .to_string(),
            ));
        }
    }

    if let Some(s) = &f.speed {
        use crate::tools::speed_test::core::fmt_mbps;
        let bloated = matches!(s.grade.as_str(), "C" | "D" | "F");
        let up = s.up_mbps.map(fmt_mbps).unwrap_or_else(|| "-".into());
        let mut detail = format!(
            "Download {}, upload {up}, latency {} idle (jitter {})",
            fmt_mbps(s.down_mbps),
            ms(s.idle_ms),
            ms(s.jitter_ms)
        );
        if let Some(l) = s.loaded_ms {
            detail.push_str(&format!(
                ", {} under load, bufferbloat grade {}",
                ms(l),
                s.grade
            ));
        }
        detail.push_str(&format!(
            ". Quick test to {}, {:.0} MB used.",
            s.server, s.data_mb
        ));
        if bloated {
            detail.push_str(" Latency rises a lot under load: calls and video will stutter while the link is busy. Look at SQM / smart queue on the router or the ISP link.");
        }
        c.push(check(
            "Internet",
            "Speed test",
            if bloated { Status::Warn } else { Status::Info },
            format!("{} / {up}", fmt_mbps(s.down_mbps)),
            detail,
        ));
    } else if !f.speed_error.is_empty() {
        c.push(check(
            "Internet",
            "Speed test",
            Status::Warn,
            "not run",
            f.speed_error.clone(),
        ));
    }

    for p in &f.problems {
        c.push(check("Collection", "Not read", Status::Skip, "", p.clone()));
    }
    c
}

/// Count checks by status.
pub fn counts(checks: &[Check]) -> (usize, usize, usize) {
    let n = |s: Status| checks.iter().filter(|c| c.status == s).count();
    (n(Status::Pass), n(Status::Warn), n(Status::Fail))
}

/// A short plain-text summary to paste into a ticket.
pub fn summary(r: &Report, ticket: &str, location: &str) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "Net3PO client health report: {} ({})",
        r.facts.host,
        if r.facts.os_version.is_empty() {
            r.facts.os.clone()
        } else {
            format!("{} {}", r.facts.os, r.facts.os_version)
        }
    );
    if !ticket.trim().is_empty() {
        let _ = writeln!(o, "Ticket: {}", ticket.trim());
    }
    if !location.trim().is_empty() {
        let _ = writeln!(o, "Location: {}", location.trim());
    }
    let _ = writeln!(
        o,
        "Result: {} pass, {} warn, {} fail",
        r.pass, r.warn, r.fail
    );
    let mut bad: Vec<&Check> = r
        .checks
        .iter()
        .filter(|c| matches!(c.status, Status::Fail | Status::Warn))
        .collect();
    bad.sort_by_key(|c| c.status);
    for c in bad {
        let tag = if c.status == Status::Fail {
            "FAIL"
        } else {
            "WARN"
        };
        let _ = writeln!(
            o,
            "- {tag} {} / {}: {}{}",
            c.section,
            c.title,
            c.value,
            if c.detail.is_empty() {
                String::new()
            } else {
                format!(" ({})", c.detail)
            }
        );
    }
    let key = |s: &str| {
        r.checks
            .iter()
            .find(|c| c.title == s)
            .map(|c| c.value.clone())
    };
    if let Some(g) = key("Default gateway") {
        let _ = writeln!(
            o,
            "Gateway: {g}{}",
            key("Gateway ping")
                .map(|p| format!(", ping {p}"))
                .unwrap_or_default()
        );
    }
    if let Some(w) = &r.facts.wifi {
        let _ = writeln!(
            o,
            "Wi-Fi: {}{}{}",
            w.ssid.clone().unwrap_or_else(|| "(hidden)".into()),
            w.rssi_dbm.map(|x| format!(", {x} dBm")).unwrap_or_default(),
            w.channel
                .map(|x| format!(", channel {x}"))
                .unwrap_or_default()
        );
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, addrs: &[&str]) -> Interface {
        Interface {
            name: name.into(),
            mac: Some("02:00:5e:00:53:01".into()),
            mtu: Some(1500),
            up: Some(true),
            addrs: addrs.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn route(dest: &str, gw: &str, iface: &str, metric: Option<u32>) -> Route {
        Route {
            family: "IPv4".into(),
            dest: dest.into(),
            gateway: gw.into(),
            iface: iface.into(),
            metric,
        }
    }

    fn healthy() -> Facts {
        Facts {
            host: "laptop-01".into(),
            os: "macOS".into(),
            os_version: "15.2".into(),
            uptime_secs: Some(3 * 86_400),
            interfaces: vec![
                iface("lo0", &["127.0.0.1/8"]),
                iface("en0", &["192.0.2.20/24", "fe80::1/64"]),
                iface("utun0", &["fe80::2/64"]),
            ],
            routes: vec![
                route("default", "192.0.2.1", "en0", Some(0)),
                route("192.0.2.0/24", "", "en0", None),
            ],
            dns: vec![DnsScope {
                scope: "Global".into(),
                servers: vec!["192.0.2.53".into(), "192.0.2.53".into()],
                search: vec![],
            }],
            neighbors: vec![Neighbor {
                ip: "192.0.2.1".into(),
                mac: "02:00:5e:00:53:fe".into(),
                iface: "en0".into(),
                state: String::new(),
            }],
            gateway: Some(Probe {
                target: "192.0.2.1".into(),
                ok: true,
                ms: Some(2.3),
                status: "echo reply".into(),
                detail: String::new(),
            }),
            lookups: vec![Lookup {
                server: "192.0.2.53".into(),
                name: "example.com".into(),
                ok: true,
                ms: Some(18.0),
                answer: "203.0.113.7".into(),
                error: String::new(),
            }],
            wifi: Some(WifiFacts {
                ssid: Some("corp".into()),
                rssi_dbm: Some(-58),
                noise_dbm: Some(-92),
                tx_rate_mbps: Some(866.0),
                channel: Some(36),
                band: Some("5".into()),
                width_mhz: Some(80),
                security: Some("WPA3 Personal".into()),
                ..Default::default()
            }),
            clock: Some(ClockFacts {
                server: "pool.ntp.org".into(),
                offset_ms: Some(12.0),
                error: String::new(),
            }),
            ..Default::default()
        }
    }

    fn find<'a>(c: &'a [Check], title: &str) -> &'a Check {
        c.iter()
            .find(|x| x.title == title)
            .unwrap_or_else(|| panic!("no check {title}: {c:#?}"))
    }

    #[test]
    fn healthy_machine_passes() {
        let c = evaluate(&healthy());
        let (_, warn, fail) = counts(&c);
        assert_eq!((warn, fail), (0, 0), "{c:#?}");
        assert_eq!(find(&c, "Default gateway").value, "192.0.2.1");
        assert!(
            find(&c, "Default gateway")
                .detail
                .contains("MAC 02:00:5e:00:53:fe")
        );
        assert_eq!(find(&c, "Gateway ping").value, "2.3 ms");
        assert_eq!(find(&c, "DNS servers").value, "192.0.2.53");
        assert_eq!(find(&c, "SNR").value, "34 dB");
        assert_eq!(find(&c, "VPN").value, "none seen");
        assert_eq!(find(&c, "Proxy settings").value, "direct");
        assert_eq!(find(&c, "Interface en0").value, "192.0.2.20/24");
    }

    #[test]
    fn speed_test_check() {
        use crate::tools::speed_test::core::{SpeedResult, Transfer, latency};
        let r = SpeedResult {
            idle: latency(&[10.0, 12.0], 0),
            download: Some(Transfer {
                mbps: 412.3,
                loaded: Some(latency(&[25.0], 0)),
                ..Default::default()
            }),
            upload: Some(Transfer {
                mbps: 38.04,
                loaded: Some(latency(&[250.0], 0)),
                ..Default::default()
            }),
            data_bytes: 180_000_000,
            ..Default::default()
        };
        let mut f = healthy();
        f.speed = Some(SpeedFacts::from_result(&r));
        let c = evaluate(&f);
        let s = find(&c, "Speed test");
        assert_eq!(s.value, "412 Mbps / 38.0 Mbps");
        assert_eq!(s.status, Status::Warn);
        assert!(
            s.detail.contains("grade D") && s.detail.contains("250 ms under load"),
            "{}",
            s.detail
        );
        f.speed = None;
        f.speed_error = "speed.cloudflare.com did not answer".into();
        assert_eq!(find(&evaluate(&f), "Speed test").value, "not run");
        f.speed_error.clear();
        assert!(evaluate(&f).iter().all(|c| c.title != "Speed test"));
    }

    #[test]
    fn broken_machine_fails() {
        let mut f = healthy();
        f.interfaces = vec![iface("en0", &["169.254.10.20/16"])];
        f.routes.clear();
        f.dns.clear();
        f.lookups = vec![Lookup {
            server: "system resolver".into(),
            name: "example.com".into(),
            ok: false,
            error: "no answer".into(),
            ..Default::default()
        }];
        f.wifi.as_mut().unwrap().rssi_dbm = Some(-80);
        f.clock.as_mut().unwrap().offset_ms = Some(400_000.0);
        f.captive = Some(CaptiveFacts {
            url: "http://captive.example".into(),
            clear: false,
            detail: String::new(),
        });
        f.uptime_secs = Some(45 * 86_400);
        let c = evaluate(&f);
        for t in [
            "IP address",
            "Interface en0",
            "Default gateway",
            "DNS servers",
            "example.com via system resolver",
            "Signal",
            "SNR",
            "Offset from pool.ntp.org",
            "Captive portal",
        ] {
            assert_eq!(find(&c, t).status, Status::Fail, "{t}");
        }
        assert_eq!(find(&c, "Uptime").status, Status::Warn);
    }

    #[test]
    fn gateway_that_blocks_ping_warns() {
        let mut f = healthy();
        f.gateway = Some(Probe {
            target: "192.0.2.1".into(),
            ok: false,
            status: "no reply".into(),
            ..Default::default()
        });
        assert_eq!(find(&evaluate(&f), "Gateway ping").status, Status::Warn);
        f.neighbors.clear();
        assert_eq!(find(&evaluate(&f), "Gateway ping").status, Status::Fail);
        f.gateway = Some(Probe {
            ok: true,
            ms: Some(45.0),
            ..Default::default()
        });
        assert_eq!(find(&evaluate(&f), "Gateway ping").status, Status::Warn);
    }

    #[test]
    fn gateways_vpn_and_apipa() {
        let routes = vec![
            route("default", "192.0.2.1", "en0", Some(20)),
            route("0.0.0.0/0", "198.51.100.1", "utun3", Some(5)),
            route("default", "fe80::1", "en0", None),
        ];
        assert_eq!(
            default_gateways(&routes),
            vec![
                ("198.51.100.1".to_string(), "utun3".to_string()),
                ("192.0.2.1".to_string(), "en0".to_string())
            ]
        );
        let ifs = vec![
            iface("utun0", &["fe80::1/64"]),
            iface("utun3", &["198.51.100.7/32"]),
            iface("en0", &["169.254.1.1/16"]),
            iface("Ethernet 2 FortiClient VPN", &["10.212.134.10/32"]),
        ];
        assert_eq!(
            vpn_interfaces(&ifs),
            vec!["utun3", "Ethernet 2 FortiClient VPN"]
        );
        assert_eq!(apipa_interfaces(&ifs), vec!["en0"]);
    }

    #[test]
    fn proxy_parsers() {
        let scutil = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  HTTPEnable : 1\n  HTTPPort : 8080\n  HTTPProxy : proxy.example.com\n  HTTPSEnable : 0\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://wpad.example.com/wpad.dat\n}\n";
        let p = parse_scutil(scutil);
        assert_eq!(p.http.as_deref(), Some("proxy.example.com:8080"));
        assert_eq!(p.https, None);
        assert_eq!(p.pac.as_deref(), Some("http://wpad.example.com/wpad.dat"));
        assert_eq!(p.bypass, vec!["*.local", "169.254/16"]);
        assert!(!parse_scutil("<dictionary> {\n  HTTPEnable : 0\n}\n").any());

        let reg = "\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\n    ProxyEnable    REG_DWORD    0x1\n    ProxyServer    REG_SZ    http=proxy.example.com:3128;https=proxy.example.com:3129\n    ProxyOverride    REG_SZ    <local>;*.example.com\n    AutoConfigURL    REG_SZ    http://pac.example.com/proxy.pac\n";
        let p = parse_reg_internet_settings(reg);
        assert_eq!(p.http.as_deref(), Some("proxy.example.com:3128"));
        assert_eq!(p.https.as_deref(), Some("proxy.example.com:3129"));
        assert_eq!(p.pac.as_deref(), Some("http://pac.example.com/proxy.pac"));
        assert_eq!(p.bypass, vec!["<local>", "*.example.com"]);
        let off = parse_reg_internet_settings(
            "    ProxyEnable    REG_DWORD    0x0\n    ProxyServer    REG_SZ    old:80\n",
        );
        assert!(!off.any());

        assert_eq!(
            parse_winhttp(
                "\nCurrent WinHTTP proxy settings:\n\n    Direct access (no proxy server).\n"
            ),
            None
        );
        assert_eq!(
            parse_winhttp(
                "    Proxy Server(s) :  proxy.example.com:8080\n    Bypass List     :  (none)\n"
            )
            .as_deref(),
            Some("proxy.example.com:8080")
        );

        let g = parse_gsettings("'manual'", "''", "'proxy.example.com'", "3128");
        assert_eq!(g.http.as_deref(), Some("proxy.example.com:3128"));
        assert!(parse_gsettings("'auto'", "''", "", "0").auto_detect);
        assert!(!parse_gsettings("'none'", "", "", "").any());
    }

    #[test]
    fn proxy_passwords_are_removed() {
        assert_eq!(
            strip_userinfo("http://alice:s3cret@proxy.example.com:8080/"),
            "http://***@proxy.example.com:8080/"
        );
        assert_eq!(strip_userinfo("bob:pw@proxy:3128"), "***@proxy:3128");
        assert_eq!(
            strip_userinfo("http://proxy.example.com:8080/a@b"),
            "http://proxy.example.com:8080/a@b"
        );
        let env = proxy_env(
            vec![
                ("HTTPS_PROXY".into(), "http://u:p@proxy:1".into()),
                ("PATH".into(), "/bin".into()),
                ("no_proxy".into(), "localhost".into()),
            ]
            .into_iter(),
        );
        assert_eq!(
            env,
            vec![
                ("HTTPS_PROXY".to_string(), "http://***@proxy:1".to_string()),
                ("no_proxy".to_string(), "localhost".to_string())
            ]
        );
        let mut f = healthy();
        f.proxy.env = env;
        let c = evaluate(&f);
        assert!(!find(&c, "Proxy settings").value.contains(":p@"));
    }

    #[test]
    fn summary_lists_problems_first() {
        let mut f = healthy();
        f.wifi.as_mut().unwrap().rssi_dbm = Some(-72);
        f.targets = vec![Probe {
            target: "https://www.example.com".into(),
            ok: false,
            status: "timeout".into(),
            detail: "no answer in 5 s".into(),
            ..Default::default()
        }];
        let checks = evaluate(&f);
        let (pass, warn, fail) = counts(&checks);
        let r = Report {
            facts: f,
            checks,
            pass,
            warn,
            fail,
            started_ms: 0,
            took_ms: 0,
        };
        let s = summary(&r, "INC-1234", "HQ floor 3");
        assert!(s.starts_with("Net3PO client health report: laptop-01 (macOS 15.2)\nTicket: INC-1234\nLocation: HQ floor 3\n"));
        let fail_at = s.find("FAIL Reachability").unwrap();
        let warn_at = s.find("WARN Wi-Fi / Signal: -72 dBm").unwrap();
        assert!(fail_at < warn_at);
        assert!(s.contains("Gateway: 192.0.2.1, ping 2.3 ms"));
        assert!(s.contains("Wi-Fi: corp, -72 dBm, channel 36"));
    }
}
