//! Pure speed test logic: server definitions, endpoint URLs, validation,
//! and the statistics (throughput, latency, jitter, bufferbloat grade).

use serde::{Deserialize, Serialize};

use crate::tools::http_client::url;

/// Longest URL accepted for a server.
pub const MAX_URL: usize = 2048;
/// Longest server name.
pub const MAX_NAME: usize = 120;
/// Most servers sent for automatic selection.
pub const MAX_CANDIDATES: usize = 64;
/// Bounds for one transfer phase.
pub const MIN_SECS: u32 = 2;
pub const MAX_SECS: u32 = 30;
pub const MAX_STREAMS: u32 = 16;
/// Data cap bounds in MB.
pub const MIN_CAP_MB: u32 = 10;
pub const MAX_CAP_MB: u32 = 10_000;

/// How a server is spoken to.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// speed.cloudflare.com `__down?bytes=` and `__up`.
    Cloudflare,
    /// LibreSpeed backend: `garbage.php?ckSize=`, `empty.php`.
    Librespeed,
    /// OpenSpeedTest server: `/downloading`, `/upload`.
    Openspeedtest,
    /// A large file; optional upload URL that accepts a POST.
    Download,
    /// M-Lab NDT7 over WebSocket, server found by the locate API.
    Mlab,
}

/// A server ready to test against: endpoints resolved.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Server {
    pub id: String,
    pub name: String,
    /// List group shown in the picker ("Cloudflare", "Vultr", "My servers").
    pub group: String,
    pub kind: Kind,
    /// Download URL (base for Cloudflare and LibreSpeed). Empty for M-Lab.
    pub download: String,
    /// Upload URL; empty means download only.
    pub upload: String,
    /// Accept any certificate (custom servers only).
    pub insecure: bool,
    /// Most parallel connections the server allows (0: no limit).
    pub max_streams: u32,
}

impl Default for Server {
    fn default() -> Self {
        Server {
            id: String::new(),
            name: String::new(),
            group: String::new(),
            kind: Kind::Download,
            download: String::new(),
            upload: String::new(),
            insecure: false,
            max_streams: 0,
        }
    }
}

/// What the panel asks for.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RunRequest {
    /// One server, or several to pick the lowest latency from.
    pub servers: Vec<Server>,
    /// Seconds per direction.
    pub seconds: u32,
    pub streams: u32,
    /// Stop when the run has moved this many MB in total.
    pub cap_mb: u32,
    /// Local address to send from; empty lets the OS choose.
    pub source_ip: String,
    pub skip_upload: bool,
}

impl Default for RunRequest {
    fn default() -> Self {
        RunRequest {
            servers: Vec::new(),
            seconds: 10,
            streams: 6,
            cap_mb: 1000,
            source_ip: String::new(),
            skip_upload: false,
        }
    }
}

/// Latency statistics from round-trip samples.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Latency {
    pub min_ms: f64,
    pub median_ms: f64,
    pub max_ms: f64,
    /// Mean difference between consecutive samples.
    pub jitter_ms: f64,
    pub samples: usize,
    /// Probes that failed or timed out.
    pub lost: usize,
}

/// One direction's result.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Transfer {
    pub mbps: f64,
    /// Best one-second rate.
    pub peak_mbps: f64,
    pub bytes: u64,
    pub seconds: f64,
    pub streams: u32,
    /// Latency measured while this transfer ran.
    pub loaded: Option<Latency>,
    /// Set when the transfer could not run or failed part way.
    pub error: String,
}

/// The whole run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SpeedResult {
    pub server: Server,
    /// Host and port actually tested (M-Lab: the machine picked).
    pub host: String,
    pub public_ip: String,
    pub source_ip: String,
    pub started_ms: u64,
    pub took_ms: u64,
    pub idle: Latency,
    pub download: Option<Transfer>,
    pub upload: Option<Transfer>,
    pub data_bytes: u64,
    pub cancelled: bool,
    /// The data cap ended a transfer early.
    pub capped: bool,
    /// Candidates measured for automatic selection: name and RTT (ms).
    pub picked_from: Vec<(String, Option<f64>)>,
    pub notes: Vec<String>,
}

/// A server the user saved, before its endpoints are resolved.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct CustomServer {
    pub id: String,
    pub name: String,
    /// "librespeed", "openspeedtest" or "download" ("iperf" never reaches Rust).
    pub kind: String,
    pub url: String,
    pub upload_url: String,
    pub insecure: bool,
}

fn check_url(label: &str, u: &str) -> Result<String, String> {
    let u = u.trim();
    if u.len() > MAX_URL {
        return Err(format!("{label} is longer than {MAX_URL} characters"));
    }
    url::parse(u).map_err(|e| format!("{label}: {e}"))?;
    Ok(u.to_string())
}

/// Resolve a saved server's endpoints, validating its URLs.
pub fn custom_server(c: &CustomServer) -> Result<Server, String> {
    let name = c.name.trim();
    if name.is_empty() {
        return Err("give the server a name".into());
    }
    if name.chars().count() > MAX_NAME {
        return Err(format!("name longer than {MAX_NAME} characters"));
    }
    let base = check_url("URL", &c.url)?;
    let base = base.trim_end_matches('/').to_string();
    let (kind, download, upload) = match c.kind.as_str() {
        "librespeed" => {
            // The site root or its backend folder both work.
            let backend = if base.ends_with("/backend") {
                base.clone()
            } else {
                format!("{base}/backend")
            };
            (
                Kind::Librespeed,
                format!("{backend}/garbage.php"),
                format!("{backend}/empty.php"),
            )
        }
        "openspeedtest" => (
            Kind::Openspeedtest,
            format!("{base}/downloading"),
            format!("{base}/upload"),
        ),
        "download" => {
            let up = if c.upload_url.trim().is_empty() {
                String::new()
            } else {
                check_url("Upload URL", &c.upload_url)?
            };
            (Kind::Download, check_url("URL", &c.url)?, up)
        }
        other => return Err(format!("unknown server type '{other}'")),
    };
    Ok(Server {
        id: c.id.clone(),
        name: name.to_string(),
        group: "My servers".into(),
        kind,
        download,
        upload,
        insecure: c.insecure,
        max_streams: 0,
    })
}

/// Check a request before running it.
pub fn validate(req: &RunRequest) -> Result<(), String> {
    if req.servers.is_empty() {
        return Err("pick a server".into());
    }
    if req.servers.len() > MAX_CANDIDATES {
        return Err(format!("at most {MAX_CANDIDATES} servers"));
    }
    if !(MIN_SECS..=MAX_SECS).contains(&req.seconds) {
        return Err(format!("duration must be {MIN_SECS} to {MAX_SECS} seconds"));
    }
    if !(1..=MAX_STREAMS).contains(&req.streams) {
        return Err(format!("streams must be 1 to {MAX_STREAMS}"));
    }
    if !(MIN_CAP_MB..=MAX_CAP_MB).contains(&req.cap_mb) {
        return Err(format!("data cap must be {MIN_CAP_MB} to {MAX_CAP_MB} MB"));
    }
    if !req.source_ip.trim().is_empty() && req.source_ip.trim().parse::<std::net::IpAddr>().is_err()
    {
        return Err(format!("'{}' is not an IP address", req.source_ip.trim()));
    }
    for s in &req.servers {
        if s.kind != Kind::Mlab {
            check_url("Download URL", &s.download)?;
        }
        if !s.upload.is_empty() {
            check_url("Upload URL", &s.upload)?;
        }
        if s.name.chars().count() > MAX_NAME {
            return Err("server name too long".into());
        }
    }
    Ok(())
}

/// The URL for the next download request. `n` busts caches.
pub fn download_url(s: &Server, chunk_bytes: u64, n: u64) -> String {
    let sep = if s.download.contains('?') { '&' } else { '?' };
    match s.kind {
        Kind::Cloudflare => format!("{}{sep}bytes={chunk_bytes}", s.download),
        Kind::Librespeed => {
            let mb = (chunk_bytes / 1_048_576).clamp(1, 1024);
            format!("{}{sep}ckSize={mb}&r={n}", s.download)
        }
        Kind::Openspeedtest => format!("{}{sep}n={n}", s.download),
        Kind::Download | Kind::Mlab => s.download.clone(),
    }
}

/// The URL for the next upload request.
pub fn upload_url(s: &Server, n: u64) -> String {
    let sep = if s.upload.contains('?') { '&' } else { '?' };
    match s.kind {
        Kind::Librespeed | Kind::Openspeedtest => format!("{}{sep}r={n}", s.upload),
        _ => s.upload.clone(),
    }
}

/// Size of each upload request body.
pub fn upload_chunk(kind: Kind) -> u64 {
    match kind {
        // OpenSpeedTest's nginx accepts up to 35 MB per request.
        Kind::Openspeedtest => 30 * 1_048_576,
        _ => 25 * 1_048_576,
    }
}

/// Median of a set of samples (0 when empty).
pub fn median(v: &[f64]) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let m = s.len() / 2;
    if s.len().is_multiple_of(2) {
        (s[m - 1] + s[m]) / 2.0
    } else {
        s[m]
    }
}

/// Latency statistics; jitter is the mean absolute difference of
/// consecutive samples (as RFC 3550 smooths it, without the smoothing).
pub fn latency(samples: &[f64], lost: usize) -> Latency {
    if samples.is_empty() {
        return Latency {
            lost,
            ..Latency::default()
        };
    }
    let min = samples.iter().copied().fold(f64::INFINITY, f64::min);
    let max = samples.iter().copied().fold(0.0, f64::max);
    let jitter = if samples.len() > 1 {
        samples.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (samples.len() - 1) as f64
    } else {
        0.0
    };
    Latency {
        min_ms: min,
        median_ms: median(samples),
        max_ms: max,
        jitter_ms: jitter,
        samples: samples.len(),
        lost,
    }
}

fn mbps(bytes: u64, secs: f64) -> f64 {
    if secs <= 0.0 {
        0.0
    } else {
        bytes as f64 * 8.0 / secs / 1_000_000.0
    }
}

/// Byte count at time `t` from cumulative `(seconds, bytes)` samples.
fn bytes_at(samples: &[(f64, u64)], t: f64) -> u64 {
    samples
        .iter()
        .take_while(|(s, _)| *s <= t)
        .last()
        .map(|(_, b)| *b)
        .unwrap_or(0)
}

/// Throughput from cumulative samples, leaving out the TCP ramp-up: the
/// first second, or the first fifth of short runs.
pub fn throughput(samples: &[(f64, u64)]) -> f64 {
    let Some(&(end, total)) = samples.last() else {
        return 0.0;
    };
    let warm = (end * 0.2).min(1.0);
    let base = bytes_at(samples, warm);
    if end - warm < 0.5 {
        return mbps(total, end);
    }
    mbps(total.saturating_sub(base), end - warm)
}

/// Best rate over any one-second window.
pub fn peak(samples: &[(f64, u64)]) -> f64 {
    let mut best: f64 = 0.0;
    for (i, &(t, b)) in samples.iter().enumerate() {
        if let Some(&(t0, b0)) = samples[..i].iter().rev().find(|(s, _)| t - *s >= 1.0) {
            best = best.max(mbps(b - b0, t - t0));
        }
    }
    if best == 0.0 {
        throughput(samples)
    } else {
        best
    }
}

/// Rate over the last `window` seconds, for the live gauge.
pub fn recent(samples: &[(f64, u64)], window: f64) -> f64 {
    let Some(&(t, b)) = samples.last() else {
        return 0.0;
    };
    match samples.iter().rev().find(|(s, _)| t - *s >= window) {
        Some(&(t0, b0)) => mbps(b - b0, t - t0),
        None => mbps(b, t),
    }
}

/// Bufferbloat grade from the latency increase under load.
pub fn bloat_grade(idle_ms: f64, loaded_ms: f64) -> &'static str {
    let up = (loaded_ms - idle_ms).max(0.0);
    match up {
        x if x < 5.0 => "A+",
        x if x < 30.0 => "A",
        x if x < 60.0 => "B",
        x if x < 200.0 => "C",
        x if x < 400.0 => "D",
        _ => "F",
    }
}

/// Worst grade of the two directions, for one-line summaries.
pub fn result_grade(r: &SpeedResult) -> Option<&'static str> {
    const ORDER: [&str; 6] = ["A+", "A", "B", "C", "D", "F"];
    [&r.download, &r.upload]
        .iter()
        .filter_map(|t| t.as_ref()?.loaded.as_ref())
        .filter(|l| l.samples > 0)
        .map(|l| bloat_grade(r.idle.median_ms, l.median_ms))
        .max_by_key(|g| ORDER.iter().position(|o| o == g))
}

/// Public IP from a Cloudflare `cdn-cgi/trace` body or a LibreSpeed
/// `getIP.php` reply (JSON with `processedString`, or plain text).
pub fn parse_public_ip(body: &str) -> Option<String> {
    let body = body.trim();
    if let Some(line) = body.lines().find_map(|l| l.strip_prefix("ip=")) {
        return Some(line.trim().to_string()).filter(|s| s.parse::<std::net::IpAddr>().is_ok());
    }
    if body.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(body).ok()?;
        let s = v.get("processedString")?.as_str()?;
        let ip = s.split_whitespace().next()?;
        return ip
            .parse::<std::net::IpAddr>()
            .ok()
            .map(|_| s.trim().to_string());
    }
    let first = body.split_whitespace().next()?;
    first
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|_| first.to_string())
}

/// Format a rate for text.
pub fn fmt_mbps(v: f64) -> String {
    if v >= 100.0 {
        format!("{v:.0} Mbps")
    } else if v >= 10.0 {
        format!("{v:.1} Mbps")
    } else {
        format!("{v:.2} Mbps")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cs(kind: &str, url: &str) -> CustomServer {
        CustomServer {
            id: "x".into(),
            name: "Lab".into(),
            kind: kind.into(),
            url: url.into(),
            ..Default::default()
        }
    }

    #[test]
    fn custom_servers_resolve() {
        let s = custom_server(&cs("librespeed", "https://speed.example.com/")).unwrap();
        assert_eq!(s.download, "https://speed.example.com/backend/garbage.php");
        assert_eq!(s.upload, "https://speed.example.com/backend/empty.php");
        let s = custom_server(&cs("librespeed", "https://speed.example.com/backend")).unwrap();
        assert_eq!(s.download, "https://speed.example.com/backend/garbage.php");
        let s = custom_server(&cs("openspeedtest", "http://192.0.2.10:3000")).unwrap();
        assert_eq!(s.download, "http://192.0.2.10:3000/downloading");
        assert_eq!(s.upload, "http://192.0.2.10:3000/upload");
        let mut d = cs("download", "https://files.example.com/1G.bin");
        let s = custom_server(&d).unwrap();
        assert_eq!(s.upload, "");
        d.upload_url = "https://files.example.com/up".into();
        assert_eq!(
            custom_server(&d).unwrap().upload,
            "https://files.example.com/up"
        );
        assert_eq!(s.group, "My servers");
    }

    #[test]
    fn custom_server_errors() {
        assert!(custom_server(&cs("librespeed", "ftp://x")).is_err());
        assert!(custom_server(&cs("bogus", "https://x.example")).is_err());
        let mut c = cs("download", "https://x.example/f");
        c.name = " ".into();
        assert!(custom_server(&c).is_err());
        c.name = "a".repeat(MAX_NAME + 1);
        assert!(custom_server(&c).is_err());
        let mut c = cs("download", "https://x.example/f");
        c.upload_url = "nope://".into();
        assert!(custom_server(&c).is_err());
        assert!(
            custom_server(&cs(
                "download",
                &format!("https://x.example/{}", "a".repeat(MAX_URL))
            ))
            .is_err()
        );
    }

    #[test]
    fn request_validation() {
        let s = custom_server(&cs("download", "https://x.example/f")).unwrap();
        let ok = RunRequest {
            servers: vec![s.clone()],
            ..Default::default()
        };
        assert!(validate(&ok).is_ok());
        assert!(validate(&RunRequest::default()).is_err());
        for bad in [
            RunRequest {
                seconds: 1,
                ..ok.clone()
            },
            RunRequest {
                seconds: 31,
                ..ok.clone()
            },
            RunRequest {
                streams: 0,
                ..ok.clone()
            },
            RunRequest {
                streams: 17,
                ..ok.clone()
            },
            RunRequest {
                cap_mb: 5,
                ..ok.clone()
            },
            RunRequest {
                source_ip: "not-ip".into(),
                ..ok.clone()
            },
            RunRequest {
                servers: vec![s.clone(); MAX_CANDIDATES + 1],
                ..ok.clone()
            },
        ] {
            assert!(validate(&bad).is_err(), "{bad:?}");
        }
        let mut m = s.clone();
        m.kind = Kind::Mlab;
        m.download.clear();
        assert!(
            validate(&RunRequest {
                servers: vec![m],
                ..ok.clone()
            })
            .is_ok()
        );
    }

    #[test]
    fn urls_per_kind() {
        let mut s = Server {
            kind: Kind::Cloudflare,
            download: "https://speed.cloudflare.com/__down".into(),
            upload: "https://speed.cloudflare.com/__up".into(),
            ..Default::default()
        };
        assert_eq!(
            download_url(&s, 50_000_000, 1),
            "https://speed.cloudflare.com/__down?bytes=50000000"
        );
        assert_eq!(upload_url(&s, 1), "https://speed.cloudflare.com/__up");
        s.kind = Kind::Librespeed;
        s.download = "https://ls.example/garbage.php".into();
        s.upload = "https://ls.example/empty.php".into();
        assert_eq!(
            download_url(&s, 100 * 1_048_576, 7),
            "https://ls.example/garbage.php?ckSize=100&r=7"
        );
        assert_eq!(upload_url(&s, 7), "https://ls.example/empty.php?r=7");
        s.kind = Kind::Openspeedtest;
        s.download = "http://ost.example/downloading".into();
        assert_eq!(download_url(&s, 1, 3), "http://ost.example/downloading?n=3");
        s.kind = Kind::Download;
        s.download = "https://f.example/a.bin?x=1".into();
        assert_eq!(download_url(&s, 1, 3), "https://f.example/a.bin?x=1");
        assert_eq!(upload_chunk(Kind::Openspeedtest), 30 * 1_048_576);
    }

    #[test]
    fn stats() {
        assert_eq!(median(&[]), 0.0);
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[4.0, 1.0, 2.0, 3.0]), 2.5);
        let l = latency(&[10.0, 12.0, 11.0, 15.0], 1);
        assert_eq!(l.min_ms, 10.0);
        assert_eq!(l.max_ms, 15.0);
        assert_eq!(l.median_ms, 11.5);
        assert!((l.jitter_ms - (2.0 + 1.0 + 4.0) / 3.0).abs() < 1e-9);
        assert_eq!(l.lost, 1);
        assert_eq!(latency(&[], 3).samples, 0);
        assert_eq!(latency(&[5.0], 0).jitter_ms, 0.0);
    }

    #[test]
    fn throughput_skips_ramp_up() {
        // 1 s of slow start at 1 MB/s, then 10 s at 12.5 MB/s (100 Mbps).
        let mut s = vec![];
        for i in 1..=10 {
            s.push((i as f64 * 0.1, i * 100_000));
        }
        for i in 1..=100 {
            s.push((1.0 + i as f64 * 0.1, 1_000_000 + i * 1_250_000));
        }
        assert!((throughput(&s) - 100.0).abs() < 0.5, "{}", throughput(&s));
        assert!((peak(&s) - 100.0).abs() < 0.5);
        assert!((recent(&s, 1.0) - 100.0).abs() < 0.5);
        assert_eq!(throughput(&[]), 0.0);
        // Too short to drop anything.
        assert!((throughput(&[(0.4, 500_000)]) - 10.0).abs() < 1e-9);
        assert!(recent(&[(0.5, 625_000)], 1.0) - 10.0 < 1e-9);
    }

    #[test]
    fn grades() {
        assert_eq!(bloat_grade(20.0, 22.0), "A+");
        assert_eq!(bloat_grade(20.0, 45.0), "A");
        assert_eq!(bloat_grade(20.0, 70.0), "B");
        assert_eq!(bloat_grade(20.0, 150.0), "C");
        assert_eq!(bloat_grade(20.0, 400.0), "D");
        assert_eq!(bloat_grade(20.0, 900.0), "F");
        assert_eq!(bloat_grade(30.0, 10.0), "A+");
        let lat = |m| Some(latency(&[m], 0));
        let r = SpeedResult {
            idle: latency(&[10.0], 0),
            download: Some(Transfer {
                loaded: lat(50.0),
                ..Default::default()
            }),
            upload: Some(Transfer {
                loaded: lat(300.0),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(result_grade(&r), Some("D"));
        assert_eq!(result_grade(&SpeedResult::default()), None);
    }

    #[test]
    fn public_ip_formats() {
        let cf = "fl=1\nh=speed.cloudflare.com\nip=203.0.113.9\nts=1\n";
        assert_eq!(parse_public_ip(cf).as_deref(), Some("203.0.113.9"));
        let ls = r#"{"processedString":"198.51.100.4 - Example ISP, US","rawIspInfo":""}"#;
        assert_eq!(
            parse_public_ip(ls).as_deref(),
            Some("198.51.100.4 - Example ISP, US")
        );
        assert_eq!(
            parse_public_ip("2001:db8::1").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(parse_public_ip("<html>"), None);
        assert_eq!(parse_public_ip("ip=nope"), None);
        assert_eq!(parse_public_ip(r#"{"processedString":"x"}"#), None);
    }

    #[test]
    fn rates_format() {
        assert_eq!(fmt_mbps(940.2), "940 Mbps");
        assert_eq!(fmt_mbps(45.26), "45.3 Mbps");
        assert_eq!(fmt_mbps(3.456), "3.46 Mbps");
    }
}
