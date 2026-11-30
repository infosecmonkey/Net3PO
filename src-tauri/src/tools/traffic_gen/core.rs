//! Generator settings, defaults and the small protocol helpers. No sockets
//! and no Tauri types here.

use serde::{Deserialize, Serialize};

/// Highest total event rate, events per second.
pub const MAX_RATE: f64 = 100.0;
/// Lowest total event rate.
pub const MIN_RATE: f64 = 0.1;
/// Most worker threads.
pub const MAX_WORKERS: u32 = 16;
/// Longest run, seconds (0 means until stopped).
pub const MAX_DURATION_SECS: u64 = 24 * 3600;
/// Longest per-event timeout, seconds.
pub const MAX_TIMEOUT_SECS: u64 = 30;
/// Most entries in a port, domain or URL list.
pub const MAX_LIST: usize = 1000;

pub const DEFAULT_TCP_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5900, 8080,
    8443,
];
pub const DEFAULT_UDP_PORTS: &[u16] = &[53, 69, 123, 161, 500, 514, 1900, 4500, 5060];

pub const DEFAULT_DOMAINS: &[&str] = &[
    "www.google.com",
    "www.microsoft.com",
    "www.fortinet.com",
    "www.youtube.com",
    "www.facebook.com",
    "www.reddit.com",
    "www.netflix.com",
    "www.github.com",
    "www.amazon.com",
    "www.wikipedia.org",
    "www.dropbox.com",
    "www.twitch.tv",
];

pub const DEFAULT_URLS: &[&str] = &[
    "http://www.example.com/",
    "https://www.google.com/",
    "https://www.fortinet.com/",
    "https://www.youtube.com/",
    "https://www.facebook.com/",
    "https://www.reddit.com/",
    "https://www.dropbox.com/",
    "https://www.netflix.com/",
    "https://github.com/",
    "https://en.wikipedia.org/",
];

/// The EICAR anti-malware test file, plain and zipped.
pub const EICAR_URLS: &[&str] = &[
    "https://secure.eicar.org/eicar.com.txt",
    "https://secure.eicar.org/eicar_com.zip",
];

pub const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "curl/8.7.1",
];

/// What the TCP generator sends after connecting.
pub const TCP_PROBE: &[u8] = b"NET3PO-TEST\r\n";

/// Traffic types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Tcp,
    Udp,
    Dns,
    Http,
    Icmp,
    Eicar,
}

impl Kind {
    /// Types that send to the Target field.
    pub fn needs_target(self) -> bool {
        matches!(self, Kind::Tcp | Kind::Udp | Kind::Icmp)
    }
}

/// Settings as sent by the panel. Empty lists mean the defaults.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenConfig {
    pub kinds: Vec<Kind>,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub tcp_ports: String,
    #[serde(default)]
    pub udp_ports: String,
    #[serde(default)]
    pub dns_server: String,
    #[serde(default)]
    pub domains: String,
    #[serde(default)]
    pub urls: String,
    pub duration_secs: u64,
    pub rate: f64,
    pub workers: u32,
    pub timeout_secs: u64,
    #[serde(default)]
    pub insecure: bool,
}

/// Checked settings ready to run.
#[derive(Debug, Clone)]
pub struct Plan {
    pub kinds: Vec<Kind>,
    pub target: String,
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    pub dns_server: String,
    pub domains: Vec<String>,
    pub urls: Vec<String>,
    /// 0 means until stopped.
    pub duration_secs: u64,
    pub rate: f64,
    pub workers: u32,
    pub timeout_secs: u64,
    pub insecure: bool,
}

impl Plan {
    /// Seconds between events on one worker (before jitter).
    pub fn interval_secs(&self) -> f64 {
        f64::from(self.workers) / self.rate
    }
}

/// Parse a port list: `22, 80 443` and ranges such as `8000-8010`.
pub fn parse_ports(text: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for tok in text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
    {
        let (a, b) = match tok.split_once('-') {
            Some((a, b)) => (a, b),
            None => (tok, tok),
        };
        let a: u16 = a
            .trim()
            .parse()
            .map_err(|_| format!("bad port \"{tok}\""))?;
        let b: u16 = b
            .trim()
            .parse()
            .map_err(|_| format!("bad port \"{tok}\""))?;
        if a == 0 || b < a {
            return Err(format!("bad port range \"{tok}\""));
        }
        for p in a..=b {
            if !out.contains(&p) {
                out.push(p);
            }
            if out.len() > MAX_LIST {
                return Err(format!("at most {MAX_LIST} ports"));
            }
        }
    }
    Ok(out)
}

/// One entry per line; blank lines and `#` comments ignored.
pub fn parse_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.contains(|c: char| c.is_whitespace() || c == '/' || c == '@')
}

/// Validate the panel's settings.
pub fn plan(cfg: &GenConfig) -> Result<Plan, String> {
    let mut kinds = Vec::new();
    for k in &cfg.kinds {
        if !kinds.contains(k) {
            kinds.push(*k);
        }
    }
    if kinds.is_empty() {
        return Err("pick at least one traffic type".into());
    }
    let target = cfg
        .target
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if kinds.iter().any(|k| k.needs_target()) && !valid_host(&target) {
        return Err("enter a target host or IP address for TCP, UDP or ICMP".into());
    }
    let tcp_ports = match parse_ports(&cfg.tcp_ports)? {
        p if p.is_empty() => DEFAULT_TCP_PORTS.to_vec(),
        p => p,
    };
    let udp_ports = match parse_ports(&cfg.udp_ports)? {
        p if p.is_empty() => DEFAULT_UDP_PORTS.to_vec(),
        p => p,
    };
    let dns_server = match cfg.dns_server.trim() {
        "" => "8.8.8.8".to_string(),
        s if valid_host(s) => s.trim_start_matches('[').trim_end_matches(']').to_string(),
        _ => return Err("the DNS server must be a host name or IP address".into()),
    };
    let domains = match parse_lines(&cfg.domains) {
        d if d.is_empty() => DEFAULT_DOMAINS.iter().map(|s| s.to_string()).collect(),
        d => d,
    };
    if domains.len() > MAX_LIST {
        return Err(format!("at most {MAX_LIST} domains"));
    }
    for d in &domains {
        if encode_qname(d).is_none() {
            return Err(format!("not a valid domain name: {d}"));
        }
    }
    let urls = match parse_lines(&cfg.urls) {
        u if u.is_empty() => DEFAULT_URLS.iter().map(|s| s.to_string()).collect(),
        u => u,
    };
    if urls.len() > MAX_LIST {
        return Err(format!("at most {MAX_LIST} URLs"));
    }
    for u in &urls {
        let l = u.to_ascii_lowercase();
        if !(l.starts_with("http://") || l.starts_with("https://")) {
            return Err(format!("URLs must start with http:// or https://: {u}"));
        }
    }
    if !cfg.rate.is_finite() || cfg.rate < MIN_RATE || cfg.rate > MAX_RATE {
        return Err(format!(
            "rate must be between {MIN_RATE} and {MAX_RATE} events per second"
        ));
    }
    if cfg.workers == 0 || cfg.workers > MAX_WORKERS {
        return Err(format!("workers must be between 1 and {MAX_WORKERS}"));
    }
    if cfg.duration_secs > MAX_DURATION_SECS {
        return Err("the longest run is 24 hours (0 runs until you click Stop)".into());
    }
    Ok(Plan {
        kinds,
        target,
        tcp_ports,
        udp_ports,
        dns_server,
        domains,
        urls,
        duration_secs: cfg.duration_secs,
        rate: cfg.rate,
        workers: cfg.workers,
        timeout_secs: cfg.timeout_secs.clamp(1, MAX_TIMEOUT_SECS),
        insecure: cfg.insecure,
    })
}

/// DNS name in wire format, or `None` when a label is empty or too long.
pub fn encode_qname(name: &str) -> Option<Vec<u8>> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Some(out)
}

/// A recursive A query for `name` with transaction id `id`.
pub fn dns_query(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut q = Vec::with_capacity(32);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    q.extend_from_slice(&encode_qname(name)?);
    q.extend_from_slice(&[0, 1, 0, 1]);
    Some(q)
}

/// The response code of a reply to query `id`, or `None` when it is not one.
pub fn dns_rcode(id: u16, reply: &[u8]) -> Option<u8> {
    if reply.len() < 12 || reply[..2] != id.to_be_bytes() || reply[2] & 0x80 == 0 {
        return None;
    }
    Some(reply[3] & 0x0f)
}

/// Text for a DNS response code.
pub fn rcode_name(rc: u8) -> &'static str {
    match rc {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> GenConfig {
        GenConfig {
            kinds: vec![Kind::Tcp, Kind::Dns],
            target: "192.0.2.10".into(),
            tcp_ports: String::new(),
            udp_ports: String::new(),
            dns_server: String::new(),
            domains: String::new(),
            urls: String::new(),
            duration_secs: 60,
            rate: 5.0,
            workers: 4,
            timeout_secs: 3,
            insecure: false,
        }
    }

    #[test]
    fn ports_lists_and_ranges() {
        assert_eq!(parse_ports("22, 80 443").unwrap(), vec![22, 80, 443]);
        assert_eq!(
            parse_ports("8000-8002,8001").unwrap(),
            vec![8000, 8001, 8002]
        );
        assert_eq!(parse_ports("").unwrap(), Vec::<u16>::new());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("70000").is_err());
        assert!(parse_ports("90-80").is_err());
        assert!(parse_ports("1-65535").is_err());
    }

    #[test]
    fn defaults_fill_empty_fields() {
        let p = plan(&cfg()).unwrap();
        assert_eq!(p.tcp_ports, DEFAULT_TCP_PORTS);
        assert_eq!(p.dns_server, "8.8.8.8");
        assert_eq!(p.domains.len(), DEFAULT_DOMAINS.len());
        assert!((p.interval_secs() - 0.8).abs() < 1e-9);
    }

    #[test]
    fn bad_settings_are_refused() {
        let mut c = cfg();
        c.kinds.clear();
        assert!(plan(&c).is_err());
        let mut c = cfg();
        c.target = " ".into();
        assert!(plan(&c).is_err());
        c.kinds = vec![Kind::Dns, Kind::Http];
        assert!(plan(&c).is_ok(), "DNS and HTTP need no target");
        let mut c = cfg();
        c.rate = 500.0;
        assert!(plan(&c).is_err());
        let mut c = cfg();
        c.workers = 0;
        assert!(plan(&c).is_err());
        let mut c = cfg();
        c.urls = "ftp://example.test/".into();
        c.kinds = vec![Kind::Http];
        assert!(plan(&c).is_err());
        let mut c = cfg();
        c.domains = "bad..name".into();
        assert!(plan(&c).is_err());
        let mut c = cfg();
        c.duration_secs = MAX_DURATION_SECS + 1;
        assert!(plan(&c).is_err());
        let mut c = cfg();
        c.target = "[2001:db8::1]".into();
        assert_eq!(plan(&c).unwrap().target, "2001:db8::1");
    }

    #[test]
    fn lists_skip_comments() {
        assert_eq!(
            parse_lines("# c\n a.test \n\nb.test"),
            vec!["a.test", "b.test"]
        );
    }

    #[test]
    fn dns_query_and_reply() {
        let q = dns_query(0x1234, "www.example.test.").unwrap();
        assert_eq!(&q[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&q[12..17], &[3, b'w', b'w', b'w', 7]);
        assert_eq!(&q[q.len() - 4..], &[0, 1, 0, 1]);
        let mut r = q.clone();
        r[2] |= 0x80;
        r[3] = 0x83;
        assert_eq!(dns_rcode(0x1234, &r), Some(3));
        assert_eq!(rcode_name(3), "NXDOMAIN");
        assert_eq!(dns_rcode(0x9999, &r), None, "wrong id");
        assert_eq!(dns_rcode(0x1234, &q), None, "not a response");
        assert_eq!(dns_rcode(0x1234, &r[..5]), None);
        assert!(encode_qname(&"a".repeat(64)).is_none());
        assert!(encode_qname("").is_none());
    }
}
