//! Pure ping sweep logic: target parsing (CIDR, ranges, lists), the
//! broadcast address for a subnet, and merging the OS neighbor table into
//! sweep results. No network here.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use serde::Serialize;
use thiserror::Error;

/// Most addresses one sweep may target (a /16).
pub const MAX_HOSTS: usize = 65536;
/// Above this many addresses (a /22) the UI warns that the sweep is large.
pub const WARN_HOSTS: usize = 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TargetError {
    #[error("enter a subnet, range or list of IPs")]
    Empty,
    #[error("'{0}' is not an IP, CIDR or range")]
    Bad(String),
    #[error("'{0}': IPv6 subnets and ranges are not supported; list IPv6 hosts one by one")]
    V6Range(String),
    #[error("'{0}': the range runs backwards")]
    Backwards(String),
    #[error("too many addresses ({count}, max 65536, a /16); narrow the range")]
    TooLarge { count: usize },
}

/// Parse a CIDR into (network, prefix).
fn parse_cidr(token: &str) -> Result<(Ipv4Addr, u32), TargetError> {
    let bad = || TargetError::Bad(token.to_string());
    let (addr, prefix) = token.split_once('/').ok_or_else(bad)?;
    let ip: IpAddr = addr.trim().parse().map_err(|_| bad())?;
    let IpAddr::V4(v4) = ip else {
        return Err(TargetError::V6Range(token.to_string()));
    };
    let prefix: u32 = prefix.trim().parse().map_err(|_| bad())?;
    if prefix > 32 {
        return Err(bad());
    }
    Ok((Ipv4Addr::from(u32::from(v4) & mask(prefix)), prefix))
}

fn mask(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

/// First and last host (inclusive) of a CIDR. Network and broadcast are left
/// out below /31; /31 and /32 use every address.
fn cidr_hosts(token: &str) -> Result<(u32, u32), TargetError> {
    let (net, prefix) = parse_cidr(token)?;
    let first = u32::from(net);
    let last = first | !mask(prefix);
    Ok(if prefix >= 31 {
        (first, last)
    } else {
        (first + 1, last - 1)
    })
}

/// `10.0.0.1-50` (last octet) or `10.0.0.1-10.0.0.50`.
fn range_hosts(token: &str) -> Result<(u32, u32), TargetError> {
    let bad = || TargetError::Bad(token.to_string());
    let (a, b) = token.split_once('-').ok_or_else(bad)?;
    let start: IpAddr = a.trim().parse().map_err(|_| bad())?;
    let IpAddr::V4(start) = start else {
        return Err(TargetError::V6Range(token.to_string()));
    };
    let b = b.trim();
    let end = if let Ok(octet) = b.parse::<u8>() {
        let o = start.octets();
        Ipv4Addr::new(o[0], o[1], o[2], octet)
    } else {
        match b.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => v4,
            Ok(IpAddr::V6(_)) => return Err(TargetError::V6Range(token.to_string())),
            Err(_) => return Err(bad()),
        }
    };
    let (s, e) = (u32::from(start), u32::from(end));
    if e < s {
        return Err(TargetError::Backwards(token.to_string()));
    }
    Ok((s, e))
}

/// Parse a target spec into unique addresses, sorted numerically (IPv4
/// first). Tokens are separated by commas, semicolons or whitespace.
pub fn parse_targets(spec: &str) -> Result<Vec<IpAddr>, TargetError> {
    let mut out: BTreeSet<IpAddr> = BTreeSet::new();
    let mut tokens = 0;
    for token in spec
        .split([',', ';', ' ', '\t', '\n', '\r'])
        .filter(|t| !t.is_empty())
    {
        tokens += 1;
        let span = if token.contains('/') {
            Some(cidr_hosts(token)?)
        } else if token.contains('-') && !token.contains(':') {
            Some(range_hosts(token)?)
        } else {
            None
        };
        match span {
            Some((first, last)) => {
                // Check the size before expanding, so a /8 never allocates.
                let count = (last - first) as usize + 1;
                if out.len() + count > MAX_HOSTS {
                    return Err(TargetError::TooLarge {
                        count: out.len() + count,
                    });
                }
                out.extend((first..=last).map(|n| IpAddr::V4(Ipv4Addr::from(n))));
            }
            None => {
                let ip: IpAddr = token
                    .parse()
                    .map_err(|_| TargetError::Bad(token.to_string()))?;
                out.insert(ip);
                if out.len() > MAX_HOSTS {
                    return Err(TargetError::TooLarge { count: out.len() });
                }
            }
        }
    }
    if tokens == 0 || out.is_empty() {
        return Err(TargetError::Empty);
    }
    Ok(out.into_iter().collect())
}

/// Where to send a broadcast echo, and the subnet it covers when known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BroadcastTarget {
    pub addr: Ipv4Addr,
    /// (network, prefix) when computed from a CIDR.
    pub subnet: Option<(Ipv4Addr, u32)>,
}

impl BroadcastTarget {
    /// Whether an address belongs to the subnet (always false without one).
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        self.subnet
            .is_some_and(|(net, p)| u32::from(ip) & mask(p) == u32::from(net))
    }
}

/// The broadcast address for `10.0.0.0/24` (10.0.0.255), or a broadcast
/// address entered directly (`10.0.0.255`, `255.255.255.255`).
pub fn broadcast_target(spec: &str) -> Result<BroadcastTarget, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("enter a subnet (CIDR) or a broadcast address".into());
    }
    if spec.contains('/') {
        let (net, prefix) = parse_cidr(spec).map_err(|e| e.to_string())?;
        if prefix > 30 {
            return Err(format!("/{prefix} has no broadcast address"));
        }
        if prefix < 16 {
            return Err(format!(
                "/{prefix} is too large for a broadcast echo; use /16 or longer"
            ));
        }
        let addr = Ipv4Addr::from(u32::from(net) | !mask(prefix));
        return Ok(BroadcastTarget {
            addr,
            subnet: Some((net, prefix)),
        });
    }
    let addr: Ipv4Addr = spec
        .parse()
        .map_err(|_| format!("'{spec}' is not an IPv4 address or CIDR"))?;
    if addr.is_unspecified() || addr.is_multicast() || addr.is_loopback() {
        return Err(format!("{addr} is not a broadcast address"));
    }
    Ok(BroadcastTarget { addr, subnet: None })
}

/// One host in the results table.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HostResult {
    pub ip: String,
    pub up: bool,
    /// What answered: "icmp", "tcp/443", "tcp/80 rst", "arp", "broadcast".
    /// Empty when nothing did.
    pub method: String,
    pub rtt_ms: Option<f64>,
    pub mac: String,
    pub vendor: String,
    pub hostname: String,
}

impl HostResult {
    pub fn down(ip: IpAddr) -> Self {
        Self {
            ip: ip.to_string(),
            ..Default::default()
        }
    }

    pub fn up(ip: IpAddr, method: impl Into<String>, rtt_ms: Option<f64>) -> Self {
        Self {
            ip: ip.to_string(),
            up: true,
            method: method.into(),
            rtt_ms,
            ..Default::default()
        }
    }
}

/// Fold neighbor (ARP) entries into the results: add MAC and vendor, and
/// mark hosts up that answered ARP but not the probes. Entries for addresses
/// not in the results are added only when `in_scope` accepts them. Returns
/// the addresses whose row changed.
pub fn merge_neighbors(
    results: &mut BTreeMap<IpAddr, HostResult>,
    neighbors: &[(String, String)],
    in_scope: impl Fn(&IpAddr) -> bool,
    vendor: impl Fn(&str) -> Option<String>,
) -> Vec<IpAddr> {
    let mut changed = Vec::new();
    for (ip, mac) in neighbors {
        if mac.is_empty() {
            continue;
        }
        let Ok(ip) = ip.split('%').next().unwrap_or("").parse::<IpAddr>() else {
            continue;
        };
        let row = match results.get_mut(&ip) {
            Some(r) => r,
            None if in_scope(&ip) => results.entry(ip).or_insert(HostResult::down(ip)),
            None => continue,
        };
        if row.mac == *mac && row.up {
            continue;
        }
        row.mac = mac.clone();
        row.vendor = vendor(mac).unwrap_or_default();
        if !row.up {
            row.up = true;
            row.method = "arp".into();
        }
        changed.push(ip);
    }
    changed
}

/// Parse a MAC like `02:00:00:aa:bb:cc` into bytes for the vendor lookup.
pub fn mac_bytes(mac: &str) -> Option<Vec<u8>> {
    let b: Vec<u8> = mac
        .split([':', '-'])
        .map(|p| u8::from_str_radix(p, 16))
        .collect::<Result<_, _>>()
        .ok()?;
    (b.len() == 6).then_some(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_excludes_network_and_broadcast() {
        let t = parse_targets("192.0.2.0/30").unwrap();
        assert_eq!(t, vec![v4("192.0.2.1"), v4("192.0.2.2")]);
        assert_eq!(parse_targets("192.0.2.5/24").unwrap().len(), 254);
        assert_eq!(parse_targets("192.0.2.4/31").unwrap().len(), 2);
        assert_eq!(
            parse_targets("192.0.2.4/32").unwrap(),
            vec![v4("192.0.2.4")]
        );
    }

    #[test]
    fn ranges_and_lists() {
        assert_eq!(parse_targets("10.0.0.1-50").unwrap().len(), 50);
        assert_eq!(parse_targets("10.0.0.1-10.0.1.1").unwrap().len(), 257);
        let t = parse_targets("10.0.0.9, 10.0.0.2;10.0.0.9\n2001:db8::1 10.0.0.3-4").unwrap();
        assert_eq!(
            t,
            vec![
                v4("10.0.0.2"),
                v4("10.0.0.3"),
                v4("10.0.0.4"),
                v4("10.0.0.9"),
                v4("2001:db8::1")
            ]
        );
    }

    #[test]
    fn bad_targets() {
        assert_eq!(parse_targets("  "), Err(TargetError::Empty));
        assert!(matches!(
            parse_targets("host.example"),
            Err(TargetError::Bad(_))
        ));
        assert!(matches!(
            parse_targets("10.0.0.0/33"),
            Err(TargetError::Bad(_))
        ));
        assert!(matches!(
            parse_targets("2001:db8::/64"),
            Err(TargetError::V6Range(_))
        ));
        assert!(matches!(
            parse_targets("10.0.0.50-10"),
            Err(TargetError::Backwards(_))
        ));
        assert!(matches!(
            parse_targets("10.0.0.1-300"),
            Err(TargetError::Bad(_))
        ));
    }

    #[test]
    fn size_is_capped_before_expanding() {
        assert_eq!(parse_targets("10.0.0.0/16").unwrap().len(), 65534);
        assert!(matches!(
            parse_targets("10.0.0.0/8"),
            Err(TargetError::TooLarge { .. })
        ));
        assert!(matches!(
            parse_targets("10.0.0.0/16 10.1.0.0/24"),
            Err(TargetError::TooLarge { .. })
        ));
        assert!(matches!(
            parse_targets("0.0.0.0-255.255.255.255"),
            Err(TargetError::TooLarge { .. })
        ));
    }

    #[test]
    fn broadcast_address() {
        let b = broadcast_target("10.1.106.0/24").unwrap();
        assert_eq!(b.addr, Ipv4Addr::new(10, 1, 106, 255));
        assert!(b.contains(Ipv4Addr::new(10, 1, 106, 7)));
        assert!(!b.contains(Ipv4Addr::new(10, 1, 107, 7)));
        assert_eq!(
            broadcast_target("192.0.2.77/26").unwrap().addr,
            Ipv4Addr::new(192, 0, 2, 127)
        );
        assert_eq!(
            broadcast_target("192.0.2.255").unwrap(),
            BroadcastTarget {
                addr: Ipv4Addr::new(192, 0, 2, 255),
                subnet: None
            }
        );
        assert!(broadcast_target("192.0.2.0/31").is_err());
        assert!(broadcast_target("10.0.0.0/8").is_err());
        assert!(broadcast_target("224.0.0.1").is_err());
        assert!(broadcast_target("").is_err());
        assert!(broadcast_target("2001:db8::/64").is_err());
    }

    #[test]
    fn neighbors_merge_into_results() {
        let mut r: BTreeMap<IpAddr, HostResult> = BTreeMap::new();
        r.insert(
            v4("192.0.2.1"),
            HostResult::up(v4("192.0.2.1"), "icmp", Some(1.0)),
        );
        r.insert(v4("192.0.2.2"), HostResult::down(v4("192.0.2.2")));
        r.insert(v4("192.0.2.3"), HostResult::down(v4("192.0.2.3")));
        let n = vec![
            ("192.0.2.1".to_string(), "02:00:00:00:00:01".to_string()),
            ("192.0.2.2".to_string(), "02:00:00:00:00:02".to_string()),
            ("192.0.2.3".to_string(), String::new()),
            ("198.51.100.1".to_string(), "02:00:00:00:00:09".to_string()),
            ("fe80::1%en0".to_string(), "02:00:00:00:00:0a".to_string()),
        ];
        let vendor = |m: &str| m.ends_with("01").then(|| "Example Corp".to_string());
        let changed = merge_neighbors(&mut r, &n, |_| false, vendor);
        assert_eq!(changed, vec![v4("192.0.2.1"), v4("192.0.2.2")]);
        let one = &r[&v4("192.0.2.1")];
        assert_eq!(
            (one.method.as_str(), one.vendor.as_str()),
            ("icmp", "Example Corp")
        );
        let two = &r[&v4("192.0.2.2")];
        assert!(two.up && two.method == "arp" && two.vendor.is_empty());
        assert!(!r[&v4("192.0.2.3")].up);
        assert_eq!(r.len(), 3);

        // In scope: ARP-only hosts are added.
        let changed = merge_neighbors(&mut r, &n, |ip| ip.is_ipv4(), |_| None);
        assert_eq!(changed, vec![v4("198.51.100.1")]);
        assert_eq!(r[&v4("198.51.100.1")].method, "arp");
    }

    #[test]
    fn mac_parsing() {
        assert_eq!(
            mac_bytes("02:00:5e:aa:bb:cc"),
            Some(vec![2, 0, 0x5e, 0xaa, 0xbb, 0xcc])
        );
        assert_eq!(mac_bytes("02:00"), None);
        assert_eq!(mac_bytes("zz:00:00:00:00:00"), None);
    }
}
