//! IPv6 Unique Local Addresses (RFC 4193): generate a random `fd00::/8`
//! prefix, list its /64 subnets, and check whether an existing ULA prefix
//! looks hand-picked.

use std::net::Ipv6Addr;

use serde::Serialize;
use sha1::{Digest, Sha1};
use thiserror::Error;

/// Most /64 subnets listed at once.
pub const SUBNET_LIMIT: u32 = 4096;

/// Longest MAC input accepted.
const MAC_MAX: usize = 64;

/// Seconds from the NTP epoch (1900) to the Unix epoch (1970).
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;

/// Errors from the ULA helpers.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UlaError {
    #[error("'{0}' is not a MAC address, for example 00:1a:2b:3c:4d:5e")]
    BadMac(String),
    #[error("enter a ULA prefix, for example fd3c:91e2:7a04::/48")]
    EmptyPrefix,
    #[error("'{0}' is not an IPv6 address")]
    BadPrefix(String),
    #[error("{0} is not a unique local address (fc00::/7)")]
    NotUla(String),
    #[error("'{0}' is not a subnet ID: use hex from 0 to ffff")]
    BadSubnetId(String),
}

/// A generated ULA /48.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UlaPrefix {
    /// The /48, for example `fd3c:91e2:7a04::/48`.
    pub prefix: String,
    /// The 40-bit Global ID as 10 hex digits.
    pub global_id: String,
    /// How the Global ID was made.
    pub method: String,
}

/// One /64 inside a ULA /48.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UlaSubnet {
    /// Subnet ID as 4 hex digits.
    pub subnet_id: String,
    pub cidr: String,
}

/// A run of /64s inside a ULA /48.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UlaSubnets {
    pub prefix: String,
    pub subnets: Vec<UlaSubnet>,
    /// True when the count was cut to stay inside the 65,536 subnet IDs or
    /// [`SUBNET_LIMIT`].
    pub truncated: bool,
}

/// Generate a ULA /48. With `mac`, use the RFC 4193 section 3.2.2 method
/// (SHA-1 of the NTP time and an EUI-64 from the MAC). Without it, take the
/// Global ID from the OS random source.
pub fn generate(mac: Option<&str>) -> Result<UlaPrefix, UlaError> {
    match mac.map(str::trim).filter(|m| !m.is_empty()) {
        Some(m) => {
            let eui = eui64(m)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            let gid = sha1_global_id(ntp_time(now), &eui);
            Ok(build(
                gid,
                "RFC 4193 SHA-1 of the time and an EUI-64 from the MAC",
            ))
        }
        None => {
            let mut gid = [0u8; 5];
            rand::fill(&mut gid);
            Ok(build(gid, "Random (operating system random source)"))
        }
    }
}

fn build(gid: [u8; 5], method: &str) -> UlaPrefix {
    let addr = prefix_addr(gid);
    UlaPrefix {
        prefix: format!("{addr}/48"),
        global_id: gid.iter().map(|b| format!("{b:02x}")).collect(),
        method: method.to_string(),
    }
}

fn prefix_addr(gid: [u8; 5]) -> Ipv6Addr {
    let mut o = [0u8; 16];
    o[0] = 0xfd;
    o[1..6].copy_from_slice(&gid);
    Ipv6Addr::from(o)
}

/// 64-bit NTP timestamp: seconds since 1900 in the high half, fraction in the
/// low half.
fn ntp_time(since_unix: std::time::Duration) -> u64 {
    let secs = since_unix.as_secs().wrapping_add(NTP_UNIX_OFFSET);
    let frac = (u64::from(since_unix.subsec_nanos()) << 32) / 1_000_000_000;
    (secs << 32) | frac
}

/// The low 40 bits of SHA-1(time || EUI-64), as RFC 4193 3.2.2 describes.
fn sha1_global_id(ntp: u64, eui: &[u8; 8]) -> [u8; 5] {
    let mut h = Sha1::new();
    h.update(ntp.to_be_bytes());
    h.update(eui);
    let d = h.finalize();
    let mut gid = [0u8; 5];
    gid.copy_from_slice(&d[15..20]);
    gid
}

/// Modified EUI-64 from a 48-bit MAC: insert ff:fe and flip the U/L bit.
/// Accepts `:`, `-` or `.` separators, or 12 bare hex digits.
fn eui64(mac: &str) -> Result<[u8; 8], UlaError> {
    let bad = || UlaError::BadMac(mac.chars().take(MAC_MAX).collect());
    if mac.len() > MAC_MAX {
        return Err(bad());
    }
    let hex: String = mac
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
        .collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut m = [0u8; 6];
    for (i, b) in m.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| bad())?;
    }
    Ok([m[0] ^ 0x02, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]])
}

/// List `count` /64s of a ULA /48, starting at subnet ID `start` (hex).
pub fn subnets(prefix: &str, start: &str, count: u32) -> Result<UlaSubnets, UlaError> {
    let p = prefix.trim();
    if p.is_empty() {
        return Err(UlaError::EmptyPrefix);
    }
    let addr_part = p.split_once('/').map_or(p, |(a, _)| a).trim();
    let addr: Ipv6Addr = addr_part
        .parse()
        .map_err(|_| UlaError::BadPrefix(addr_part.chars().take(64).collect()))?;
    if (addr.segments()[0] & 0xfe00) != 0xfc00 {
        return Err(UlaError::NotUla(addr.to_string()));
    }
    let start_s = start.trim();
    let first = if start_s.is_empty() {
        0
    } else {
        let digits = start_s.trim_start_matches("0x");
        if digits.is_empty() || digits.len() > 4 {
            return Err(UlaError::BadSubnetId(start_s.chars().take(16).collect()));
        }
        u32::from_str_radix(digits, 16)
            .map_err(|_| UlaError::BadSubnetId(start_s.chars().take(16).collect()))?
    };
    let wanted = count.max(1);
    let room = 0x1_0000 - first;
    let n = wanted.min(room).min(SUBNET_LIMIT);

    let mut seg = addr.segments();
    seg[3..].fill(0);
    let base = Ipv6Addr::from(seg);
    let list = (first..first + n)
        .map(|id| {
            let mut s = seg;
            s[3] = id as u16;
            UlaSubnet {
                subnet_id: format!("{id:04x}"),
                cidr: format!("{}/64", Ipv6Addr::from(s)),
            }
        })
        .collect();
    Ok(UlaSubnets {
        prefix: format!("{base}/48"),
        subnets: list,
        truncated: n < wanted,
    })
}

/// Notes for an address in fc00::/7: the unassigned L=0 half, and Global IDs
/// that were clearly typed by hand rather than generated.
pub fn notes(addr: Ipv6Addr) -> Vec<String> {
    let o = addr.octets();
    if (o[0] & 0xfe) != 0xfc {
        return Vec::new();
    }
    if o[0] == 0xfc {
        return vec![
            "fc00::/8 (L bit 0) has no assignment method defined. Locally generated ULAs use fd00::/8."
                .to_string(),
        ];
    }
    let gid: [u8; 5] = o[1..6].try_into().unwrap_or_default();
    match hand_picked(&gid) {
        Some(why) => vec![format!(
            "This Global ID looks hand-picked ({why}), not random. RFC 4193 asks for a random one so that networks joined later (a merger, a VPN to a partner) do not collide. Generate one on the IPv6 ULA tab."
        )],
        None => Vec::new(),
    }
}

/// Why a Global ID looks chosen by a person, if it does.
fn hand_picked(gid: &[u8; 5]) -> Option<&'static str> {
    let hex: String = gid.iter().map(|b| format!("{b:02x}")).collect();
    if gid.iter().all(|&b| b == 0) {
        return Some("all zeros");
    }
    if gid.iter().all(|&b| b == gid[0]) {
        return Some("one byte repeated");
    }
    if gid.windows(3).any(|w| w == [0, 0, 0]) {
        return Some("a long run of zeros");
    }
    // Hex digits that count up or down (fd12:3456:789a, fd01:2345:6789).
    let digits: Vec<i32> = hex
        .chars()
        .filter_map(|c| c.to_digit(16))
        .map(|d| d as i32)
        .collect();
    let steps: Vec<i32> = digits.windows(2).map(|w| w[1] - w[0]).collect();
    let run = steps.iter().filter(|&&s| s == 1).count();
    let down = steps.iter().filter(|&&s| s == -1).count();
    if run >= 6 || down >= 6 {
        return Some("counting digits");
    }
    const WORDS: [&str; 10] = [
        "dead", "beef", "cafe", "babe", "face", "c0de", "abcd", "f00d", "feed", "1234",
    ];
    if WORDS.iter().any(|w| hex.contains(w)) {
        return Some("a familiar hex pattern");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_prefix_is_fd_48() {
        let p = generate(None).unwrap();
        assert!(p.prefix.starts_with("fd"));
        assert!(p.prefix.ends_with("::/48") || p.prefix.ends_with("/48"));
        assert_eq!(p.global_id.len(), 10);
        let addr: Ipv6Addr = p.prefix.trim_end_matches("/48").parse().unwrap();
        assert_eq!(addr.octets()[0], 0xfd);
        assert_eq!(&addr.octets()[6..], &[0u8; 10]);
    }

    #[test]
    fn two_random_prefixes_differ() {
        assert_ne!(
            generate(None).unwrap().global_id,
            generate(None).unwrap().global_id
        );
    }

    #[test]
    fn eui64_flips_ul_bit() {
        assert_eq!(
            eui64("00:1a:2b:3c:4d:5e").unwrap(),
            [0x02, 0x1a, 0x2b, 0xff, 0xfe, 0x3c, 0x4d, 0x5e]
        );
        assert_eq!(
            eui64("001a.2b3c.4d5e").unwrap(),
            eui64("00-1A-2B-3C-4D-5E").unwrap()
        );
        assert!(eui64("00:1a:2b").is_err());
        assert!(eui64("zz:1a:2b:3c:4d:5e").is_err());
        assert!(eui64(&"a".repeat(500)).is_err());
    }

    #[test]
    fn sha1_method_is_low_40_bits() {
        let eui = eui64("00:1a:2b:3c:4d:5e").unwrap();
        let ntp = 0x1234_5678_9abc_def0u64;
        let mut h = Sha1::new();
        h.update(ntp.to_be_bytes());
        h.update(eui);
        let d = h.finalize();
        assert_eq!(
            sha1_global_id(ntp, &eui),
            [d[15], d[16], d[17], d[18], d[19]]
        );
        let p = generate(Some("00:1a:2b:3c:4d:5e")).unwrap();
        assert!(p.method.contains("SHA-1"));
        assert!(generate(Some("not a mac")).is_err());
        // Blank MAC falls back to random.
        assert!(generate(Some("  ")).unwrap().method.starts_with("Random"));
    }

    #[test]
    fn ntp_time_offset() {
        let t = ntp_time(std::time::Duration::from_millis(500));
        assert_eq!(t >> 32, NTP_UNIX_OFFSET);
        assert_eq!(t & 0xffff_ffff, 1 << 31);
    }

    #[test]
    fn lists_64s() {
        let r = subnets("fd3c:91e2:7a04::/48", "", 3).unwrap();
        assert_eq!(r.prefix, "fd3c:91e2:7a04::/48");
        let c: Vec<_> = r.subnets.iter().map(|s| s.cidr.as_str()).collect();
        assert_eq!(
            c,
            [
                "fd3c:91e2:7a04::/64",
                "fd3c:91e2:7a04:1::/64",
                "fd3c:91e2:7a04:2::/64"
            ]
        );
        assert!(!r.truncated);
        let r = subnets("fd3c:91e2:7a04:55::1", "0x100", 2).unwrap();
        assert_eq!(r.subnets[0].subnet_id, "0100");
        assert_eq!(r.subnets[1].cidr, "fd3c:91e2:7a04:101::/64");
    }

    #[test]
    fn subnet_list_is_bounded() {
        let r = subnets("fd3c:91e2:7a04::/48", "fffe", 10).unwrap();
        assert_eq!(r.subnets.len(), 2);
        assert!(r.truncated);
        let r = subnets("fd3c:91e2:7a04::/48", "0", 100_000).unwrap();
        assert_eq!(r.subnets.len(), SUBNET_LIMIT as usize);
        assert!(r.truncated);
    }

    #[test]
    fn subnet_errors() {
        assert_eq!(subnets(" ", "", 1), Err(UlaError::EmptyPrefix));
        assert!(matches!(
            subnets("2001:db8::/48", "", 1),
            Err(UlaError::NotUla(_))
        ));
        assert!(matches!(
            subnets("nope", "", 1),
            Err(UlaError::BadPrefix(_))
        ));
        assert!(matches!(
            subnets("fd3c:91e2:7a04::/48", "10000", 1),
            Err(UlaError::BadSubnetId(_))
        ));
        assert!(matches!(
            subnets("fd3c:91e2:7a04::/48", "xyz", 1),
            Err(UlaError::BadSubnetId(_))
        ));
    }

    #[test]
    fn notes_flag_hand_picked() {
        let n = |s: &str| notes(s.parse().unwrap());
        assert!(n("2001:db8::1").is_empty());
        assert!(n("fd3c:91e2:7a04::1").is_empty());
        assert!(n("fc00::1")[0].contains("L bit 0"));
        assert!(n("fd00::1")[0].contains("all zeros"));
        assert!(n("fd12:3456:789a::")[0].contains("counting"));
        assert!(n("fd01:2345:6789::")[0].contains("counting"));
        assert!(n("fdaa:aaaa:aaaa::")[0].contains("repeated"));
        assert!(n("fd10:0:0::")[0].contains("zeros"));
        assert!(n("fdde:adbe:ef00::")[0].contains("familiar"));
    }
}
