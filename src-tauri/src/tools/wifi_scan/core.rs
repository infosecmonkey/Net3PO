//! Turns raw scan entries from the OS into analyzed networks: band, primary
//! channel, real channel width from the operation elements, security, Wi-Fi
//! generation, streams, max PHY rate, load and roaming features. Pure code;
//! the platform modules only collect `RawBss` values.

use serde::Serialize;

use super::ie::{self, Element, Ies};
use crate::tools::wireless::channels::{self, Band, Domain};
use crate::tools::wireless::rates::{self, Phy, RateQuery};

/// Most networks kept from one scan.
pub const MAX_NETWORKS: usize = 2000;

/// One scan entry as the OS reports it.
#[derive(Debug, Clone, Default)]
pub struct RawBss {
    pub ssid: Option<String>,
    pub bssid: Option<[u8; 6]>,
    pub rssi_dbm: i32,
    pub noise_dbm: Option<i32>,
    pub freq_mhz: Option<u32>,
    pub channel: Option<u32>,
    pub band: Option<&'static str>,
    pub width_mhz: Option<u32>,
    /// Raw information elements, when the OS gives them.
    pub ies: Option<Vec<u8>>,
    /// Privacy bit of the capability field, for WEP detection.
    pub privacy: Option<bool>,
    /// Security text from the OS when there are no elements (Linux).
    pub security: Option<String>,
    pub beacon_interval: Option<u16>,
    /// The signal was converted from a percentage.
    pub signal_approx: bool,
    pub connected: bool,
}

/// An analyzed network (one BSSID).
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Bss {
    pub ssid: String,
    pub hidden: bool,
    pub bssid: String,
    pub vendor: Option<String>,
    /// Locally administered BSSID: usually an extra SSID on an AP.
    pub virtual_bssid: bool,
    pub rssi_dbm: i32,
    pub noise_dbm: Option<i32>,
    pub snr_db: Option<i32>,
    pub signal_approx: bool,
    pub band: &'static str,
    pub freq_mhz: Option<u32>,
    pub channel: u32,
    pub width_mhz: u32,
    pub center_channel: u32,
    pub low_channel: u32,
    pub high_channel: u32,
    pub security: String,
    pub akm: Vec<String>,
    pub ciphers: Vec<String>,
    pub pmf: Option<&'static str>,
    pub generation: Option<&'static str>,
    pub streams: Option<u8>,
    pub max_rate_mbps: Option<f64>,
    pub min_basic_rate: Option<f64>,
    pub country: Option<String>,
    pub stations: Option<u16>,
    pub utilization_pct: Option<f64>,
    pub roaming: Vec<&'static str>,
    pub wps: bool,
    pub beacon_interval: Option<u16>,
    pub connected: bool,
    pub elements: Vec<Element>,
}

/// Band of a center frequency.
pub fn band_of(freq: u32) -> Option<&'static str> {
    match freq {
        2400..=2500 => Some("2.4"),
        4900..=5925 => Some("5"),
        5926..=7125 => Some("6"),
        _ => None,
    }
}

/// Channel number of a 20 MHz center frequency.
pub fn channel_of(freq: u32) -> Option<u32> {
    match freq {
        2484 => Some(14),
        2412..=2472 => Some((freq - 2407) / 5),
        4900..=5925 => Some((freq - 5000) / 5),
        5935 => Some(2),
        5926..=7125 => Some((freq - 5950) / 5),
        _ => None,
    }
}

fn mac_str(b: &[u8; 6]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Parse "aa:bb:cc:dd:ee:ff" or "aa-bb-...".
pub fn parse_bssid(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (o, p) in out.iter_mut().zip(parts) {
        if p.len() != 2 {
            return None;
        }
        *o = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

/// Width and center channel from the operation elements.
fn width_center(band: &str, primary: u32, ies: &Ies) -> Option<(u32, u32)> {
    if band == "6" {
        if let Some(e) = ies.eht
            && e.width == 4
        {
            return Some((320, u32::from(e.ccfs1)));
        }
        let s = ies.six?;
        return Some(match s.width {
            0 => (20, primary),
            1 => (40, u32::from(s.ccfs0)),
            2 => (80, u32::from(s.ccfs0)),
            _ if s.ccfs1 != 0 && s.ccfs1.abs_diff(s.ccfs0) == 8 => (160, u32::from(s.ccfs1)),
            _ if s.ccfs1 == 0 => (160, u32::from(s.ccfs0)),
            _ => (80, u32::from(s.ccfs0)),
        });
    }
    let mut out = None;
    if let Some(h) = ies.ht {
        out = Some(match h.secondary {
            1 => (40, primary + 2),
            -1 if primary > 2 => (40, primary - 2),
            _ => (20, primary),
        });
    }
    if band == "5"
        && let Some(v) = ies.vht
    {
        let (s0, s1) = (u32::from(v.seg0), u32::from(v.seg1));
        match v.width {
            1 if s1 == 0 => out = Some((80, s0)),
            1 if s1.abs_diff(s0) == 8 => out = Some((160, s1)),
            1 | 3 => out = Some((80, s0)), // 80+80 shown as its primary 80
            2 => out = Some((160, s0)),
            _ => {}
        }
    }
    out
}

/// Center channel of the standard bonded channel that holds `primary`, for
/// when only the width is known (no elements).
fn center_for(band: &str, primary: u32, width: u32) -> u32 {
    if width <= 20 {
        return primary;
    }
    if band == "2.4" {
        return if primary <= 7 {
            primary + 2
        } else {
            primary.saturating_sub(2)
        };
    }
    let b = if band == "6" { Band::G6 } else { Band::G5 };
    let Ok(p16) = u16::try_from(primary) else {
        return primary;
    };
    channels::plan(b, Domain::Fcc, width)
        .ok()
        .and_then(|p| p.bonded.into_iter().find(|c| c.channels.contains(&p16)))
        .map_or(primary, |c| u32::from(c.center_channel))
}

fn span(band: &str, center: u32, width: u32) -> (u32, u32) {
    if width <= 20 {
        return (center, center);
    }
    let half = if band == "2.4" {
        2
    } else {
        (width / 20 - 1) * 2
    };
    (center.saturating_sub(half), center + half)
}

struct Security {
    label: String,
    akm: Vec<String>,
    ciphers: Vec<String>,
    pmf: Option<&'static str>,
    ft: bool,
}

fn security(ies: &Ies, privacy: Option<bool>) -> Security {
    let Some(r) = &ies.rsn else {
        let label = if ies.wpa1 {
            "WPA"
        } else if privacy == Some(true) {
            "WEP"
        } else {
            "Open"
        };
        return Security {
            label: label.into(),
            akm: vec![],
            ciphers: vec![],
            pmf: None,
            ft: false,
        };
    };
    let has = |types: &[u32]| {
        r.akm
            .iter()
            .any(|a| a >> 8 == ie::IEEE_OUI && types.contains(&(a & 0xff)))
    };
    let psk = has(&[2, 4, 6]);
    let sae = has(&[8, 9, 24, 25]);
    let dot1x = has(&[1, 3, 5]);
    let suite_b = has(&[11, 12, 13]);
    let mut parts: Vec<String> = Vec::new();
    if has(&[18]) {
        parts.push("OWE (Enhanced Open)".into());
    }
    if suite_b {
        parts.push("WPA3-Enterprise 192-bit".into());
    } else if dot1x {
        let wpa3_only = r.mfpr && !has(&[1, 3]);
        parts.push(
            if wpa3_only {
                "WPA3-Enterprise"
            } else {
                "WPA2-Enterprise"
            }
            .into(),
        );
    }
    match (psk, sae) {
        (true, true) => parts.push("WPA2/WPA3-Personal".into()),
        (false, true) => parts.push("WPA3-Personal".into()),
        (true, false) => parts.push(
            if ies.wpa1 {
                "WPA/WPA2-Personal"
            } else {
                "WPA2-Personal"
            }
            .into(),
        ),
        _ => {}
    }
    if parts.is_empty() {
        parts.push("RSN".into());
    }
    Security {
        label: parts.join(", "),
        akm: r.akm.iter().map(|a| ie::akm_name(*a)).collect(),
        ciphers: r.pairwise.iter().map(|c| ie::cipher_name(*c)).collect(),
        pmf: Some(if r.mfpr {
            "required"
        } else if r.mfpc {
            "optional"
        } else {
            "off"
        }),
        ft: has(&[3, 4, 9, 13, 25]),
    }
}

fn max_rate(phy: Phy, width: u32, nss: u8) -> Option<f64> {
    let width = match phy {
        Phy::Ht => width.min(40),
        Phy::Vht | Phy::He => width.min(160),
        Phy::Eht => width,
    };
    let gi_ns = if matches!(phy, Phy::Ht | Phy::Vht) {
        400
    } else {
        800
    };
    let t = rates::table(&RateQuery {
        phy,
        width_mhz: width,
        nss: u32::from(nss),
        gi_ns,
    })
    .ok()?;
    t.rows
        .iter()
        .filter(|r| r.valid)
        .map(|r| r.rate_mbps)
        .reduce(f64::max)
}

/// Pretty security text from a Linux NetworkManager field like "WPA2 WPA3".
fn nm_security(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() || s == "--" {
        return "Open".into();
    }
    let has = |w: &str| s.split_whitespace().any(|x| x == w);
    let ent = has("802.1X");
    let mut out = Vec::new();
    if has("OWE") {
        out.push("OWE (Enhanced Open)".to_string());
    }
    match (has("WPA2") || has("WPA1"), has("WPA3"), ent) {
        (true, true, false) => out.push("WPA2/WPA3-Personal".into()),
        (false, true, false) => out.push("WPA3-Personal".into()),
        (true, false, false) => out.push("WPA2-Personal".into()),
        (_, true, true) => out.push("WPA3-Enterprise".into()),
        (_, false, true) => out.push("WPA2-Enterprise".into()),
        _ => {}
    }
    if has("WEP") {
        out.push("WEP".into());
    }
    if out.is_empty() {
        s.to_string()
    } else {
        out.join(", ")
    }
}

/// Analyze one raw entry. `vendor` maps a BSSID to its OUI vendor.
pub fn analyze(raw: &RawBss, vendor: &dyn Fn(&[u8; 6]) -> Option<String>) -> Bss {
    let ies = raw.ies.as_deref().map(ie::parse).unwrap_or_default();
    let have_ies = raw.ies.as_ref().is_some_and(|v| !v.is_empty());
    let band = raw
        .band
        .or_else(|| raw.freq_mhz.and_then(band_of))
        .unwrap_or(if raw.channel.unwrap_or(0) <= 14 {
            "2.4"
        } else {
            "5"
        });
    let mut channel = raw
        .channel
        .or_else(|| raw.freq_mhz.and_then(channel_of))
        .unwrap_or(0);
    if channel == 0 {
        channel = ies
            .ht
            .map(|h| u32::from(h.primary))
            .or(ies.six.map(|s| u32::from(s.primary)))
            .or(ies.ds_channel.map(u32::from))
            .unwrap_or(0);
    }
    let (width_mhz, center_channel) = width_center(band, channel, &ies)
        .or(raw.width_mhz.map(|w| (w, center_for(band, channel, w))))
        .unwrap_or((20, channel));
    let (low_channel, high_channel) = span(band, center_channel, width_mhz);

    let ssid_text = raw.ssid.clone().or_else(|| {
        ies.ssid
            .as_ref()
            .map(|s| String::from_utf8_lossy(s).into_owned())
    });
    let hidden = ssid_text
        .as_ref()
        .is_none_or(|s| s.trim_matches('\0').is_empty());
    let ssid: String = ssid_text
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();

    let sec = if have_ies {
        security(&ies, raw.privacy)
    } else {
        Security {
            label: raw
                .security
                .as_deref()
                .map(nm_security)
                .unwrap_or_else(|| "Unknown".into()),
            akm: vec![],
            ciphers: vec![],
            pmf: None,
            ft: false,
        }
    };

    let (generation, phy, streams) = if !have_ies {
        (None, None, None)
    } else if ies.eht_cap || ies.eht.is_some() {
        (
            Some("Wi-Fi 7"),
            Some(Phy::Eht),
            ies.he_streams.or(ies.vht_streams).or(ies.ht_streams),
        )
    } else if ies.he_cap || ies.he_op {
        (
            Some(if band == "6" { "Wi-Fi 6E" } else { "Wi-Fi 6" }),
            Some(Phy::He),
            ies.he_streams.or(ies.vht_streams).or(ies.ht_streams),
        )
    } else if ies.vht_cap || ies.vht.is_some() {
        (
            Some("Wi-Fi 5"),
            Some(Phy::Vht),
            ies.vht_streams.or(ies.ht_streams),
        )
    } else if ies.ht_cap || ies.ht.is_some() {
        (Some("Wi-Fi 4"), Some(Phy::Ht), ies.ht_streams)
    } else if band == "5" {
        (Some("802.11a"), None, None)
    } else if ies.rates.iter().any(|r| *r > 11.0) {
        (Some("802.11g"), None, None)
    } else {
        (Some("802.11b"), None, None)
    };
    let max_rate_mbps = match (phy, streams) {
        (Some(p), Some(n)) if n > 0 => max_rate(p, width_mhz, n),
        _ => ies.rates.iter().copied().reduce(f64::max),
    };

    let mut roaming = Vec::new();
    if ies.rm_enabled {
        roaming.push("802.11k");
    }
    if ies.bss_transition {
        roaming.push("802.11v");
    }
    if ies.mobility_domain || sec.ft {
        roaming.push("802.11r");
    }

    let snr_db = raw
        .noise_dbm
        .filter(|n| *n < 0 && *n > -130)
        .map(|n| raw.rssi_dbm - n);
    Bss {
        ssid,
        hidden,
        bssid: raw.bssid.as_ref().map(mac_str).unwrap_or_default(),
        vendor: raw.bssid.as_ref().and_then(vendor),
        virtual_bssid: raw.bssid.is_some_and(|b| b[0] & 0x02 != 0),
        rssi_dbm: raw.rssi_dbm.clamp(-120, 0),
        noise_dbm: raw.noise_dbm.filter(|n| *n < 0 && *n > -130),
        snr_db,
        signal_approx: raw.signal_approx,
        band,
        freq_mhz: raw.freq_mhz,
        channel,
        width_mhz,
        center_channel,
        low_channel,
        high_channel,
        security: sec.label,
        akm: sec.akm,
        ciphers: sec.ciphers,
        pmf: sec.pmf,
        generation,
        streams,
        max_rate_mbps,
        min_basic_rate: ies.basic_rates.iter().copied().reduce(f64::min),
        country: ies.country.clone(),
        stations: ies.stations,
        utilization_pct: ies
            .utilization
            .map(|u| (f64::from(u) * 1000.0 / 255.0).round() / 10.0),
        roaming,
        wps: ies.wps,
        beacon_interval: raw.beacon_interval,
        connected: raw.connected,
        elements: ies.elements,
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Signal from a NetworkManager percentage, inverting NM's own mapping
/// (-100 dBm = 0 percent, -40 dBm = 100 percent).
pub fn percent_to_dbm(p: u32) -> i32 {
    -100 + (p.min(100) as i32 * 60) / 100
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Split one `nmcli -t -e yes` line on unescaped colons.
fn split_terse(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut esc = false;
    for c in line.chars() {
        if esc {
            if let Some(l) = out.last_mut() {
                l.push(c);
            }
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == ':' {
            out.push(String::new());
        } else if let Some(l) = out.last_mut() {
            l.push(c);
        }
    }
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Fields asked of nmcli, in order.
pub const NM_FIELDS: &str = "IN-USE,SSID,BSSID,FREQ,CHAN,SIGNAL,SECURITY,BANDWIDTH";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// Parse `nmcli -t -e yes -f IN-USE,SSID,BSSID,FREQ,CHAN,SIGNAL,SECURITY[,BANDWIDTH] dev wifi list`.
pub fn parse_nmcli(out: &str) -> Vec<RawBss> {
    out.lines()
        .take(MAX_NETWORKS)
        .filter_map(|line| {
            let f = split_terse(line);
            if f.len() < 7 {
                return None;
            }
            let num = |s: &str| {
                s.split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u32>().ok())
            };
            let freq = num(&f[3]);
            Some(RawBss {
                connected: f[0].trim() == "*",
                ssid: Some(f[1].clone()).filter(|s| !s.is_empty() && s != "--"),
                bssid: parse_bssid(&f[2]),
                freq_mhz: freq,
                channel: num(&f[4]),
                rssi_dbm: percent_to_dbm(num(&f[5]).unwrap_or(0)),
                signal_approx: true,
                security: Some(f[6].clone()),
                width_mhz: f.get(7).and_then(|w| num(w)),
                band: freq.and_then(band_of),
                ..Default::default()
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::ie::tests::{el, rsn};
    use super::*;

    fn none(_: &[u8; 6]) -> Option<String> {
        None
    }

    fn raw(freq: u32, ies: Vec<u8>) -> RawBss {
        RawBss {
            ssid: Some("Lab".into()),
            bssid: Some([0x02, 0, 0x5e, 0, 0x53, 1]),
            rssi_dbm: -60,
            noise_dbm: Some(-95),
            freq_mhz: Some(freq),
            ies: Some(ies),
            ..Default::default()
        }
    }

    #[test]
    fn five_ghz_wifi6_80mhz() {
        let mut d = el(
            45,
            &[
                0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        );
        d.extend(el(61, &[36, 0x05, 0, 0, 0]));
        let mut vht = vec![0u8; 12];
        vht[4..6].copy_from_slice(&0xfffau16.to_le_bytes());
        d.extend(el(191, &vht));
        d.extend(el(192, &[1, 42, 0]));
        let mut he = vec![35u8];
        he.extend([0u8; 17]);
        he.extend(0xfffau16.to_le_bytes());
        d.extend(el(255, &he));
        d.extend(el(48, &rsn(&[2, 8], 0x0080)));
        d.extend(el(70, &[0; 5]));
        d.extend(el(54, &[0, 0, 0]));
        let b = analyze(&raw(5180, d), &none);
        assert_eq!(
            (b.band, b.channel, b.width_mhz, b.center_channel),
            ("5", 36, 80, 42)
        );
        assert_eq!((b.low_channel, b.high_channel), (36, 48));
        assert_eq!(b.generation, Some("Wi-Fi 6"));
        assert_eq!(b.streams, Some(2));
        assert_eq!(b.max_rate_mbps, Some(1201.0));
        assert_eq!(b.security, "WPA2/WPA3-Personal");
        assert_eq!(b.pmf, Some("optional"));
        assert_eq!(b.roaming, vec!["802.11k", "802.11r"]);
        assert_eq!(b.snr_db, Some(35));
        assert!(b.virtual_bssid);
        assert_eq!(b.bssid, "02:00:5E:00:53:01");
    }

    #[test]
    fn six_ghz_and_160() {
        let he = vec![36u8, 0, 0, 0x02, 0, 0xfc, 0xff, 37, 3, 39, 47, 6];
        let mut d = el(255, &he);
        d.extend(el(48, &rsn(&[8], 0x00c0)));
        let b = analyze(&raw(6135, d), &none);
        assert_eq!(
            (b.band, b.channel, b.width_mhz, b.center_channel),
            ("6", 37, 160, 47)
        );
        assert_eq!((b.low_channel, b.high_channel), (33, 61));
        assert_eq!(b.generation, Some("Wi-Fi 6E"));
        assert_eq!(b.security, "WPA3-Personal");
        assert_eq!(b.pmf, Some("required"));
        // 5 GHz 160 via VHT seg1.
        let mut d = el(61, &[100, 0x05, 0, 0, 0]);
        d.extend(el(192, &[1, 106, 114]));
        let b = analyze(&raw(5500, d), &none);
        assert_eq!(
            (b.width_mhz, b.center_channel, b.low_channel, b.high_channel),
            (160, 114, 100, 128)
        );
        assert_eq!(b.generation, Some("Wi-Fi 5"));
    }

    #[test]
    fn legacy_open_wep_and_24() {
        let d = el(1, &[0x82, 0x84, 0x8b, 0x96]);
        let b = analyze(&raw(2437, d.clone()), &none);
        assert_eq!((b.band, b.channel, b.width_mhz), ("2.4", 6, 20));
        assert_eq!(b.generation, Some("802.11b"));
        assert_eq!(b.security, "Open");
        assert_eq!(b.min_basic_rate, Some(1.0));
        let mut r = raw(2437, d);
        r.privacy = Some(true);
        assert_eq!(analyze(&r, &none).security, "WEP");
        // 2.4 GHz HT40 below.
        let d = el(61, &[6, 0x07, 0, 0, 0]);
        let b = analyze(&raw(2437, d), &none);
        assert_eq!(
            (b.width_mhz, b.center_channel, b.low_channel, b.high_channel),
            (40, 4, 2, 6)
        );
        // Enterprise.
        let b = analyze(&raw(5180, el(48, &rsn(&[1], 0))), &none);
        assert_eq!(b.security, "WPA2-Enterprise");
        let b = analyze(&raw(5180, el(48, &rsn(&[5], 0x00c0))), &none);
        assert_eq!(b.security, "WPA3-Enterprise");
        let b = analyze(&raw(5180, el(48, &rsn(&[12], 0x00c0))), &none);
        assert_eq!(b.security, "WPA3-Enterprise 192-bit");
    }

    #[test]
    fn hidden_and_vendor() {
        let mut r = raw(5180, vec![]);
        r.ssid = None;
        let v = |_: &[u8; 6]| Some("Example Corp".to_string());
        let b = analyze(&r, &v);
        assert!(b.hidden);
        assert_eq!(b.vendor.as_deref(), Some("Example Corp"));
        assert_eq!(b.security, "Unknown");
        assert_eq!(b.generation, None);
        // Width only, as macOS reports without location access.
        let r = RawBss {
            channel: Some(44),
            band: Some("5"),
            width_mhz: Some(80),
            ..Default::default()
        };
        let b = analyze(&r, &none);
        assert_eq!(
            (b.center_channel, b.low_channel, b.high_channel),
            (42, 36, 48)
        );
        let r = RawBss {
            channel: Some(37),
            band: Some("6"),
            width_mhz: Some(160),
            ..Default::default()
        };
        assert_eq!(analyze(&r, &none).center_channel, 47);
    }

    #[test]
    fn frequencies() {
        assert_eq!(channel_of(2412), Some(1));
        assert_eq!(channel_of(2484), Some(14));
        assert_eq!(channel_of(5825), Some(165));
        assert_eq!(channel_of(5955), Some(1));
        assert_eq!(channel_of(5935), Some(2));
        assert_eq!(channel_of(7115), Some(233));
        assert_eq!(band_of(5955), Some("6"));
        assert_eq!(band_of(900), None);
        assert_eq!(percent_to_dbm(100), -40);
        assert_eq!(percent_to_dbm(50), -70);
        assert_eq!(
            parse_bssid("02-00-5e-00-53-01"),
            Some([2, 0, 0x5e, 0, 0x53, 1])
        );
        assert_eq!(parse_bssid("02:00:5e"), None);
    }

    #[test]
    fn nmcli() {
        let out = "*:Lab\\:5G:02\\:00\\:5E\\:00\\:53\\:01:5180 MHz:36:72:WPA2 WPA3:80 MHz\n\
                   :::5500 MHz:100:30::20 MHz\n\
                   :Corp:02\\:00\\:5E\\:00\\:53\\:02:2437 MHz:6:55:WPA2 802.1X\n\
                   short:line\n";
        let v = parse_nmcli(out);
        assert_eq!(v.len(), 3);
        assert!(v[0].connected);
        assert_eq!(v[0].ssid.as_deref(), Some("Lab:5G"));
        assert_eq!(v[0].bssid, Some([2, 0, 0x5e, 0, 0x53, 1]));
        assert_eq!(
            (v[0].freq_mhz, v[0].channel, v[0].width_mhz),
            (Some(5180), Some(36), Some(80))
        );
        assert_eq!(v[0].rssi_dbm, -57);
        let b = analyze(&v[0], &none);
        assert_eq!(b.security, "WPA2/WPA3-Personal");
        assert!(b.signal_approx);
        assert!(v[1].ssid.is_none() && v[1].bssid.is_none());
        assert_eq!(analyze(&v[1], &none).security, "Open");
        assert_eq!(analyze(&v[2], &none).security, "WPA2-Enterprise");
    }
}
