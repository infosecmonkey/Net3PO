//! Parser for 802.11 information elements, the tagged fields that follow the
//! fixed part of a beacon or probe response. Input comes from the air via the
//! OS, so every read is bounds checked and truncated elements are skipped.

use serde::Serialize;

/// The IEEE 802.11 OUI, 00-0F-AC, used in RSN suite selectors.
pub const IEEE_OUI: u32 = 0x000fac;

/// Most bytes of element data looked at for one BSS.
pub const MAX_IE_BYTES: usize = 8192;

/// HT Operation: primary channel and where the secondary 20 MHz sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtOp {
    pub primary: u8,
    /// +1 above the primary, -1 below, 0 none.
    pub secondary: i8,
}

/// VHT Operation channel fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhtOp {
    pub width: u8,
    pub seg0: u8,
    pub seg1: u8,
}

/// 6 GHz Operation Information inside HE Operation, or EHT Operation
/// Information. `width` is the raw code from the element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WideOp {
    pub primary: u8,
    pub width: u8,
    pub ccfs0: u8,
    pub ccfs1: u8,
}

/// RSN element (WPA2 and WPA3). Suites are OUI << 8 | type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rsn {
    pub group: Option<u32>,
    pub pairwise: Vec<u32>,
    pub akm: Vec<u32>,
    pub mfpr: bool,
    pub mfpc: bool,
}

/// One element as listed in the details view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Element {
    pub id: u8,
    pub ext: Option<u8>,
    pub name: &'static str,
    pub len: usize,
}

/// What the analyzer needs from the elements.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Ies {
    pub ssid: Option<Vec<u8>>,
    pub ds_channel: Option<u8>,
    pub country: Option<String>,
    pub rates: Vec<f64>,
    pub basic_rates: Vec<f64>,
    pub ht_cap: bool,
    pub ht_streams: Option<u8>,
    pub ht: Option<HtOp>,
    pub vht_cap: bool,
    pub vht_streams: Option<u8>,
    pub vht: Option<VhtOp>,
    pub he_cap: bool,
    pub he_streams: Option<u8>,
    pub he_op: bool,
    pub six: Option<WideOp>,
    pub eht_cap: bool,
    pub eht: Option<WideOp>,
    pub rsn: Option<Rsn>,
    pub wpa1: bool,
    pub wps: bool,
    pub stations: Option<u16>,
    pub utilization: Option<u8>,
    pub mobility_domain: bool,
    pub rm_enabled: bool,
    pub bss_transition: bool,
    pub elements: Vec<Element>,
    pub truncated: bool,
}

fn name(id: u8, ext: Option<u8>) -> &'static str {
    match (id, ext) {
        (0, _) => "SSID",
        (1, _) => "Supported Rates",
        (3, _) => "DS Parameter Set",
        (5, _) => "TIM",
        (7, _) => "Country",
        (11, _) => "BSS Load",
        (32, _) => "Power Constraint",
        (35, _) => "TPC Report",
        (37, _) => "Channel Switch Announcement",
        (42, _) => "ERP",
        (45, _) => "HT Capabilities",
        (48, _) => "RSN",
        (50, _) => "Extended Supported Rates",
        (54, _) => "Mobility Domain (802.11r)",
        (59, _) => "Supported Operating Classes",
        (61, _) => "HT Operation",
        (70, _) => "RM Enabled Capabilities (802.11k)",
        (71, _) => "Multiple BSSID",
        (74, _) => "Overlapping BSS Scan Parameters",
        (107, _) => "Interworking",
        (108, _) => "Advertisement Protocol",
        (111, _) => "Roaming Consortium",
        (127, _) => "Extended Capabilities",
        (191, _) => "VHT Capabilities",
        (192, _) => "VHT Operation",
        (195, _) => "VHT Transmit Power Envelope",
        (201, _) => "Reduced Neighbor Report",
        (221, _) => "Vendor Specific",
        (244, _) => "RSN Extension",
        (255, Some(35)) => "HE Capabilities",
        (255, Some(36)) => "HE Operation",
        (255, Some(38)) => "MU EDCA Parameter Set",
        (255, Some(39)) => "Spatial Reuse Parameter Set",
        (255, Some(55)) => "Multiple BSSID Configuration",
        (255, Some(59)) => "HE 6 GHz Band Capabilities",
        (255, Some(106)) => "EHT Operation",
        (255, Some(107)) => "Multi-Link",
        (255, Some(108)) => "EHT Capabilities",
        (255, _) => "Extension",
        _ => "Other",
    }
}

fn u16le(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// Spatial streams from a VHT or HE MCS map: two bits per stream, 3 = none.
fn streams_from_map(map: u16) -> Option<u8> {
    (0..8u8)
        .rev()
        .find(|i| (map >> (2 * i)) & 3 != 3)
        .map(|i| i + 1)
}

fn suite(b: &[u8], i: usize) -> Option<u32> {
    let s = b.get(i..i + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn parse_rsn(b: &[u8]) -> Rsn {
    // Version (2), group suite (4), pairwise count + list, AKM count + list, caps.
    let mut r = Rsn {
        group: suite(b, 2),
        ..Default::default()
    };
    let mut i = 6;
    let Some(n) = u16le(b, i) else { return r };
    i += 2;
    for _ in 0..n.min(16) {
        match suite(b, i) {
            Some(s) => r.pairwise.push(s),
            None => return r,
        }
        i += 4;
    }
    let Some(n) = u16le(b, i) else { return r };
    i += 2;
    for _ in 0..n.min(16) {
        match suite(b, i) {
            Some(s) => r.akm.push(s),
            None => return r,
        }
        i += 4;
    }
    if let Some(caps) = u16le(b, i) {
        r.mfpr = caps & (1 << 6) != 0;
        r.mfpc = caps & (1 << 7) != 0;
    }
    r
}

fn add_rates(ies: &mut Ies, body: &[u8]) {
    for &v in body {
        let units = v & 0x7f;
        // 108 units = 54 Mbps. Larger values are BSS membership selectors.
        if units == 0 || units > 108 {
            continue;
        }
        let mbps = f64::from(units) * 0.5;
        ies.rates.push(mbps);
        if v & 0x80 != 0 {
            ies.basic_rates.push(mbps);
        }
    }
}

fn parse_ext(ies: &mut Ies, ext: u8, b: &[u8]) {
    match ext {
        35 => {
            ies.he_cap = true;
            // MAC caps (6) + PHY caps (11), then the Rx HE-MCS map for <= 80 MHz.
            ies.he_streams = u16le(b, 17).and_then(streams_from_map);
        }
        36 => {
            ies.he_op = true;
            if b.len() < 6 {
                return;
            }
            let params = u32::from(b[0]) | u32::from(b[1]) << 8 | u32::from(b[2]) << 16;
            let mut off = 6; // params (3), BSS color (1), basic MCS set (2)
            if params & (1 << 14) != 0 {
                off += 3; // VHT Operation Information
            }
            if params & (1 << 15) != 0 {
                off += 1; // Max Co-Hosted BSSID Indicator
            }
            if params & (1 << 17) != 0
                && let Some(s) = b.get(off..off + 4)
            {
                ies.six = Some(WideOp {
                    primary: s[0],
                    width: s[1] & 3,
                    ccfs0: s[2],
                    ccfs1: s[3],
                });
            }
        }
        106 => {
            // Params (1), basic EHT-MCS and NSS set (4), then the info if bit 0.
            if b.first().is_some_and(|p| p & 1 != 0)
                && let Some(s) = b.get(5..8)
            {
                ies.eht = Some(WideOp {
                    primary: 0,
                    width: s[0] & 7,
                    ccfs0: s[1],
                    ccfs1: s[2],
                });
            }
        }
        108 => ies.eht_cap = true,
        _ => {}
    }
}

/// Parse a run of elements.
pub fn parse(data: &[u8]) -> Ies {
    let data = &data[..data.len().min(MAX_IE_BYTES)];
    let mut ies = Ies::default();
    let mut i = 0;
    while i + 2 <= data.len() {
        let id = data[i];
        let len = usize::from(data[i + 1]);
        let Some(body) = data.get(i + 2..i + 2 + len) else {
            ies.truncated = true;
            break;
        };
        i += 2 + len;
        let ext = if id == 255 {
            body.first().copied()
        } else {
            None
        };
        if ies.elements.len() < 128 {
            ies.elements.push(Element {
                id,
                ext,
                name: name(id, ext),
                len,
            });
        }
        match id {
            0 if ies.ssid.is_none() => ies.ssid = Some(body.to_vec()),
            1 | 50 => add_rates(&mut ies, body),
            3 => ies.ds_channel = body.first().copied(),
            7 if body.len() >= 2 => {
                let cc: String = body[..2]
                    .iter()
                    .filter(|c| c.is_ascii_alphabetic())
                    .map(|&c| c as char)
                    .collect();
                if cc.len() == 2 {
                    ies.country = Some(cc);
                }
            }
            11 if body.len() >= 3 => {
                ies.stations = u16le(body, 0);
                ies.utilization = Some(body[2]);
            }
            45 => {
                ies.ht_cap = true;
                // HT caps info (2), A-MPDU (1), then the Rx MCS bitmask, one byte per stream.
                if let Some(mask) = body.get(3..7) {
                    let n = mask.iter().rposition(|&m| m != 0).map(|p| p as u8 + 1);
                    ies.ht_streams = n;
                }
            }
            48 => ies.rsn = Some(parse_rsn(body)),
            54 => ies.mobility_domain = true,
            61 if body.len() >= 2 => {
                let secondary = match body[1] & 3 {
                    1 => 1,
                    3 => -1,
                    _ => 0,
                };
                ies.ht = Some(HtOp {
                    primary: body[0],
                    secondary,
                });
            }
            70 => ies.rm_enabled = true,
            127 => ies.bss_transition = body.get(2).is_some_and(|b| b & (1 << 3) != 0),
            191 => {
                ies.vht_cap = true;
                ies.vht_streams = u16le(body, 4).and_then(streams_from_map);
            }
            192 if body.len() >= 3 => {
                ies.vht = Some(VhtOp {
                    width: body[0],
                    seg0: body[1],
                    seg1: body[2],
                })
            }
            221 if body.len() >= 4 && body[..3] == [0x00, 0x50, 0xf2] => match body[3] {
                1 => ies.wpa1 = true,
                4 => ies.wps = true,
                _ => {}
            },
            255 => {
                if let Some((&ext, rest)) = body.split_first() {
                    parse_ext(&mut ies, ext, rest);
                }
            }
            _ => {}
        }
    }
    ies
}

/// Cipher suite name.
pub fn cipher_name(s: u32) -> String {
    if s >> 8 != IEEE_OUI {
        return format!("{:06X}-{}", s >> 8, s & 0xff);
    }
    match s & 0xff {
        1 => "WEP-40".into(),
        2 => "TKIP".into(),
        4 => "CCMP".into(),
        5 => "WEP-104".into(),
        8 => "GCMP".into(),
        9 => "GCMP-256".into(),
        10 => "CCMP-256".into(),
        n => format!("suite {n}"),
    }
}

/// AKM suite name.
pub fn akm_name(s: u32) -> String {
    if s >> 8 != IEEE_OUI {
        return format!("{:06X}-{}", s >> 8, s & 0xff);
    }
    match s & 0xff {
        1 => "802.1X".into(),
        2 => "PSK".into(),
        3 => "FT-802.1X".into(),
        4 => "FT-PSK".into(),
        5 => "802.1X-SHA256".into(),
        6 => "PSK-SHA256".into(),
        8 => "SAE".into(),
        9 => "FT-SAE".into(),
        11 => "802.1X Suite B".into(),
        12 => "802.1X Suite B 192".into(),
        13 => "FT-802.1X-SHA384".into(),
        18 => "OWE".into(),
        24 => "SAE-EXT-KEY".into(),
        25 => "FT-SAE-EXT-KEY".into(),
        n => format!("AKM {n}"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build an element.
    pub fn el(id: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![id, body.len() as u8];
        v.extend_from_slice(body);
        v
    }

    /// RSN element body with the given AKM types and capabilities.
    pub fn rsn(akms: &[u8], caps: u16) -> Vec<u8> {
        let mut b = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
        b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
        for a in akms {
            b.extend_from_slice(&[0x00, 0x0f, 0xac, *a]);
        }
        b.extend_from_slice(&caps.to_le_bytes());
        b
    }

    #[test]
    fn parses_common_elements() {
        let mut d = el(0, b"Lab");
        d.extend(el(1, &[0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]));
        d.extend(el(7, b"US\x20"));
        d.extend(el(11, &[12, 0, 51, 0, 0]));
        d.extend(el(45, &[0; 26]));
        d.extend(el(48, &rsn(&[2, 8], 0x0080)));
        d.extend(el(61, &[36, 0x05, 0, 0, 0]));
        let mut vht = vec![0u8; 12];
        vht[4..6].copy_from_slice(&0xfffau16.to_le_bytes()); // 2 streams
        d.extend(el(191, &vht));
        d.extend(el(192, &[1, 42, 0, 0, 0]));
        let mut ext = vec![0u8; 8];
        ext[2] = 1 << 3;
        d.extend(el(127, &ext));
        d.extend(el(221, &[0x00, 0x50, 0xf2, 4, 0x10]));
        let ies = parse(&d);
        assert_eq!(ies.ssid.as_deref(), Some(&b"Lab"[..]));
        assert_eq!(ies.basic_rates, vec![6.0, 12.0, 24.0]);
        assert_eq!(ies.rates.len(), 8);
        assert_eq!(ies.country.as_deref(), Some("US"));
        assert_eq!((ies.stations, ies.utilization), (Some(12), Some(51)));
        assert_eq!(
            ies.ht,
            Some(HtOp {
                primary: 36,
                secondary: 1
            })
        );
        assert_eq!(
            ies.vht,
            Some(VhtOp {
                width: 1,
                seg0: 42,
                seg1: 0
            })
        );
        assert_eq!(ies.vht_streams, Some(2));
        let r = ies.rsn.as_ref().unwrap();
        assert_eq!(r.akm, vec![0x000f_ac02, 0x000f_ac08]);
        assert!(r.mfpc && !r.mfpr);
        assert!(ies.bss_transition && ies.wps && !ies.truncated);
        assert_eq!(ies.elements.len(), 11);
    }

    #[test]
    fn he_six_ghz_and_eht() {
        // HE Operation with 6 GHz info: params bit 17 set.
        let he_op = [36, 0x00, 0x00, 0x02, 0x00, 0xfc, 0xff, 37, 0x03, 39, 47, 6];
        // EHT Operation with info: 320 MHz.
        let eht_op = [106, 0x01, 0, 0, 0, 0, 0x04, 39, 31];
        let mut he_cap = vec![35u8];
        he_cap.extend([0u8; 17]);
        he_cap.extend(0xff00u16.to_le_bytes()); // 4 streams
        let mut d = el(255, &he_op);
        d.extend(el(255, &eht_op));
        d.extend(el(255, &he_cap));
        d.extend(el(255, &[108, 0, 0]));
        let ies = parse(&d);
        assert_eq!(
            ies.six,
            Some(WideOp {
                primary: 37,
                width: 3,
                ccfs0: 39,
                ccfs1: 47
            })
        );
        assert_eq!(ies.eht.map(|e| (e.width, e.ccfs1)), Some((4, 31)));
        assert_eq!(ies.he_streams, Some(4));
        assert!(ies.he_op && ies.eht_cap);
        assert_eq!(ies.elements[0].name, "HE Operation");
    }

    #[test]
    fn hostile_input() {
        assert_eq!(parse(&[]), Ies::default());
        // Length runs past the end.
        let ies = parse(&[0, 5, b'a']);
        assert!(ies.truncated && ies.ssid.is_none());
        // Short bodies for every element we read.
        for id in [3u8, 7, 11, 45, 48, 61, 127, 191, 192, 221, 255] {
            let _ = parse(&[id, 1, 0xff]);
            let _ = parse(&[id, 0]);
        }
        let _ = parse(&[255, 2, 36, 0xff]);
        let _ = parse(&[255, 7, 36, 0, 0, 0x02, 0, 0, 0]);
        // RSN with huge counts.
        let ies = parse(&el(48, &[1, 0, 0, 0x0f, 0xac, 4, 0xff, 0xff]));
        assert!(ies.rsn.unwrap().pairwise.is_empty());
        // Random bytes.
        let mut x: u32 = 12345;
        let noise: Vec<u8> = (0..4000)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (x >> 16) as u8
            })
            .collect();
        let _ = parse(&noise);
    }

    #[test]
    fn names() {
        assert_eq!(akm_name(0x000f_ac08), "SAE");
        assert_eq!(cipher_name(0x000f_ac04), "CCMP");
        assert_eq!(cipher_name(0x0050_f202), "0050F2-2");
    }
}
