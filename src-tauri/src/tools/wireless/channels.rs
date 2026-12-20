//! Wi-Fi channel plans for 2.4, 5 and 6 GHz: which 20 MHz channels a
//! regulatory domain allows, which need DFS, which are 6 GHz preferred
//! scanning channels (PSC), the bonded 40/80/160/320 MHz channels built from
//! them, and an overlap check for a list of AP channels.
//!
//! The tables are a planning aid. Each country's rules, the AP's country
//! setting and the vendor's firmware decide what an AP will actually use.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Band {
    #[serde(rename = "2.4")]
    G24,
    #[serde(rename = "5")]
    G5,
    #[serde(rename = "6")]
    G6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Domain {
    Fcc,
    Etsi,
    Uk,
    Japan,
}

/// One 20 MHz channel.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Channel20 {
    pub channel: u16,
    pub center_mhz: u32,
    pub allowed: bool,
    pub dfs: bool,
    pub psc: bool,
    /// Sub-band name such as `UNII-2C`.
    pub sub_band: &'static str,
    /// Extra rule for this channel in this domain.
    pub note: String,
}

/// A bonded channel (or a 20 MHz channel in the bonded list).
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Bonded {
    /// Center channel number (what most APs and tools show for wide channels).
    pub center_channel: u16,
    pub width_mhz: u32,
    pub center_mhz: u32,
    pub low_mhz: u32,
    pub high_mhz: u32,
    /// The 20 MHz channels inside it; any of them can be the primary.
    pub channels: Vec<u16>,
    pub allowed: bool,
    pub dfs: bool,
    /// For 320 MHz: "320-1" or "320-2".
    pub label: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub channels: Vec<Channel20>,
    pub bonded: Vec<Bonded>,
    pub widths: Vec<u32>,
    /// Recommended 20 MHz channels for this band and domain.
    pub recommended: Vec<u16>,
    pub notes: Vec<String>,
}

fn center_mhz(band: Band, ch: u16) -> u32 {
    match band {
        Band::G24 if ch == 14 => 2484,
        Band::G24 => 2407 + 5 * ch as u32,
        Band::G5 => 5000 + 5 * ch as u32,
        Band::G6 => 5950 + 5 * ch as u32,
    }
}

/// Every 20 MHz channel number the band uses in any domain.
fn band_channels(band: Band) -> Vec<u16> {
    match band {
        Band::G24 => (1..=14).collect(),
        Band::G5 => [36u16, 40, 44, 48, 52, 56, 60, 64]
            .into_iter()
            .chain((100..=144).step_by(4))
            .chain((149..=177).step_by(4))
            .collect(),
        Band::G6 => (1..=233).step_by(4).collect(),
    }
}

fn sub_band(band: Band, ch: u16) -> &'static str {
    match band {
        Band::G24 => "ISM",
        Band::G5 => match ch {
            36..=48 => "UNII-1",
            52..=64 => "UNII-2A",
            100..=144 => "UNII-2C",
            149..=165 => "UNII-3",
            _ => "UNII-4",
        },
        Band::G6 => match ch {
            1..=93 => "UNII-5",
            97..=113 => "UNII-6",
            117..=181 => "UNII-7",
            _ => "UNII-8",
        },
    }
}

/// (allowed, dfs, note) for one 20 MHz channel.
fn rule(band: Band, domain: Domain, ch: u16) -> (bool, bool, String) {
    use Domain::*;
    let s = |t: &str| t.to_string();
    match band {
        Band::G24 => match (domain, ch) {
            (Fcc, 1..=11) => (true, false, String::new()),
            (Fcc, _) => (false, false, s("Not allowed in the US")),
            (Japan, 14) => (true, false, s("802.11b (DSSS) only")),
            (_, 14) => (false, false, s("Japan only, 802.11b")),
            (_, _) => (true, false, String::new()),
        },
        Band::G5 => {
            let radar = matches!(ch, 120..=128);
            match ch {
                36..=48 => (true, false, String::new()),
                52..=64 => (true, true, String::new()),
                100..=140 => (
                    true,
                    true,
                    if radar {
                        match domain {
                            Fcc => s(
                                "Weather radar band (5600 to 5650 MHz). Allowed with DFS; many APs leave it off.",
                            ),
                            _ => s(
                                "Weather radar band (5600 to 5650 MHz). 10 minute channel availability check before use.",
                            ),
                        }
                    } else {
                        String::new()
                    },
                ),
                144 => match domain {
                    Fcc => (true, true, String::new()),
                    _ => (false, false, s("Not allowed in this domain")),
                },
                149..=165 => match domain {
                    Fcc => (true, false, String::new()),
                    Uk => (
                        true,
                        false,
                        s("Indoor only at reduced power under Ofcom rules"),
                    ),
                    Etsi => (
                        true,
                        false,
                        s(
                            "Short range device rules (25 mW) in most EU countries, not allowed for Wi-Fi in some. Check local rules.",
                        ),
                    ),
                    Japan => (false, false, s("Not allowed in this domain")),
                },
                _ => match domain {
                    Fcc => (
                        true,
                        false,
                        s(
                            "UNII-4 (5850 to 5895 MHz, 2020 rules): indoor, limited AP and client support",
                        ),
                    ),
                    _ => (false, false, s("Not allowed in this domain")),
                },
            }
        }
        Band::G6 => match domain {
            Fcc => (true, false, String::new()),
            _ if ch <= 93 => (true, false, String::new()),
            _ => (
                false,
                false,
                s("Upper 6 GHz (above 6425 MHz) not open in this domain"),
            ),
        },
    }
}

fn psc(band: Band, ch: u16) -> bool {
    band == Band::G6 && ch >= 5 && (ch - 5).is_multiple_of(16)
}

/// Widths a band supports.
pub fn widths(band: Band) -> Vec<u32> {
    match band {
        Band::G24 => vec![20, 40],
        Band::G5 => vec![20, 40, 80, 160],
        Band::G6 => vec![20, 40, 80, 160, 320],
    }
}

/// The 20 MHz channels inside a block of `width` centered on `center`.
fn sub_channels(band: Band, center: u16, width: u32) -> Vec<u16> {
    if band == Band::G24 {
        return match width {
            20 => vec![center],
            _ => vec![center - 2, center + 2],
        };
    }
    let span = (width / 5) as u16; // channel numbers covered
    let start = center + 2 - span / 2;
    (0..width / 20).map(|i| start + 4 * i as u16).collect()
}

/// Center channels for each width.
fn centers(band: Band, width: u32) -> Vec<(u16, String)> {
    let plain = |v: Vec<u16>| v.into_iter().map(|c| (c, String::new())).collect();
    match (band, width) {
        (Band::G24, 20) => plain((1..=14).collect()),
        (Band::G24, 40) => plain((3..=11).collect()),
        (Band::G5, 20) => plain(band_channels(band)),
        (Band::G5, 40) => plain(vec![
            38, 46, 54, 62, 102, 110, 118, 126, 134, 142, 151, 159, 167, 175,
        ]),
        (Band::G5, 80) => plain(vec![42, 58, 106, 122, 138, 155, 171]),
        (Band::G5, 160) => plain(vec![50, 114, 163]),
        (Band::G6, 20) => plain(band_channels(band)),
        (Band::G6, 40) => plain((3..=227).step_by(8).collect()),
        (Band::G6, 80) => plain((7..=215).step_by(16).collect()),
        (Band::G6, 160) => plain((15..=207).step_by(32).collect()),
        (Band::G6, 320) => {
            let mut v: Vec<(u16, String)> = [31u16, 95, 159]
                .iter()
                .map(|c| (*c, "320-1".to_string()))
                .collect();
            v.extend([63u16, 127, 191].iter().map(|c| (*c, "320-2".to_string())));
            v.sort();
            v
        }
        _ => Vec::new(),
    }
}

fn block_center_mhz(band: Band, center: u16) -> u32 {
    center_mhz(band, center)
}

/// The channel plan for a band, domain and width.
pub fn plan(band: Band, domain: Domain, width: u32) -> Result<Plan, String> {
    if !widths(band).contains(&width) {
        return Err(format!("{width} MHz is not a channel width in this band"));
    }
    let channels: Vec<Channel20> = band_channels(band)
        .into_iter()
        .map(|ch| {
            let (allowed, dfs, note) = rule(band, domain, ch);
            Channel20 {
                channel: ch,
                center_mhz: center_mhz(band, ch),
                allowed,
                dfs,
                psc: psc(band, ch),
                sub_band: sub_band(band, ch),
                note,
            }
        })
        .collect();
    let get = |ch: u16| channels.iter().find(|c| c.channel == ch);
    let bonded = centers(band, width)
        .into_iter()
        .filter_map(|(c, label)| {
            let subs = sub_channels(band, c, width);
            let parts: Vec<&Channel20> = subs.iter().map(|s| get(*s)).collect::<Option<_>>()?;
            // Channel 14 is DSSS only: never part of an OFDM block.
            if band == Band::G24 && width == 40 && subs.contains(&14) {
                return None;
            }
            let center = block_center_mhz(band, c);
            Some(Bonded {
                center_channel: c,
                width_mhz: width,
                center_mhz: center,
                low_mhz: center - width / 2,
                high_mhz: center + width / 2,
                channels: subs,
                allowed: parts.iter().all(|p| p.allowed)
                    && !(band == Band::G24 && c == 14 && width > 20),
                dfs: parts.iter().any(|p| p.dfs),
                label,
            })
        })
        .collect();

    let mut notes = Vec::new();
    let recommended = match band {
        Band::G24 => {
            notes.push("Use 20 MHz in 2.4 GHz. Only three channels (1, 6, 11) avoid overlapping each other; a 40 MHz channel takes most of the band.".into());
            if domain == Domain::Fcc {
                vec![1, 6, 11]
            } else {
                notes.push("Outside the US, 1, 5, 9, 13 also fit four 20 MHz OFDM channels, but 802.11b clients and neighbors on 1, 6, 11 overlap them.".into());
                vec![1, 6, 11]
            }
        }
        Band::G5 => {
            notes.push("DFS channels: the AP listens for radar before using them and moves off if radar appears, so clients see a short outage. Some clients do not support every DFS channel.".into());
            channels
                .iter()
                .filter(|c| c.allowed && c.note.is_empty())
                .map(|c| c.channel)
                .collect()
        }
        Band::G6 => {
            notes.push("No DFS in 6 GHz. Power class (LPI indoor, Standard Power with AFC, Very Low Power) depends on the AP and the country.".into());
            notes.push("PSC channels are the ones clients scan first without a reduced neighbor report. Put 20 to 80 MHz APs on a PSC primary.".into());
            channels
                .iter()
                .filter(|c| c.allowed && c.psc)
                .map(|c| c.channel)
                .collect()
        }
    };
    notes.push("A planning aid only: the country's rules, the AP's country code and the vendor's firmware decide which channels an AP will use.".into());
    Ok(Plan {
        channels,
        bonded,
        widths: widths(band),
        recommended,
        notes,
    })
}

/// One parsed line of the overlap check.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PlannedAp {
    pub label: String,
    pub primary: u16,
    pub width_mhz: u32,
    pub low_mhz: u32,
    pub high_mhz: u32,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Conflict {
    pub a: usize,
    pub b: usize,
    /// "co-channel" (same primary) or "overlap".
    pub kind: String,
    pub overlap_mhz: u32,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OverlapReport {
    pub aps: Vec<PlannedAp>,
    pub conflicts: Vec<Conflict>,
    pub errors: Vec<String>,
}

const MAX_APS: usize = 500;

/// Check AP channels for overlap. One AP per line or comma: `36`, `36/80`,
/// `AP1: 149/40`, `6/40+` (2.4 GHz: secondary above or below).
pub fn check(band: Band, domain: Domain, input: &str) -> OverlapReport {
    let mut aps = Vec::new();
    let mut errors = Vec::new();
    let all: Vec<u32> = widths(band);
    for (n, raw) in input
        .split(['\n', ',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .enumerate()
    {
        if aps.len() >= MAX_APS {
            errors.push(format!("only the first {MAX_APS} entries are checked"));
            break;
        }
        let (label, spec) = match raw.rsplit_once(':') {
            Some((l, s)) => (l.trim().chars().take(60).collect::<String>(), s.trim()),
            None => (format!("#{}", n + 1), raw),
        };
        let spec = spec.trim_start_matches(|c: char| c.is_ascii_alphabetic() || c == ' ');
        let (ch_s, width_s) = spec.split_once('/').unwrap_or((spec, "20"));
        let Ok(primary) = ch_s.trim().parse::<u16>() else {
            errors.push(format!("{raw}: expected a channel number like 36 or 36/80"));
            continue;
        };
        let w = width_s.trim();
        let (w_num, dir) = match w.strip_suffix('+') {
            Some(x) => (x, 1i8),
            None => match w.strip_suffix('-') {
                Some(x) => (x, -1),
                None => (w, 0),
            },
        };
        let Ok(width) = w_num.trim().trim_end_matches("MHz").trim().parse::<u32>() else {
            errors.push(format!("{raw}: width must be one of {all:?}"));
            continue;
        };
        if !all.contains(&width) {
            errors.push(format!("{raw}: width must be one of {all:?}"));
            continue;
        }
        let Ok(p) = plan(band, domain, width) else {
            continue;
        };
        let Some(ch20) = p.channels.iter().find(|c| c.channel == primary) else {
            errors.push(format!(
                "{raw}: {primary} is not a 20 MHz channel in this band"
            ));
            continue;
        };
        let block = if band == Band::G24 && width == 40 {
            let up = match dir {
                1 => true,
                -1 => false,
                _ => primary <= 7,
            };
            let center = if up {
                primary + 2
            } else {
                primary.wrapping_sub(2)
            };
            p.bonded.iter().find(|b| b.center_channel == center)
        } else {
            p.bonded.iter().find(|b| b.channels.contains(&primary))
        };
        let Some(b) = block else {
            errors.push(format!(
                "{raw}: no {width} MHz channel contains {primary} here"
            ));
            continue;
        };
        let mut warnings = Vec::new();
        if !b.allowed {
            warnings.push("not allowed in this domain".to_string());
        }
        if b.dfs {
            warnings.push("DFS".to_string());
        }
        if band == Band::G6 && width <= 80 && !ch20.psc {
            warnings.push("primary is not a PSC channel".to_string());
        }
        if band == Band::G24 && width == 40 {
            warnings.push("40 MHz in 2.4 GHz overlaps most of the band".to_string());
        }
        if band == Band::G24
            && width == 20
            && ![1, 6, 11].contains(&primary)
            && domain == Domain::Fcc
        {
            warnings.push("not 1, 6 or 11".to_string());
        }
        aps.push(PlannedAp {
            label,
            primary,
            width_mhz: width,
            low_mhz: b.low_mhz,
            high_mhz: b.high_mhz,
            warnings,
        });
    }
    let mut conflicts = Vec::new();
    for i in 0..aps.len() {
        for j in i + 1..aps.len() {
            let (a, b) = (&aps[i], &aps[j]);
            let lo = a.low_mhz.max(b.low_mhz);
            let hi = a.high_mhz.min(b.high_mhz);
            if hi > lo {
                conflicts.push(Conflict {
                    a: i,
                    b: j,
                    kind: if a.primary == b.primary {
                        "co-channel"
                    } else {
                        "overlap"
                    }
                    .into(),
                    overlap_mhz: hi - lo,
                });
            }
        }
    }
    OverlapReport {
        aps,
        conflicts,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_ghz_blocks_and_rules() {
        let p = plan(Band::G5, Domain::Fcc, 80).unwrap();
        let b42 = p.bonded.iter().find(|b| b.center_channel == 42).unwrap();
        assert_eq!(b42.channels, [36, 40, 44, 48]);
        assert_eq!(
            (b42.low_mhz, b42.high_mhz, b42.center_mhz),
            (5170, 5250, 5210)
        );
        assert!(b42.allowed && !b42.dfs);
        let b138 = p.bonded.iter().find(|b| b.center_channel == 138).unwrap();
        assert!(b138.allowed && b138.dfs);
        // 144 is not allowed under ETSI, so 132-144/80 is not either.
        let e = plan(Band::G5, Domain::Etsi, 80).unwrap();
        assert!(
            !e.bonded
                .iter()
                .find(|b| b.center_channel == 138)
                .unwrap()
                .allowed
        );
        let p160 = plan(Band::G5, Domain::Fcc, 160).unwrap();
        assert_eq!(
            p160.bonded
                .iter()
                .find(|b| b.center_channel == 163)
                .unwrap()
                .channels,
            [149, 153, 157, 161, 165, 169, 173, 177]
        );
        assert!(plan(Band::G5, Domain::Fcc, 320).is_err());
        let ch = p.channels.iter().find(|c| c.channel == 124).unwrap();
        assert!(ch.dfs && ch.note.contains("radar"));
        assert_eq!(
            p.channels
                .iter()
                .find(|c| c.channel == 165)
                .unwrap()
                .center_mhz,
            5825
        );
    }

    #[test]
    fn six_ghz_psc_and_domains() {
        let us = plan(Band::G6, Domain::Fcc, 20).unwrap();
        assert_eq!(us.channels.len(), 59);
        assert_eq!(
            us.recommended,
            [
                5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229
            ]
        );
        assert_eq!(us.channels[0].center_mhz, 5955);
        let eu = plan(Band::G6, Domain::Etsi, 20).unwrap();
        assert_eq!(eu.channels.iter().filter(|c| c.allowed).count(), 24);
        let w320 = plan(Band::G6, Domain::Etsi, 320).unwrap();
        let ok: Vec<(u16, &str)> = w320
            .bonded
            .iter()
            .filter(|b| b.allowed)
            .map(|b| (b.center_channel, b.label.as_str()))
            .collect();
        assert_eq!(ok, [(31, "320-1"), (63, "320-2")]);
        let b31 = &w320.bonded[0];
        assert_eq!(
            (b31.low_mhz, b31.high_mhz, b31.channels.len()),
            (5945, 6265, 16)
        );
    }

    #[test]
    fn two_four_ghz() {
        let p = plan(Band::G24, Domain::Fcc, 20).unwrap();
        assert_eq!(p.recommended, [1, 6, 11]);
        assert!(!p.channels.iter().find(|c| c.channel == 13).unwrap().allowed);
        assert_eq!(
            p.channels
                .iter()
                .find(|c| c.channel == 14)
                .unwrap()
                .center_mhz,
            2484
        );
        let p40 = plan(Band::G24, Domain::Fcc, 40).unwrap();
        let allowed: Vec<u16> = p40
            .bonded
            .iter()
            .filter(|b| b.allowed)
            .map(|b| b.center_channel)
            .collect();
        assert_eq!(allowed, [3, 4, 5, 6, 7, 8, 9]);
    }

    #[test]
    fn overlap_check() {
        let r = check(
            Band::G5,
            Domain::Fcc,
            "AP1: 36/80\nAP2: 44\nAP3: 149/40, AP4: 157",
        );
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert_eq!(r.aps[0].low_mhz, 5170);
        assert_eq!(r.conflicts.len(), 1);
        assert_eq!(
            (
                r.conflicts[0].a,
                r.conflicts[0].b,
                r.conflicts[0].kind.as_str()
            ),
            (0, 1, "overlap")
        );
        let r = check(Band::G24, Domain::Fcc, "1, 6, 11, 6, 3");
        let kinds: Vec<(usize, usize, &str)> = r
            .conflicts
            .iter()
            .map(|c| (c.a, c.b, c.kind.as_str()))
            .collect();
        assert!(kinds.contains(&(1, 3, "co-channel")));
        assert!(kinds.contains(&(0, 4, "overlap")) && kinds.contains(&(1, 4, "overlap")));
        assert!(!kinds.iter().any(|k| k.0 == 0 && k.1 == 1));
        let r = check(Band::G6, Domain::Fcc, "37/80, 41");
        assert!(r.aps[1].warnings.iter().any(|w| w.contains("PSC")));
        assert_eq!(r.conflicts.len(), 1);
        let r = check(Band::G5, Domain::Fcc, "x, 37, 36/30");
        assert_eq!(r.errors.len(), 3);
        let r = check(Band::G24, Domain::Etsi, "9/40+");
        assert_eq!(r.aps[0].high_mhz, 2482);
    }
}
