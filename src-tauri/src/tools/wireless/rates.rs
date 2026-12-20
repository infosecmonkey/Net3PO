//! 802.11 PHY data rates (802.11n/ac/ax/be and legacy a/b/g) from MCS,
//! spatial streams, channel width and guard interval, and frame airtime,
//! including how much of a channel beacons use.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phy {
    /// 802.11n, Wi-Fi 4
    Ht,
    /// 802.11ac, Wi-Fi 5
    Vht,
    /// 802.11ax, Wi-Fi 6 / 6E
    He,
    /// 802.11be, Wi-Fi 7
    Eht,
}

/// (modulation, bits per subcarrier, coding numerator, denominator) per MCS.
const MOD: [(&str, u32, u32, u32); 14] = [
    ("BPSK", 1, 1, 2),
    ("QPSK", 2, 1, 2),
    ("QPSK", 2, 3, 4),
    ("16-QAM", 4, 1, 2),
    ("16-QAM", 4, 3, 4),
    ("64-QAM", 6, 2, 3),
    ("64-QAM", 6, 3, 4),
    ("64-QAM", 6, 5, 6),
    ("256-QAM", 8, 3, 4),
    ("256-QAM", 8, 5, 6),
    ("1024-QAM", 10, 3, 4),
    ("1024-QAM", 10, 5, 6),
    ("4096-QAM", 12, 3, 4),
    ("4096-QAM", 12, 5, 6),
];

fn max_mcs(phy: Phy) -> usize {
    match phy {
        Phy::Ht => 7,
        Phy::Vht => 9,
        Phy::He => 11,
        Phy::Eht => 13,
    }
}

/// Data subcarriers for a full-width channel.
fn tones(phy: Phy, width: u32) -> Option<u32> {
    Some(match (phy, width) {
        (Phy::Ht | Phy::Vht, 20) => 52,
        (Phy::Ht | Phy::Vht, 40) => 108,
        (Phy::Vht, 80) => 234,
        (Phy::Vht, 160) => 468,
        (Phy::He | Phy::Eht, 20) => 234,
        (Phy::He | Phy::Eht, 40) => 468,
        (Phy::He | Phy::Eht, 80) => 980,
        (Phy::He | Phy::Eht, 160) => 1960,
        (Phy::Eht, 320) => 3920,
        _ => return None,
    })
}

/// Symbol length without guard interval, in nanoseconds.
fn symbol_ns(phy: Phy) -> u32 {
    match phy {
        Phy::Ht | Phy::Vht => 3200,
        Phy::He | Phy::Eht => 12_800,
    }
}

fn guard_intervals(phy: Phy) -> &'static [u32] {
    match phy {
        Phy::Ht | Phy::Vht => &[800, 400],
        Phy::He | Phy::Eht => &[800, 1600, 3200],
    }
}

fn max_nss(phy: Phy) -> u32 {
    match phy {
        Phy::Ht => 4,
        _ => 8,
    }
}

/// VHT combinations the standard leaves out (non-integer bits per symbol).
fn vht_invalid(width: u32, nss: u32, mcs: usize) -> bool {
    matches!(
        (width, nss, mcs),
        (20, 1 | 2 | 4 | 5 | 7 | 8, 9) | (80, 3 | 7, 6) | (80, 6, 9) | (160, 3, 9)
    )
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RateQuery {
    pub phy: Phy,
    pub width_mhz: u32,
    pub nss: u32,
    pub gi_ns: u32,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RateRow {
    pub mcs: usize,
    /// 802.11n MCS index (0 to 31) when it applies.
    pub ht_index: Option<usize>,
    pub modulation: &'static str,
    pub coding: String,
    pub rate_mbps: f64,
    pub valid: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RateTable {
    pub rows: Vec<RateRow>,
    pub tones: u32,
    pub symbol_us: f64,
    pub guard_intervals: Vec<u32>,
    pub widths: Vec<u32>,
    pub max_nss: u32,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// Bits carried per OFDM symbol (all streams).
fn dbps(tones: u32, mcs: usize, nss: u32) -> f64 {
    let (_, bits, n, d) = MOD[mcs];
    tones as f64 * bits as f64 * n as f64 / d as f64 * nss as f64
}

pub fn widths(phy: Phy) -> Vec<u32> {
    [20, 40, 80, 160, 320]
        .into_iter()
        .filter(|w| tones(phy, *w).is_some())
        .collect()
}

/// Every MCS for one PHY, width, stream count and guard interval.
pub fn table(q: &RateQuery) -> Result<RateTable, String> {
    let t = tones(q.phy, q.width_mhz)
        .ok_or_else(|| format!("{} MHz is not a width for this PHY", q.width_mhz))?;
    if q.nss == 0 || q.nss > max_nss(q.phy) {
        return Err(format!("spatial streams must be 1 to {}", max_nss(q.phy)));
    }
    if !guard_intervals(q.phy).contains(&q.gi_ns) {
        return Err(format!(
            "guard interval must be one of {:?} ns",
            guard_intervals(q.phy)
        ));
    }
    let sym_ns = (symbol_ns(q.phy) + q.gi_ns) as f64;
    let rows = (0..=max_mcs(q.phy))
        .map(|mcs| {
            let (m, _, n, d) = MOD[mcs];
            let valid = !(q.phy == Phy::Vht && vht_invalid(q.width_mhz, q.nss, mcs));
            RateRow {
                mcs,
                ht_index: (q.phy == Phy::Ht).then(|| mcs + 8 * (q.nss as usize - 1)),
                modulation: m,
                coding: format!("{n}/{d}"),
                rate_mbps: if valid {
                    round1(dbps(t, mcs, q.nss) * 1000.0 / sym_ns)
                } else {
                    0.0
                },
                valid,
            }
        })
        .collect();
    Ok(RateTable {
        rows,
        tones: t,
        symbol_us: sym_ns / 1000.0,
        guard_intervals: guard_intervals(q.phy).to_vec(),
        widths: widths(q.phy),
        max_nss: max_nss(q.phy),
    })
}

/// Legacy rates: 802.11b (DSSS/CCK) and 802.11a/g (OFDM).
pub const DSSS_RATES: [f64; 4] = [1.0, 2.0, 5.5, 11.0];
pub const OFDM_RATES: [f64; 8] = [6.0, 9.0, 12.0, 18.0, 24.0, 36.0, 48.0, 54.0];

/// Airtime in microseconds for one frame of `bytes` (MAC header, body and
/// FCS) at a legacy rate. `in_24ghz` adds the 6 us ERP signal extension;
/// `short_preamble` applies to 2, 5.5 and 11 Mbps.
pub fn legacy_airtime_us(
    bytes: u32,
    rate: f64,
    in_24ghz: bool,
    short_preamble: bool,
) -> Result<f64, String> {
    let bits = 8.0 * bytes as f64;
    if DSSS_RATES.contains(&rate) {
        let pre = if short_preamble && rate > 1.0 {
            96.0
        } else {
            192.0
        };
        Ok(pre + (bits / rate).ceil())
    } else if OFDM_RATES.contains(&rate) {
        let n_dbps = rate * 4.0;
        let symbols = ((16.0 + bits + 6.0) / n_dbps).ceil();
        Ok(20.0 + 4.0 * symbols + if in_24ghz { 6.0 } else { 0.0 })
    } else {
        Err(format!("{rate} Mbps is not an 802.11a/b/g rate"))
    }
}

/// Approximate airtime for one frame at an HT/VHT/HE/EHT rate: preamble
/// estimate plus whole data symbols. Excludes contention, ACK and aggregation.
pub fn modern_airtime_us(bytes: u32, q: &RateQuery, mcs: usize) -> Result<f64, String> {
    let t = table(q)?;
    let row = t.rows.get(mcs).ok_or("no such MCS")?;
    if !row.valid {
        return Err("that MCS is not valid for this width and stream count".into());
    }
    let preamble = match q.phy {
        Phy::Ht | Phy::Vht => 36.0 + 4.0 * q.nss as f64,
        Phy::He => 36.0 + 8.0 * q.nss as f64,
        Phy::Eht => 40.0 + 8.0 * q.nss as f64,
    };
    let per_symbol = dbps(t.tones, mcs, q.nss);
    let symbols = ((16.0 + 8.0 * bytes as f64 + 6.0) / per_symbol).ceil();
    Ok(round1(preamble + symbols * t.symbol_us))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeaconInput {
    pub bytes: u32,
    pub rate_mbps: f64,
    pub interval_tu: u32,
    pub ssids: u32,
    pub aps: u32,
    pub in_24ghz: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BeaconResult {
    pub airtime_us: f64,
    pub beacons_per_sec: f64,
    pub utilization_pct: f64,
}

/// Share of a channel's airtime that beacons use: every SSID on every AP
/// heard on the channel sends one beacon per interval.
pub fn beacons(b: &BeaconInput) -> Result<BeaconResult, String> {
    if !(24..=2304).contains(&b.bytes) {
        return Err("beacon size must be 24 to 2304 bytes".into());
    }
    if !(1..=65535).contains(&b.interval_tu) {
        return Err("beacon interval must be 1 to 65535 TU".into());
    }
    if b.ssids == 0 || b.ssids > 64 || b.aps == 0 || b.aps > 1000 {
        return Err("SSIDs must be 1 to 64 and APs 1 to 1000".into());
    }
    let air = legacy_airtime_us(b.bytes, b.rate_mbps, b.in_24ghz, false)?;
    let per_ssid = 1e6 / (b.interval_tu as f64 * 1024.0);
    let count = per_ssid * b.ssids as f64 * b.aps as f64;
    Ok(BeaconResult {
        airtime_us: air,
        beacons_per_sec: round1(count),
        utilization_pct: round1(count * air / 1e6 * 100.0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rate(phy: Phy, w: u32, nss: u32, gi: u32, mcs: usize) -> f64 {
        table(&RateQuery {
            phy,
            width_mhz: w,
            nss,
            gi_ns: gi,
        })
        .unwrap()
        .rows[mcs]
            .rate_mbps
    }

    #[test]
    fn known_rates() {
        assert_eq!(rate(Phy::Ht, 20, 1, 800, 7), 65.0);
        assert_eq!(rate(Phy::Ht, 40, 1, 400, 7), 150.0);
        assert_eq!(rate(Phy::Ht, 40, 4, 400, 7), 600.0);
        assert_eq!(rate(Phy::Vht, 80, 1, 400, 9), 433.3);
        assert_eq!(rate(Phy::Vht, 160, 2, 400, 9), 1733.3);
        assert_eq!(rate(Phy::He, 80, 2, 800, 11), 1201.0);
        assert_eq!(rate(Phy::He, 160, 2, 800, 11), 2402.0);
        assert_eq!(rate(Phy::He, 20, 1, 3200, 0), 7.3);
        assert_eq!(rate(Phy::Eht, 320, 1, 800, 13), 2882.4);
        assert_eq!(rate(Phy::Eht, 320, 4, 800, 13), 11529.4);
    }

    #[test]
    fn vht_gaps_and_limits() {
        let t = table(&RateQuery {
            phy: Phy::Vht,
            width_mhz: 20,
            nss: 1,
            gi_ns: 800,
        })
        .unwrap();
        assert!(!t.rows[9].valid);
        let t = table(&RateQuery {
            phy: Phy::Vht,
            width_mhz: 20,
            nss: 3,
            gi_ns: 800,
        })
        .unwrap();
        assert!(t.rows[9].valid);
        let t = table(&RateQuery {
            phy: Phy::Ht,
            width_mhz: 20,
            nss: 2,
            gi_ns: 800,
        })
        .unwrap();
        assert_eq!(t.rows[7].ht_index, Some(15));
        assert!(
            table(&RateQuery {
                phy: Phy::Ht,
                width_mhz: 80,
                nss: 1,
                gi_ns: 800
            })
            .is_err()
        );
        assert!(
            table(&RateQuery {
                phy: Phy::He,
                width_mhz: 80,
                nss: 1,
                gi_ns: 400
            })
            .is_err()
        );
        assert!(
            table(&RateQuery {
                phy: Phy::Ht,
                width_mhz: 20,
                nss: 5,
                gi_ns: 800
            })
            .is_err()
        );
    }

    #[test]
    fn airtime() {
        // 1 Mbps long preamble: 192 + 8 us per byte.
        assert_eq!(legacy_airtime_us(300, 1.0, true, false).unwrap(), 2592.0);
        assert_eq!(
            legacy_airtime_us(300, 11.0, true, true).unwrap(),
            96.0 + 219.0
        );
        // 6 Mbps: ceil((16 + 2400 + 6) / 24) = 101 symbols.
        assert_eq!(
            legacy_airtime_us(300, 6.0, false, false).unwrap(),
            20.0 + 404.0
        );
        assert_eq!(legacy_airtime_us(300, 6.0, true, false).unwrap(), 430.0);
        assert!(legacy_airtime_us(300, 7.0, true, false).is_err());
        let q = RateQuery {
            phy: Phy::He,
            width_mhz: 80,
            nss: 2,
            gi_ns: 800,
        };
        let t = modern_airtime_us(1500, &q, 11).unwrap();
        assert!(t > 40.0 && t < 100.0, "{t}");
    }

    #[test]
    fn beacon_overhead() {
        let r = beacons(&BeaconInput {
            bytes: 300,
            rate_mbps: 1.0,
            interval_tu: 100,
            ssids: 4,
            aps: 3,
            in_24ghz: true,
        })
        .unwrap();
        assert_eq!(r.beacons_per_sec, 117.2);
        // 117.19 beacons x 2592 us = 30.4 percent of every second.
        assert_eq!(r.utilization_pct, 30.4);
        let r = beacons(&BeaconInput {
            bytes: 300,
            rate_mbps: 24.0,
            interval_tu: 100,
            ssids: 4,
            aps: 3,
            in_24ghz: false,
        })
        .unwrap();
        assert!(r.utilization_pct < 2.0);
        assert!(
            beacons(&BeaconInput {
                bytes: 10,
                rate_mbps: 1.0,
                interval_tu: 100,
                ssids: 1,
                aps: 1,
                in_24ghz: true
            })
            .is_err()
        );
    }
}
