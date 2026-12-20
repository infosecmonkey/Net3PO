//! RF link budget: EIRP, free-space path loss, received level, fade margin,
//! SNR, Fresnel zone clearance and the distance where the margin runs out.
//! Plus power and antenna gain unit conversion.

use serde::{Deserialize, Serialize};

/// Typical loss through one obstacle at 2.4, 5 and 6 GHz (dB). Real losses
/// vary with thickness, moisture, metal and angle; survey to confirm.
pub const MATERIALS: &[(&str, [f64; 3])] = &[
    ("Drywall", [3.0, 4.0, 5.0]),
    ("Wooden door", [3.0, 4.0, 4.0]),
    ("Clear glass", [2.0, 3.0, 4.0]),
    ("Low-E or tinted glass", [25.0, 30.0, 30.0]),
    ("Brick wall", [6.0, 10.0, 12.0]),
    ("Concrete block wall", [10.0, 15.0, 17.0]),
    ("Poured concrete wall", [15.0, 20.0, 22.0]),
    ("Metal door or elevator", [20.0, 25.0, 30.0]),
    ("Human body", [3.0, 5.0, 5.0]),
];

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkInput {
    pub tx_power_dbm: f64,
    pub tx_cable_db: f64,
    pub tx_gain_dbi: f64,
    pub rx_gain_dbi: f64,
    pub rx_cable_db: f64,
    pub freq_mhz: f64,
    pub distance_m: f64,
    /// Walls, foliage, rain and other losses on the path.
    pub extra_loss_db: f64,
    pub rx_sensitivity_dbm: f64,
    pub noise_dbm: f64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LinkResult {
    pub eirp_dbm: f64,
    pub eirp_mw: f64,
    pub fspl_db: f64,
    pub rx_dbm: f64,
    pub margin_db: f64,
    pub snr_db: f64,
    /// First Fresnel zone radius at the midpoint.
    pub fresnel_m: f64,
    /// 60 percent of it: the usual clearance target.
    pub fresnel60_m: f64,
    /// Distance where the margin reaches 0 dB with the same losses.
    pub max_distance_m: f64,
}

fn finite(name: &str, v: f64, lo: f64, hi: f64) -> Result<(), String> {
    if !v.is_finite() || v < lo || v > hi {
        return Err(format!("{name} must be between {lo} and {hi}"));
    }
    Ok(())
}

/// Free-space path loss in dB for metres and MHz.
pub fn fspl_db(distance_m: f64, freq_mhz: f64) -> f64 {
    20.0 * distance_m.log10() + 20.0 * freq_mhz.log10() - 27.55
}

pub fn budget(i: &LinkInput) -> Result<LinkResult, String> {
    finite("Transmit power", i.tx_power_dbm, -50.0, 60.0)?;
    finite("Frequency", i.freq_mhz, 1.0, 100_000.0)?;
    finite("Distance", i.distance_m, 0.01, 10_000_000.0)?;
    for (n, v) in [
        ("Cable loss", i.tx_cable_db),
        ("Cable loss", i.rx_cable_db),
        ("Other losses", i.extra_loss_db),
    ] {
        finite(n, v, 0.0, 500.0)?;
    }
    finite("Antenna gain", i.tx_gain_dbi, -20.0, 60.0)?;
    finite("Antenna gain", i.rx_gain_dbi, -20.0, 60.0)?;
    finite("Receive sensitivity", i.rx_sensitivity_dbm, -150.0, 0.0)?;
    finite("Noise floor", i.noise_dbm, -150.0, 0.0)?;

    let eirp = i.tx_power_dbm - i.tx_cable_db + i.tx_gain_dbi;
    let fspl = fspl_db(i.distance_m, i.freq_mhz);
    let rx = eirp - fspl - i.extra_loss_db + i.rx_gain_dbi - i.rx_cable_db;
    let fspl_max = eirp - i.extra_loss_db + i.rx_gain_dbi - i.rx_cable_db - i.rx_sensitivity_dbm;
    let max_d = 10f64.powf((fspl_max + 27.55 - 20.0 * i.freq_mhz.log10()) / 20.0);
    let fresnel = 8.656 * ((i.distance_m / 1000.0) / (i.freq_mhz / 1000.0)).sqrt();
    let r = |v: f64| (v * 100.0).round() / 100.0;
    Ok(LinkResult {
        eirp_dbm: r(eirp),
        eirp_mw: r(10f64.powf(eirp / 10.0)),
        fspl_db: r(fspl),
        rx_dbm: r(rx),
        margin_db: r(rx - i.rx_sensitivity_dbm),
        snr_db: r(rx - i.noise_dbm),
        fresnel_m: r(fresnel),
        fresnel60_m: r(fresnel * 0.6),
        max_distance_m: r(max_d.min(1e9)),
    })
}

/// A power or gain value in every unit.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Converted {
    pub dbm: f64,
    pub mw: f64,
    pub w: f64,
    pub dbw: f64,
    pub dbi: f64,
    pub dbd: f64,
}

/// Convert from `unit` (dbm, mw, w, dbw for power; dbi, dbd for gain).
pub fn convert(value: f64, unit: &str) -> Result<Converted, String> {
    if !value.is_finite() {
        return Err("enter a number".into());
    }
    let dbm = match unit {
        "dbm" => value,
        "dbw" => value + 30.0,
        "mw" | "w" if value <= 0.0 => return Err("power must be above 0".into()),
        "mw" => 10.0 * value.log10(),
        "w" => 10.0 * value.log10() + 30.0,
        "dbi" | "dbd" => f64::NAN,
        _ => return Err(format!("unknown unit {unit}")),
    };
    let dbi = match unit {
        "dbi" => value,
        "dbd" => value + 2.15,
        _ => f64::NAN,
    };
    let r = |v: f64| {
        if v.is_finite() {
            (v * 10_000.0).round() / 10_000.0
        } else {
            0.0
        }
    };
    let mw = 10f64.powf(dbm / 10.0);
    Ok(Converted {
        dbm: r(dbm),
        mw: if mw.is_finite() {
            (mw * 1e6).round() / 1e6
        } else {
            0.0
        },
        w: if mw.is_finite() {
            (mw / 1000.0 * 1e9).round() / 1e9
        } else {
            0.0
        },
        dbw: r(dbm - 30.0),
        dbi: r(dbi),
        dbd: r(dbi - 2.15),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> LinkInput {
        LinkInput {
            tx_power_dbm: 20.0,
            tx_cable_db: 1.0,
            tx_gain_dbi: 23.0,
            rx_gain_dbi: 23.0,
            rx_cable_db: 1.0,
            freq_mhz: 5800.0,
            distance_m: 5000.0,
            extra_loss_db: 0.0,
            rx_sensitivity_dbm: -75.0,
            noise_dbm: -95.0,
        }
    }

    #[test]
    fn point_to_point_budget() {
        let r = budget(&input()).unwrap();
        assert_eq!(r.eirp_dbm, 42.0);
        // 20log10(5000) + 20log10(5800) - 27.55 = 73.98 + 75.27 - 27.55
        assert_eq!(r.fspl_db, 121.7);
        assert_eq!(r.rx_dbm, -57.7);
        assert_eq!(r.margin_db, 17.3);
        assert_eq!(r.snr_db, 37.3);
        // 8.656 * sqrt(5 / 5.8)
        assert_eq!(r.fresnel_m, 8.04);
        // Margin 17.3 dB more path loss: 5 km * 10^(17.3/20)
        assert!(
            (r.max_distance_m - 36_640.0).abs() < 50.0,
            "{}",
            r.max_distance_m
        );
    }

    #[test]
    fn rejects_bad_input() {
        let mut i = input();
        i.distance_m = 0.0;
        assert!(budget(&i).is_err());
        i.distance_m = f64::NAN;
        assert!(budget(&i).is_err());
    }

    #[test]
    fn conversions() {
        let c = convert(20.0, "dbm").unwrap();
        assert_eq!((c.mw, c.w, c.dbw), (100.0, 0.1, -10.0));
        assert_eq!(convert(1.0, "w").unwrap().dbm, 30.0);
        assert_eq!(convert(0.001, "mw").unwrap().dbm, -30.0);
        let g = convert(5.0, "dbd").unwrap();
        assert_eq!((g.dbi, g.dbd), (7.15, 5.0));
        assert!(convert(0.0, "mw").is_err());
        assert!(convert(1.0, "x").is_err());
    }
}
