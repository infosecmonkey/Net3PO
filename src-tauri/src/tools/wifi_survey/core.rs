//! Wi-Fi site survey: readings taken at points on a floor plan, the metrics
//! a heatmap can show, inverse distance weighted interpolation between the
//! points, coverage against a requirement, and rough AP position estimates.
//!
//! Positions are in floor plan pixels. Nothing here touches the radio; the
//! commands turn a Wi-Fi Analyzer scan into a [`Sample`].

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Survey file format version written by this build.
pub const FILE_VERSION: u32 = 1;
/// Most points one survey keeps.
pub const MAX_SAMPLES: usize = 5000;
/// Most AP readings kept per point.
pub const MAX_READINGS: usize = 512;
/// Largest grid side the heatmap computes.
pub const MAX_GRID_SIDE: u32 = 400;
/// Largest floor plan side, in pixels.
pub const MAX_PLAN_SIDE: f64 = 20_000.0;
/// Readings at or above this count toward "APs heard" and roaming.
pub const USABLE_DBM: i32 = -75;
/// Readings at or above this count as co-channel contention.
pub const CONTENTION_DBM: i32 = -85;
/// Noise floor assumed for SNR when the OS reports none.
pub const DEFAULT_NOISE_DBM: i32 = -95;

#[derive(Debug, Error, PartialEq)]
pub enum SurveyError {
    #[error("too many survey points (limit {MAX_SAMPLES})")]
    TooManySamples,
    #[error("point {0} is outside the floor plan")]
    OutOfPlan(usize),
    #[error("floor plan size is not valid")]
    BadPlan,
    #[error("heatmap grid must be 1 to {MAX_GRID_SIDE} cells per side")]
    BadGrid,
    #[error("this survey file was written by a newer Net3PO (version {0})")]
    NewerFile(u32),
}

/// One access point heard at a survey point.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Reading {
    /// BSSID as `aa:bb:cc:dd:ee:ff`; empty when the OS hides it.
    #[serde(default)]
    pub bssid: String,
    #[serde(default)]
    pub ssid: String,
    pub rssi_dbm: i32,
    #[serde(default)]
    pub noise_dbm: Option<i32>,
    /// "2.4", "5" or "6".
    pub band: String,
    pub channel: u32,
    #[serde(default)]
    pub width_mhz: u32,
    #[serde(default)]
    pub low_channel: u32,
    #[serde(default)]
    pub high_channel: u32,
    #[serde(default)]
    pub connected: bool,
}

/// The connection at a survey point.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct LinkReading {
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub tx_rate_mbps: Option<f64>,
    pub channel: Option<u32>,
}

/// Everything measured at one point on the plan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    pub x: f64,
    pub y: f64,
    pub at_ms: u64,
    pub readings: Vec<Reading>,
    #[serde(default)]
    pub link: Option<LinkReading>,
}

/// What a heatmap shows.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Metric {
    /// Strongest matching AP, dBm.
    Signal,
    /// Strongest matching AP minus its noise floor, dB.
    Snr,
    /// Noise floor, dBm.
    Noise,
    /// Matching APs at or above [`USABLE_DBM`].
    ApCount,
    /// Other APs heard on the strongest AP's channels at or above [`CONTENTION_DBM`].
    CoChannel,
    /// Second strongest matching AP, dBm, for roaming overlap.
    SecondSignal,
    /// Connected link transmit rate, Mbps.
    TxRate,
}

impl Metric {
    /// True when bigger numbers are better (used for coverage).
    pub fn higher_is_better(self) -> bool {
        !matches!(self, Metric::Noise | Metric::CoChannel)
    }
}

/// Which readings a metric looks at. Empty fields match everything.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct Filter {
    pub ssid: String,
    pub bssid: String,
    pub band: String,
}

impl Filter {
    fn matches(&self, r: &Reading) -> bool {
        (self.ssid.is_empty() || r.ssid == self.ssid)
            && (self.bssid.is_empty() || r.bssid.eq_ignore_ascii_case(&self.bssid))
            && (self.band.is_empty() || r.band == self.band)
    }
}

fn overlaps(a: &Reading, b: &Reading) -> bool {
    if a.band != b.band {
        return false;
    }
    let span = |r: &Reading| {
        if r.low_channel > 0 && r.high_channel >= r.low_channel {
            (r.low_channel, r.high_channel)
        } else {
            (r.channel, r.channel)
        }
    };
    let ((al, ah), (bl, bh)) = (span(a), span(b));
    // 2.4 GHz channels 5 MHz apart still overlap up to 4 channels away.
    let slack = if a.band == "2.4" { 4 } else { 0 };
    al <= bh + slack && bl <= ah + slack
}

/// The metric's value at one point, or None when it cannot be measured there.
pub fn value(s: &Sample, metric: Metric, filter: &Filter) -> Option<f64> {
    let mut hits: Vec<&Reading> = s.readings.iter().filter(|r| filter.matches(r)).collect();
    hits.sort_by_key(|r| std::cmp::Reverse(r.rssi_dbm));
    let best = hits.first();
    match metric {
        Metric::Signal => best.map(|r| r.rssi_dbm as f64),
        Metric::Snr => best.map(|r| (r.rssi_dbm - r.noise_dbm.unwrap_or(DEFAULT_NOISE_DBM)) as f64),
        Metric::Noise => s
            .readings
            .iter()
            .filter_map(|r| r.noise_dbm)
            .chain(s.link.as_ref().and_then(|l| l.noise_dbm))
            .min()
            .map(f64::from),
        Metric::ApCount => Some(hits.iter().filter(|r| r.rssi_dbm >= USABLE_DBM).count() as f64),
        Metric::CoChannel => {
            let b = best?;
            let n = s
                .readings
                .iter()
                .filter(|r| !std::ptr::eq(*r, *b) && r.rssi_dbm >= CONTENTION_DBM)
                // Virtual BSSIDs of the same radio share airtime, not contend.
                .filter(|r| r.bssid.is_empty() || !same_radio(&r.bssid, &b.bssid))
                .filter(|r| overlaps(r, b))
                .count();
            Some(n as f64)
        }
        Metric::SecondSignal => hits.get(1).map(|r| r.rssi_dbm as f64),
        Metric::TxRate => s.link.as_ref().and_then(|l| l.tx_rate_mbps),
    }
}

/// True when two BSSIDs differ only in the last nibble or the locally
/// administered bit, the usual pattern for SSIDs on one radio.
pub fn same_radio(a: &str, b: &str) -> bool {
    let parse = |s: &str| -> Option<[u8; 6]> {
        let mut out = [0u8; 6];
        let mut parts = s.split([':', '-']);
        for o in &mut out {
            *o = u8::from_str_radix(parts.next()?, 16).ok()?;
        }
        parts.next().is_none().then_some(out)
    };
    let (Some(a), Some(b)) = (parse(a), parse(b)) else {
        return false;
    };
    a[1..5] == b[1..5] && (a[0] | 0x02) == (b[0] | 0x02) && (a[5] & 0xf0) == (b[5] & 0xf0)
}

/// An interpolated metric over the plan. `values` is row-major, `cols` by
/// `rows`; None marks cells too far from any point to guess.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Grid {
    pub cols: u32,
    pub rows: u32,
    pub values: Vec<Option<f32>>,
    pub min: Option<f32>,
    pub max: Option<f32>,
    /// Points that had a value for this metric.
    pub points: usize,
}

/// Interpolate `metric` over a `width` x `height` plan on a `cols` x `rows`
/// grid. Each cell is an inverse distance squared average of the points
/// within `radius` plan pixels; cells with no point in range are None.
#[allow(clippy::too_many_arguments)]
pub fn heatmap(
    samples: &[Sample],
    metric: Metric,
    filter: &Filter,
    width: f64,
    height: f64,
    cols: u32,
    rows: u32,
    radius: f64,
) -> Result<Grid, SurveyError> {
    if !(width > 0.0 && height > 0.0 && width <= MAX_PLAN_SIDE && height <= MAX_PLAN_SIDE) {
        return Err(SurveyError::BadPlan);
    }
    if cols == 0 || rows == 0 || cols > MAX_GRID_SIDE || rows > MAX_GRID_SIDE {
        return Err(SurveyError::BadGrid);
    }
    if samples.len() > MAX_SAMPLES {
        return Err(SurveyError::TooManySamples);
    }
    let pts: Vec<(f64, f64, f64)> = samples
        .iter()
        .filter(|s| s.x.is_finite() && s.y.is_finite())
        .filter_map(|s| value(s, metric, filter).map(|v| (s.x, s.y, v)))
        .collect();
    let radius = if radius.is_finite() && radius > 0.0 {
        radius
    } else {
        width.max(height)
    };
    let r2 = radius * radius;
    let (cw, ch) = (width / cols as f64, height / rows as f64);
    let mut values = Vec::with_capacity((cols * rows) as usize);
    let (mut min, mut max) = (f32::INFINITY, f32::NEG_INFINITY);
    for row in 0..rows {
        let cy = (row as f64 + 0.5) * ch;
        for col in 0..cols {
            let cx = (col as f64 + 0.5) * cw;
            let (mut num, mut den) = (0.0, 0.0);
            let mut exact = None;
            for &(x, y, v) in &pts {
                let d2 = (x - cx).powi(2) + (y - cy).powi(2);
                if d2 > r2 {
                    continue;
                }
                if d2 < 1e-6 {
                    exact = Some(v);
                    break;
                }
                let w = 1.0 / d2;
                num += w * v;
                den += w;
            }
            let v = exact.or((den > 0.0).then(|| num / den)).map(|v| v as f32);
            if let Some(v) = v {
                min = min.min(v);
                max = max.max(v);
            }
            values.push(v);
        }
    }
    Ok(Grid {
        cols,
        rows,
        min: min.is_finite().then_some(min),
        max: max.is_finite().then_some(max),
        values,
        points: pts.len(),
    })
}

/// Coverage of the surveyed area: the share of cells with a value that meet
/// `threshold`, as a percentage. None when no cell has a value.
pub fn coverage(grid: &Grid, threshold: f64, higher_is_better: bool) -> Option<f64> {
    let known: Vec<f32> = grid.values.iter().flatten().copied().collect();
    if known.is_empty() {
        return None;
    }
    let ok = known
        .iter()
        .filter(|&&v| {
            if higher_is_better {
                v as f64 >= threshold
            } else {
                v as f64 <= threshold
            }
        })
        .count();
    Some(ok as f64 * 100.0 / known.len() as f64)
}

/// An AP heard during the survey, with a rough position.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ApSummary {
    pub bssid: String,
    pub ssid: String,
    pub band: String,
    pub channel: u32,
    pub width_mhz: u32,
    pub best_dbm: i32,
    /// Points that heard it.
    pub heard: usize,
    /// Signal-weighted centre of the strongest points. Only a hint: walls
    /// and antenna patterns skew it.
    pub x: f64,
    pub y: f64,
}

/// Points used for each AP's position estimate.
const ESTIMATE_POINTS: usize = 3;

/// Every AP with a BSSID, strongest first, with a position weighted toward
/// the points where it was loudest (linear milliwatts).
pub fn access_points(samples: &[Sample]) -> Vec<ApSummary> {
    // Per BSSID: the strongest reading and every (x, y, dBm) it was heard at.
    type Heard = (Reading, Vec<(f64, f64, i32)>);
    let mut by: HashMap<String, Heard> = HashMap::new();
    for s in samples {
        for r in &s.readings {
            if r.bssid.is_empty() {
                continue;
            }
            let e = by
                .entry(r.bssid.to_ascii_lowercase())
                .or_insert_with(|| (r.clone(), Vec::new()));
            if r.rssi_dbm > e.0.rssi_dbm {
                e.0 = r.clone();
            }
            e.1.push((s.x, s.y, r.rssi_dbm));
        }
    }
    let mut out: Vec<ApSummary> = by
        .into_iter()
        .map(|(bssid, (best, mut pts))| {
            pts.sort_by_key(|p| std::cmp::Reverse(p.2));
            let top = &pts[..pts.len().min(ESTIMATE_POINTS)];
            let w: Vec<f64> = top.iter().map(|p| 10f64.powf(p.2 as f64 / 10.0)).collect();
            let total: f64 = w.iter().sum();
            let (x, y) = top.iter().zip(&w).fold((0.0, 0.0), |(x, y), (p, w)| {
                (x + p.0 * w / total, y + p.1 * w / total)
            });
            ApSummary {
                bssid,
                ssid: best.ssid,
                band: best.band,
                channel: best.channel,
                width_mhz: best.width_mhz,
                best_dbm: best.rssi_dbm,
                heard: pts.len(),
                x,
                y,
            }
        })
        .collect();
    out.sort_by(|a, b| b.best_dbm.cmp(&a.best_dbm).then(a.bssid.cmp(&b.bssid)));
    out
}

/// Floor plan scale: plan pixels per metre, from two points a known
/// distance apart.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Scale {
    pub px_per_m: f64,
    /// "m" or "ft", for display.
    pub unit: String,
}

/// The floor plan picture.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Plan {
    pub name: String,
    /// `data:image/...;base64,` URL; empty for a blank grid.
    pub image: String,
    pub width: f64,
    pub height: f64,
}

/// A saved survey.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SurveyFile {
    pub version: u32,
    pub name: String,
    pub plan: Plan,
    pub scale: Scale,
    pub samples: Vec<Sample>,
    pub notes: String,
}

/// Check a survey read from disk or sent by the panel. Trims oversized
/// reading lists rather than rejecting the file.
pub fn validate(mut f: SurveyFile) -> Result<SurveyFile, SurveyError> {
    if f.version > FILE_VERSION {
        return Err(SurveyError::NewerFile(f.version));
    }
    let p = &f.plan;
    if !(p.width > 0.0 && p.height > 0.0 && p.width <= MAX_PLAN_SIDE && p.height <= MAX_PLAN_SIDE) {
        return Err(SurveyError::BadPlan);
    }
    if f.samples.len() > MAX_SAMPLES {
        return Err(SurveyError::TooManySamples);
    }
    for (i, s) in f.samples.iter_mut().enumerate() {
        let inside = |v: f64, max: f64| v.is_finite() && (0.0..=max).contains(&v);
        if !inside(s.x, p.width) || !inside(s.y, p.height) {
            return Err(SurveyError::OutOfPlan(i + 1));
        }
        s.readings.truncate(MAX_READINGS);
    }
    if !(f.scale.px_per_m.is_finite() && f.scale.px_per_m > 0.0) {
        f.scale.px_per_m = 0.0;
    }
    f.version = FILE_VERSION;
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd(bssid: &str, ssid: &str, rssi: i32, band: &str, ch: u32) -> Reading {
        Reading {
            bssid: bssid.to_string(),
            ssid: ssid.to_string(),
            rssi_dbm: rssi,
            noise_dbm: Some(-92),
            band: band.to_string(),
            channel: ch,
            width_mhz: 20,
            low_channel: ch,
            high_channel: ch,
            connected: false,
        }
    }

    fn at(x: f64, y: f64, readings: Vec<Reading>) -> Sample {
        Sample {
            x,
            y,
            at_ms: 0,
            readings,
            link: None,
        }
    }

    const A: &str = "02:00:00:00:00:10";
    const A2: &str = "02:00:00:00:00:11";
    const B: &str = "02:00:00:00:01:20";

    #[test]
    fn metrics_at_a_point() {
        let s = at(
            0.0,
            0.0,
            vec![
                rd(A, "corp", -55, "5", 36),
                rd(A2, "guest", -56, "5", 36),
                rd(B, "corp", -70, "5", 36),
                rd("02:00:00:00:02:30", "corp", -80, "5", 149),
                rd("02:00:00:00:03:40", "other", -60, "2.4", 3),
            ],
        );
        let all = Filter::default();
        let corp = Filter {
            ssid: "corp".to_string(),
            ..Default::default()
        };
        assert_eq!(value(&s, Metric::Signal, &all), Some(-55.0));
        assert_eq!(value(&s, Metric::Snr, &all), Some(37.0));
        assert_eq!(value(&s, Metric::Noise, &all), Some(-92.0));
        assert_eq!(value(&s, Metric::ApCount, &corp), Some(2.0));
        assert_eq!(value(&s, Metric::SecondSignal, &corp), Some(-70.0));
        // B shares channel 36; A2 is the same radio; 149 and 2.4 do not overlap.
        assert_eq!(value(&s, Metric::CoChannel, &corp), Some(1.0));
        assert_eq!(value(&s, Metric::TxRate, &all), None);
        let band = Filter {
            band: "2.4".to_string(),
            ..Default::default()
        };
        assert_eq!(value(&s, Metric::Signal, &band), Some(-60.0));
        let none = Filter {
            ssid: "nope".to_string(),
            ..Default::default()
        };
        assert_eq!(value(&s, Metric::Signal, &none), None);
        assert_eq!(value(&s, Metric::ApCount, &none), Some(0.0));
    }

    #[test]
    fn two_four_overlap_and_radio_match() {
        let a = rd(A, "x", -50, "2.4", 1);
        assert!(overlaps(&a, &rd(B, "x", -50, "2.4", 4)));
        assert!(!overlaps(&a, &rd(B, "x", -50, "2.4", 6)));
        assert!(same_radio(A, A2));
        assert!(same_radio("00:11:22:33:44:50", "02:11:22:33:44:5f"));
        assert!(!same_radio(A, B));
        assert!(!same_radio("bad", A));
    }

    #[test]
    fn interpolates_between_points() {
        let s = vec![
            at(0.0, 50.0, vec![rd(A, "c", -40, "5", 36)]),
            at(100.0, 50.0, vec![rd(A, "c", -80, "5", 36)]),
        ];
        let g = heatmap(
            &s,
            Metric::Signal,
            &Filter::default(),
            100.0,
            100.0,
            10,
            10,
            1000.0,
        )
        .unwrap();
        assert_eq!(g.values.len(), 100);
        assert_eq!(g.points, 2);
        let row = &g.values[50..60];
        // Monotonic from the strong side to the weak side, symmetric midpoint.
        for w in row.windows(2) {
            assert!(w[0].unwrap() > w[1].unwrap());
        }
        let mid = (row[4].unwrap() + row[5].unwrap()) / 2.0;
        assert!((mid + 60.0).abs() < 0.01, "{mid}");
        assert!(g.max.unwrap() <= -40.0 && g.min.unwrap() >= -80.0);
        assert_eq!(coverage(&g, -60.0, true), Some(50.0));
        assert_eq!(coverage(&g, -60.0, false), Some(50.0));
    }

    #[test]
    fn radius_masks_far_cells() {
        let s = vec![at(5.0, 5.0, vec![rd(A, "c", -50, "5", 36)])];
        let g = heatmap(
            &s,
            Metric::Signal,
            &Filter::default(),
            100.0,
            100.0,
            10,
            10,
            10.0,
        )
        .unwrap();
        assert_eq!(g.values[0], Some(-50.0));
        assert_eq!(g.values[99], None);
        let empty = heatmap(
            &[],
            Metric::Signal,
            &Filter::default(),
            10.0,
            10.0,
            2,
            2,
            5.0,
        )
        .unwrap();
        assert!(empty.values.iter().all(Option::is_none));
        assert_eq!(coverage(&empty, -67.0, true), None);
    }

    #[test]
    fn rejects_bad_input() {
        let f = Filter::default();
        assert_eq!(
            heatmap(&[], Metric::Signal, &f, 0.0, 10.0, 2, 2, 1.0),
            Err(SurveyError::BadPlan)
        );
        assert_eq!(
            heatmap(&[], Metric::Signal, &f, f64::NAN, 10.0, 2, 2, 1.0),
            Err(SurveyError::BadPlan)
        );
        assert_eq!(
            heatmap(&[], Metric::Signal, &f, 10.0, 10.0, 0, 2, 1.0),
            Err(SurveyError::BadGrid)
        );
        assert_eq!(
            heatmap(
                &[],
                Metric::Signal,
                &f,
                10.0,
                10.0,
                2,
                MAX_GRID_SIDE + 1,
                1.0
            ),
            Err(SurveyError::BadGrid)
        );
        // NaN points are skipped, not propagated.
        let s = vec![at(f64::NAN, 1.0, vec![rd(A, "c", -50, "5", 36)])];
        let g = heatmap(&s, Metric::Signal, &f, 10.0, 10.0, 2, 2, f64::NAN).unwrap();
        assert_eq!(g.points, 0);
    }

    #[test]
    fn estimates_ap_positions() {
        let s = vec![
            at(
                0.0,
                0.0,
                vec![rd(A, "c", -40, "5", 36), rd(B, "c", -80, "5", 44)],
            ),
            at(
                100.0,
                0.0,
                vec![rd(A, "c", -70, "5", 36), rd(B, "c", -45, "5", 44)],
            ),
            at(50.0, 0.0, vec![rd("", "hidden", -30, "5", 36)]),
        ];
        let aps = access_points(&s);
        assert_eq!(aps.len(), 2);
        assert_eq!(aps[0].bssid, A);
        assert_eq!(aps[0].best_dbm, -40);
        assert_eq!(aps[0].heard, 2);
        assert!(aps[0].x < 1.0, "{}", aps[0].x);
        assert!(aps[1].x > 99.0, "{}", aps[1].x);
    }

    #[test]
    fn validates_files() {
        let good = SurveyFile {
            version: 1,
            plan: Plan {
                width: 100.0,
                height: 50.0,
                ..Default::default()
            },
            scale: Scale {
                px_per_m: f64::INFINITY,
                unit: "m".to_string(),
            },
            samples: vec![at(
                10.0,
                10.0,
                (0..MAX_READINGS + 5)
                    .map(|i| rd("", "x", -50 - (i % 40) as i32, "5", 36))
                    .collect(),
            )],
            ..Default::default()
        };
        let v = validate(good.clone()).unwrap();
        assert_eq!(v.samples[0].readings.len(), MAX_READINGS);
        assert_eq!(v.scale.px_per_m, 0.0);
        let mut out = good.clone();
        out.samples[0].x = 101.0;
        assert_eq!(validate(out), Err(SurveyError::OutOfPlan(1)));
        let mut newer = good.clone();
        newer.version = 99;
        assert_eq!(validate(newer), Err(SurveyError::NewerFile(99)));
        let mut plan = good;
        plan.plan.width = -1.0;
        assert_eq!(validate(plan), Err(SurveyError::BadPlan));
        let json = r#"{"version":1,"plan":{"width":10,"height":10},
            "samples":[{"x":1,"y":2,"atMs":5,"readings":[{"rssiDbm":-60,"band":"5","channel":36}]}]}"#;
        let f: SurveyFile = serde_json::from_str(json).unwrap();
        assert!(validate(f).is_ok());
    }
}
