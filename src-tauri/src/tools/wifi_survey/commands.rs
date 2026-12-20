//! Tauri commands for the Wi-Fi site survey. Scanning reuses the Wi-Fi
//! Analyzer; the heatmap math is in [`super::core`].

use base64::Engine;
use serde::Serialize;

use super::core::{
    self, ApSummary, Filter, Grid, LinkReading, Metric, Reading, Sample, SurveyFile,
};
use crate::tools::wifi_scan::commands as scan;

/// Largest floor plan picture accepted.
const MAX_IMAGE_BYTES: u64 = 40_000_000;
/// Largest survey file accepted.
const MAX_FILE_BYTES: u64 = 120_000_000;

/// One scan as survey readings, plus what the panel needs to warn about.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SurveyScan {
    pub at_ms: u64,
    pub readings: Vec<Reading>,
    pub link: Option<LinkReading>,
    pub warning: Option<String>,
    pub location: crate::tools::wifi_scan::platform::Location,
    /// True when the OS hid BSSIDs, so per-AP views are not possible.
    pub no_bssids: bool,
}

fn to_survey(s: scan::Scan) -> SurveyScan {
    let mut readings: Vec<Reading> = s
        .networks
        .iter()
        .map(|n| Reading {
            bssid: n.bssid.clone(),
            ssid: if n.hidden {
                String::new()
            } else {
                n.ssid.clone()
            },
            rssi_dbm: n.rssi_dbm,
            noise_dbm: n.noise_dbm,
            band: n.band.to_string(),
            channel: n.channel,
            width_mhz: n.width_mhz,
            low_channel: n.low_channel,
            high_channel: n.high_channel,
            connected: n.connected,
        })
        .collect();
    readings.truncate(core::MAX_READINGS);
    let no_bssids = !readings.is_empty() && readings.iter().all(|r| r.bssid.is_empty());
    SurveyScan {
        at_ms: s.at_ms,
        link: s.link.map(|l| LinkReading {
            ssid: l.ssid,
            bssid: l.bssid,
            rssi_dbm: l.rssi_dbm,
            noise_dbm: l.noise_dbm,
            tx_rate_mbps: l.tx_rate_mbps,
            channel: l.channel,
        }),
        readings,
        warning: s.warning,
        location: s.location,
        no_bssids,
    }
}

/// Scan once for a survey point. Takes a few seconds on macOS.
#[tauri::command]
pub async fn survey_scan() -> Result<SurveyScan, String> {
    tokio::task::spawn_blocking(|| scan::run().map(to_survey))
        .await
        .map_err(|e| format!("scan task failed: {e}"))?
}

/// Heatmap values and the coverage against `threshold`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Heatmap {
    pub grid: Grid,
    pub coverage_pct: Option<f64>,
}

/// Interpolate `metric` over the plan.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn survey_heatmap(
    samples: Vec<Sample>,
    metric: Metric,
    filter: Filter,
    width: f64,
    height: f64,
    cols: u32,
    rows: u32,
    radius: f64,
    threshold: f64,
) -> Result<Heatmap, String> {
    tokio::task::spawn_blocking(move || {
        let grid = core::heatmap(&samples, metric, &filter, width, height, cols, rows, radius)
            .map_err(|e| e.to_string())?;
        let coverage_pct = core::coverage(&grid, threshold, metric.higher_is_better());
        Ok(Heatmap { grid, coverage_pct })
    })
    .await
    .map_err(|e| format!("heatmap task failed: {e}"))?
}

/// APs heard during the survey, with estimated positions.
#[tauri::command]
pub fn survey_aps(samples: Vec<Sample>) -> Vec<ApSummary> {
    core::access_points(&samples)
}

/// Floor plan types accepted, by magic bytes.
fn image_mime(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if b.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if b.len() > 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some("image/webp")
    } else if b.starts_with(b"BM") {
        Some("image/bmp")
    } else {
        None
    }
}

fn read_capped(path: &str, cap: u64) -> Result<Vec<u8>, String> {
    let len = std::fs::metadata(path)
        .map_err(|e| format!("could not read {path}: {e}"))?
        .len();
    if len > cap {
        return Err(format!("file is too large ({len} bytes, limit {cap})"));
    }
    std::fs::read(path).map_err(|e| format!("could not read {path}: {e}"))
}

/// Read a floor plan picture as a `data:` URL. PNG, JPEG, GIF, WebP and BMP.
#[tauri::command]
pub fn survey_read_image(path: String) -> Result<String, String> {
    let bytes = read_capped(&path, MAX_IMAGE_BYTES)?;
    let mime = image_mime(&bytes)
        .ok_or("not a PNG, JPEG, GIF, WebP or BMP picture (export a PDF plan as PNG first)")?;
    Ok(format!(
        "data:{mime};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(&bytes)
    ))
}

/// Only picture `data:` URLs may sit in a survey's plan.
fn check_plan_image(f: &SurveyFile) -> Result<(), String> {
    let img = &f.plan.image;
    if img.is_empty() {
        return Ok(());
    }
    let ok = img
        .strip_prefix("data:")
        .and_then(|r| r.split_once(";base64,"))
        .is_some_and(|(mime, _)| {
            matches!(
                mime,
                "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/bmp"
            )
        });
    if ok {
        Ok(())
    } else {
        Err("survey floor plan is not a supported picture".to_string())
    }
}

/// Save a survey as JSON.
#[tauri::command]
pub fn survey_save(path: String, survey: SurveyFile) -> Result<(), String> {
    check_plan_image(&survey)?;
    let survey = core::validate(survey).map_err(|e| e.to_string())?;
    let json = serde_json::to_vec(&survey).map_err(|e| e.to_string())?;
    std::fs::write(&path, json).map_err(|e| format!("could not write {path}: {e}"))
}

/// Open a saved survey.
#[tauri::command]
pub fn survey_open(path: String) -> Result<SurveyFile, String> {
    let bytes = read_capped(&path, MAX_FILE_BYTES)?;
    let f: SurveyFile =
        serde_json::from_slice(&bytes).map_err(|e| format!("not a Net3PO survey file: {e}"))?;
    check_plan_image(&f)?;
    core::validate(f).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_types() {
        assert_eq!(image_mime(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(image_mime(&[0xff, 0xd8, 0xff, 0xe0]), Some("image/jpeg"));
        assert_eq!(image_mime(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(image_mime(b"<svg onload=x>"), None);
        assert_eq!(image_mime(b"%PDF-1.7"), None);
    }

    #[test]
    fn plan_image_must_be_a_picture() {
        let mut f = SurveyFile::default();
        assert!(check_plan_image(&f).is_ok());
        f.plan.image = "data:image/png;base64,AAAA".to_string();
        assert!(check_plan_image(&f).is_ok());
        f.plan.image = "data:image/svg+xml;base64,AAAA".to_string();
        assert!(check_plan_image(&f).is_err());
        f.plan.image = "https://example.com/plan.png".to_string();
        assert!(check_plan_image(&f).is_err());
    }

    #[test]
    fn save_and_open_round_trip() {
        let dir = std::env::temp_dir().join(format!("n3p-survey-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.json").to_string_lossy().into_owned();
        let f = SurveyFile {
            name: "Floor 2".to_string(),
            plan: core::Plan {
                width: 800.0,
                height: 600.0,
                ..Default::default()
            },
            samples: vec![Sample {
                x: 10.0,
                y: 20.0,
                at_ms: 1,
                readings: Vec::new(),
                link: None,
            }],
            ..Default::default()
        };
        survey_save(path.clone(), f.clone()).unwrap();
        let back = survey_open(path).unwrap();
        assert_eq!(back.name, "Floor 2");
        assert_eq!(back.samples, f.samples);
        assert_eq!(back.version, core::FILE_VERSION);
        std::fs::remove_dir_all(dir).ok();
    }
}
