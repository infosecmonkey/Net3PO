//! Tauri commands for the wireless calculators.

use serde::Serialize;

use super::channels::{self, Band, Domain, OverlapReport, Plan};
use super::codes::{self, Entry, Kind};
use super::link::{self, Converted, LinkInput, LinkResult};
use super::rates::{self, BeaconInput, BeaconResult, RateQuery, RateTable};

#[tauri::command]
pub fn wifi_channel_plan(band: Band, domain: Domain, width: u32) -> Result<Plan, String> {
    channels::plan(band, domain, width)
}

/// Bounded: the input is a pasted AP list.
#[tauri::command]
pub fn wifi_channel_check(band: Band, domain: Domain, input: String) -> OverlapReport {
    let text: String = input.chars().take(50_000).collect();
    channels::check(band, domain, &text)
}

#[tauri::command]
pub fn rf_link_budget(input: LinkInput) -> Result<LinkResult, String> {
    link::budget(&input)
}

#[tauri::command]
pub fn rf_convert(value: f64, unit: String) -> Result<Converted, String> {
    link::convert(value, &unit)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Material {
    pub name: &'static str,
    pub loss_db: [f64; 3],
}

#[tauri::command]
pub fn rf_materials() -> Vec<Material> {
    link::MATERIALS
        .iter()
        .map(|(name, loss_db)| Material {
            name,
            loss_db: *loss_db,
        })
        .collect()
}

#[tauri::command]
pub fn wifi_rate_table(query: RateQuery) -> Result<RateTable, String> {
    rates::table(&query)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Airtime {
    pub legacy_us: f64,
    pub modern_us: f64,
}

/// Airtime of one frame at a legacy rate and at an HT/VHT/HE/EHT MCS.
#[tauri::command]
pub fn wifi_airtime(
    bytes: u32,
    legacy_rate: f64,
    in_24ghz: bool,
    query: RateQuery,
    mcs: usize,
) -> Result<Airtime, String> {
    if !(14..=11_454).contains(&bytes) {
        return Err("frame size must be 14 to 11454 bytes".into());
    }
    Ok(Airtime {
        legacy_us: rates::legacy_airtime_us(bytes, legacy_rate, in_24ghz, false)?,
        modern_us: rates::modern_airtime_us(bytes, &query, mcs)?,
    })
}

#[tauri::command]
pub fn wifi_beacons(input: BeaconInput) -> Result<BeaconResult, String> {
    rates::beacons(&input)
}

#[tauri::command]
pub fn wifi_codes(query: String, kind: Option<Kind>) -> Vec<Entry> {
    codes::search(&query, kind)
}
