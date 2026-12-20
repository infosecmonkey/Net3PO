//! Tauri commands for the Wi-Fi Analyzer. The panel calls `wifi_scan` in a
//! loop while running, so stopping is just not asking again.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use super::core::{Bss, analyze};
use super::platform::{self, Link, Location};
use crate::tools::mac_vendor;

/// One scan at a time; a second caller waits for the first.
static SCAN: Mutex<()> = Mutex::new(());

/// One analyzed scan.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Scan {
    pub interface: Option<String>,
    pub link: Option<Link>,
    pub networks: Vec<Bss>,
    pub warning: Option<String>,
    pub location: Location,
    pub os: &'static str,
    pub at_ms: u64,
}

pub(crate) fn run() -> Result<Scan, String> {
    let _guard = SCAN.lock().unwrap_or_else(|p| p.into_inner());
    let raw = platform::scan()?;
    let db = mac_vendor::database();
    let vendor = |b: &[u8; 6]| db.db.lookup(b).map(|(v, _)| v);
    let mut networks: Vec<Bss> = raw.entries.iter().map(|r| analyze(r, &vendor)).collect();
    networks.sort_by_key(|b| std::cmp::Reverse(b.rssi_dbm));
    Ok(Scan {
        interface: raw.interface,
        link: raw.link,
        networks,
        warning: raw.warning,
        location: platform::location(),
        os: std::env::consts::OS,
        at_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
    })
}

/// Scan once. Takes a few seconds on macOS while the radio sweeps channels.
#[tauri::command]
pub async fn wifi_scan() -> Result<Scan, String> {
    tokio::task::spawn_blocking(run)
        .await
        .map_err(|e| format!("scan task failed: {e}"))?
}

/// Location permission state (macOS); other systems report notNeeded.
#[tauri::command]
pub fn wifi_location() -> Location {
    platform::location()
}

/// Show the OS location prompt (macOS).
#[tauri::command]
pub fn wifi_request_location(app: tauri::AppHandle) {
    platform::request_location(&app);
}

#[cfg(test)]
mod tests {
    /// Live scan on this machine: `cargo test wifi_live -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn wifi_live() {
        match super::run() {
            Ok(s) => {
                println!(
                    "interface {:?} location {:?} warning {:?}",
                    s.interface, s.location, s.warning
                );
                println!(
                    "link {:?}",
                    s.link.as_ref().map(|l| (
                        l.rssi_dbm,
                        l.channel,
                        l.band,
                        l.width_mhz,
                        l.tx_rate_mbps
                    ))
                );
                for n in s.networks.iter().take(40) {
                    println!(
                        "{:>4} {:>3} {:>3}/{:<3} {:<4} {:<9} {:<22} {:?} {:?} ssid_len={} bssid={} els={}",
                        n.rssi_dbm,
                        n.band,
                        n.channel,
                        n.width_mhz,
                        n.center_channel,
                        n.generation.unwrap_or("-"),
                        n.security,
                        n.streams,
                        n.max_rate_mbps,
                        n.ssid.len(),
                        !n.bssid.is_empty(),
                        n.elements.len()
                    );
                }
                println!("total {}", s.networks.len());
            }
            Err(e) => println!("error: {e}"),
        }
    }
}
