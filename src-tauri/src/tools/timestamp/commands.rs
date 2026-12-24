//! Tauri commands for the timestamp converter.

use jiff::Timestamp;

use super::core::{self, Conversion};

/// Convert a timestamp; show results in the IANA zone `zone`, and in
/// `local` (this computer's zone, from the UI) when given.
#[tauri::command]
pub fn ts_convert(input: String, zone: String, local: Option<String>) -> Conversion {
    local_too(core::convert(&input, &zone, Timestamp::now()), local)
}

/// The current time in every format.
#[tauri::command]
pub fn ts_now(zone: String, local: Option<String>) -> Conversion {
    local_too(core::now(&zone, Timestamp::now()), local)
}

fn local_too(c: Conversion, local: Option<String>) -> Conversion {
    match local {
        Some(l) => core::with_local(c, &l),
        None => c,
    }
}

/// Time between two timestamps, read like the converter's input.
#[tauri::command]
pub fn ts_between(
    from: String,
    to: String,
    zone: String,
    business: bool,
) -> Result<super::between::Between, String> {
    super::between::between(&from, &to, &zone, business, Timestamp::now())
}

/// One duration in every notation.
#[tauri::command]
pub fn ts_duration(input: String) -> Result<super::duration::DurationOut, String> {
    super::duration::convert(&input)
}

/// Total and average of one duration per line.
#[tauri::command]
pub fn ts_duration_sum(text: String) -> Result<super::duration::SumOut, String> {
    super::duration::sum(&text)
}

/// The meeting grid for `date` across `zones`.
#[tauri::command]
pub fn ts_meeting(
    date: String,
    zones: Vec<String>,
    work_start: u8,
    work_end: u8,
    weekdays_only: bool,
) -> Result<super::meeting::Meeting, String> {
    super::meeting::meeting(&date, &zones, work_start, work_end, weekdays_only)
}
