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
