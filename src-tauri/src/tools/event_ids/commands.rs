//! Tauri commands for Event ID Lookup.

use super::core::{self, Results};

/// Search events and codes. `group` limits events to one group.
#[tauri::command]
pub fn event_ids_search(query: String, group: Option<String>) -> Results {
    core::search(&query, group.as_deref().unwrap_or(""))
}

/// Event groups in display order.
#[tauri::command]
pub fn event_ids_groups() -> Vec<&'static str> {
    core::GROUPS.to_vec()
}

/// Every coded-value table, for browsing.
#[tauri::command]
pub fn event_ids_codes() -> Vec<super::codes::Code> {
    super::codes::all()
}
