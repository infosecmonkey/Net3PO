//! Tauri commands for List Tools.

use super::core::{self, CompareRequest, CompareResult, ProcessRequest, ProcessResult};

/// Run the chosen steps on one list.
#[tauri::command]
pub fn list_process(req: ProcessRequest) -> Result<ProcessResult, String> {
    core::process(&req).map_err(|e| e.to_string())
}

/// Compare two lists.
#[tauri::command]
pub fn list_compare(req: CompareRequest) -> Result<CompareResult, String> {
    core::compare(&req).map_err(|e| e.to_string())
}

/// Save output to a file the user chose.
#[tauri::command]
pub fn list_save_text(path: String, contents: String) -> Result<(), String> {
    if contents.len() > 4 * core::MAX_TEXT {
        return Err("The output is too large to save.".into());
    }
    std::fs::write(&path, contents).map_err(|e| format!("Could not save {path}: {e}"))
}
