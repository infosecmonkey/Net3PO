//! Tauri commands for the Cloud CIDR Planner.

use super::core::{self, Plan, PlanRequest};

/// Largest export written to disk.
const MAX_SAVE: usize = 16 * 1024 * 1024;

/// Build a plan.
#[tauri::command]
pub fn cidr_plan(request: PlanRequest) -> Result<Plan, String> {
    core::plan(&request).map_err(|e| e.to_string())
}

/// Export a plan as "terraform", "fortigate" or "csv".
#[tauri::command]
pub fn cidr_export(request: PlanRequest, kind: String) -> Result<String, String> {
    let plan = core::plan(&request).map_err(|e| e.to_string())?;
    match kind.as_str() {
        "terraform" => Ok(core::terraform(&plan)),
        "fortigate" => Ok(core::fortigate(&plan, &request.name)),
        "csv" => Ok(core::csv(&plan)),
        _ => Err("Unknown export format.".into()),
    }
}

/// Write an export the user picked a path for.
#[tauri::command]
pub fn cidr_save_text(path: String, contents: String) -> Result<(), String> {
    if contents.len() > MAX_SAVE {
        return Err("The export is too large to save.".into());
    }
    std::fs::write(&path, contents).map_err(|e| format!("Could not save {path}: {e}"))
}
