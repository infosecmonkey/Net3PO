//! Tauri commands for the cron and systemd timer builder.

use jiff::Timestamp;

use super::core::{self, Analysis, Explained, OutputRequest, Outputs, Syntax};

/// Analyze one cron or systemd expression; next runs shown in `zone`.
#[tauri::command]
pub fn cron_analyze(expr: String, syntax: Syntax, zone: String, count: usize) -> Analysis {
    core::analyze(&expr, syntax, &zone, count, Timestamp::now())
}

/// Explain every line of a crontab.
#[tauri::command]
pub fn cron_explain(text: String, system: bool, zone: String) -> Result<Explained, String> {
    core::explain(&text, system, &zone, Timestamp::now())
}

/// Write the crontab line, systemd units, CronJob and schtasks command.
#[tauri::command]
pub fn cron_render(req: OutputRequest) -> Outputs {
    core::render(&req)
}

/// Save a generated file (unit, crontab, CronJob).
#[tauri::command]
pub fn cron_save_text(path: String, contents: String) -> Result<(), String> {
    if contents.len() > core::MAX_CRONTAB {
        return Err("The file is too large to save.".into());
    }
    std::fs::write(&path, contents).map_err(|e| format!("Could not save {path}: {e}"))
}
