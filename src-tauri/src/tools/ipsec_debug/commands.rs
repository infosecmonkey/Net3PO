//! Tauri commands for the IPsec Debug Analyzer.

use super::compare::{self, Analysis};
use super::core::MAX_INPUT;

/// Analyze side A's debug, and side B's when given.
#[tauri::command]
pub async fn ipsec_debug_analyze(a: String, b: Option<String>) -> Result<Analysis, String> {
    if a.len() > MAX_INPUT || b.as_ref().is_some_and(|b| b.len() > MAX_INPUT) {
        return Err("debug larger than 20 MB".into());
    }
    tokio::task::spawn_blocking(move || compare::analyze(&a, b.as_deref()))
        .await
        .map_err(|e| e.to_string())
}

/// Read a saved debug chosen in the open dialog.
#[tauri::command]
pub async fn ipsec_debug_read_file(path: String) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        let meta = std::fs::metadata(&path).map_err(|e| format!("could not read {path}: {e}"))?;
        if meta.len() > MAX_INPUT as u64 {
            return Err("file larger than 20 MB".into());
        }
        let bytes = std::fs::read(&path).map_err(|e| format!("could not read {path}: {e}"))?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    })
    .await
    .map_err(|e| e.to_string())?
}
