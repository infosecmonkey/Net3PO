//! Tauri commands for the User-Agent parser.

use std::io::Read;

use super::core::{self, Analysis, MAX_INPUT};

/// Parse pasted text: one User-Agent, request headers or log lines.
#[tauri::command]
pub async fn ua_parse(text: String) -> Analysis {
    tokio::task::spawn_blocking(move || core::analyze(&text))
        .await
        .unwrap_or_default()
}

/// A log file read for parsing: its text and whether it was cut at 5 MB.
#[derive(serde::Serialize)]
pub struct LoadedFile {
    pub text: String,
    pub cut: bool,
}

/// Read up to 5 MB of a log file; invalid UTF-8 is replaced.
#[tauri::command]
pub async fn ua_read_file(path: String) -> Result<LoadedFile, String> {
    tokio::task::spawn_blocking(move || {
        let f = std::fs::File::open(&path).map_err(|e| format!("could not open {path}: {e}"))?;
        let mut buf = Vec::new();
        f.take(MAX_INPUT as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("could not read {path}: {e}"))?;
        let cut = buf.len() > MAX_INPUT;
        if cut {
            buf.truncate(MAX_INPUT);
            // Drop the partial last line.
            if let Some(nl) = buf.iter().rposition(|b| *b == b'\n') {
                buf.truncate(nl + 1);
            }
        }
        Ok(LoadedFile {
            text: String::from_utf8_lossy(&buf).into_owned(),
            cut,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Write an export (CSV) to the path chosen in the save dialog.
#[tauri::command]
pub async fn ua_save_file(path: String, text: String) -> Result<(), String> {
    if text.len() > 50 * 1024 * 1024 {
        return Err("export is larger than 50 MB".into());
    }
    tokio::task::spawn_blocking(move || {
        std::fs::write(&path, text).map_err(|e| format!("could not write {path}: {e}"))
    })
    .await
    .map_err(|e| e.to_string())?
}
