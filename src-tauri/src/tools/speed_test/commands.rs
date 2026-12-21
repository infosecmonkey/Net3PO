//! Tauri commands for the speed test.

use std::sync::atomic::{AtomicBool, Ordering};

use tauri::ipc::Channel;

use super::core::{self, CustomServer, RunRequest, Server, SpeedResult};
use super::net::{self, SpeedEvent};
use super::servers;

/// One run at a time.
static RUNNING: AtomicBool = AtomicBool::new(false);
/// Set by `speed_cancel`.
pub static CANCEL: AtomicBool = AtomicBool::new(false);
/// Largest export file.
const MAX_EXPORT: usize = 20 * 1024 * 1024;

struct RunGuard;

impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}

/// The servers that ship with the app.
#[tauri::command]
pub fn speed_builtin() -> Vec<Server> {
    servers::builtin()
}

/// Fetch the LibreSpeed public server list.
#[tauri::command]
pub async fn speed_librespeed() -> Result<Vec<Server>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        servers::parse_librespeed(&net::fetch(servers::LIBRESPEED_LIST, false, None)?)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Check a saved server and resolve its endpoints.
#[tauri::command]
pub fn speed_custom(server: CustomServer) -> Result<Server, String> {
    core::custom_server(&server)
}

/// Run a test, streaming progress.
#[tauri::command]
pub async fn speed_run(
    req: RunRequest,
    on_event: Channel<SpeedEvent>,
) -> Result<SpeedResult, String> {
    core::validate(&req)?;
    if RUNNING.swap(true, Ordering::AcqRel) {
        return Err("A speed test is already running.".into());
    }
    CANCEL.store(false, Ordering::Relaxed);
    tauri::async_runtime::spawn_blocking(move || {
        let _guard = RunGuard;
        net::run(&req, &CANCEL, &|e| {
            let _ = on_event.send(e);
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Stop the running test.
#[tauri::command]
pub fn speed_cancel() {
    CANCEL.store(true, Ordering::Relaxed);
}

/// Write an export (CSV or JSON) chosen in the save dialog.
#[tauri::command]
pub fn speed_save(path: String, contents: String) -> Result<(), String> {
    if contents.len() > MAX_EXPORT {
        return Err("export larger than 20 MB".into());
    }
    std::fs::write(&path, contents).map_err(|e| format!("could not write {path}: {e}"))
}
