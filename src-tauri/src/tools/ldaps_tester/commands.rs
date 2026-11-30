//! Tauri commands for the LDAPS tester. The test connects only when the user
//! clicks Run, streams its log to the panel, and can be cancelled.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tauri::State;
use tauri::ipc::Channel;
use tokio::task::AbortHandle;

use super::core::{self, Level, TestOptions};

/// Running tests, by run id, so Cancel can stop them.
#[derive(Default)]
pub struct LdapsRegistry {
    inner: Arc<Mutex<HashMap<u32, AbortHandle>>>,
}

/// Progress sent to the panel.
#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum LdapsEvent {
    /// One log line.
    Line { level: Level, text: String },
    /// The test ended.
    Done {
        ok: bool,
        cancelled: bool,
        error: Option<String>,
        elapsed_ms: u64,
    },
}

/// Run one test, streaming log lines to `on_event`.
#[tauri::command]
pub async fn ldaps_test(
    registry: State<'_, LdapsRegistry>,
    run_id: u32,
    options: TestOptions,
    on_event: Channel<LdapsEvent>,
) -> Result<(), String> {
    let started = std::time::Instant::now();
    let events = on_event.clone();
    let task = tokio::spawn(async move {
        let mut sink = move |level: Level, text: String| {
            let _ = events.send(LdapsEvent::Line { level, text });
        };
        core::run(&options, &mut sink).await
    });
    let reg = registry.inner.clone();
    reg.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(run_id, task.abort_handle());
    let res = task.await;
    reg.lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&run_id);
    let elapsed_ms = started.elapsed().as_millis() as u64;
    if let Ok(Err(e)) = &res {
        let _ = on_event.send(LdapsEvent::Line {
            level: Level::Fail,
            text: e.to_string(),
        });
    }
    let done = match res {
        Ok(Ok(())) => LdapsEvent::Done {
            ok: true,
            cancelled: false,
            error: None,
            elapsed_ms,
        },
        Ok(Err(e)) => LdapsEvent::Done {
            ok: false,
            cancelled: false,
            error: Some(e.to_string()),
            elapsed_ms,
        },
        Err(e) if e.is_cancelled() => LdapsEvent::Done {
            ok: false,
            cancelled: true,
            error: None,
            elapsed_ms,
        },
        Err(e) => LdapsEvent::Done {
            ok: false,
            cancelled: false,
            error: Some(format!("test stopped: {e}")),
            elapsed_ms,
        },
    };
    let _ = on_event.send(done);
    Ok(())
}

/// Cancel a running test.
#[tauri::command]
pub fn ldaps_cancel(registry: State<'_, LdapsRegistry>, run_id: u32) {
    if let Some(h) = registry
        .inner
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&run_id)
    {
        h.abort();
    }
}
