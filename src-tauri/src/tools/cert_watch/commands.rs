//! Tauri commands for the certificate expiry watch.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;
use tauri::ipc::Channel;

use super::core::{self, BadLine, Outcome, Thresholds};
use crate::tools::tls_inspector::live::{self, LiveRequest};

/// Endpoints checked at the same time.
const PARALLEL: usize = 8;

static CANCEL: AtomicBool = AtomicBool::new(false);
static RUNNING: AtomicBool = AtomicBool::new(false);

struct RunGuard;

impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum WatchEvent {
    Started { total: usize, bad: Vec<BadLine> },
    Result { index: usize, outcome: Box<Outcome> },
    Done { cancelled: bool },
}

fn now_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

/// Check every endpoint in `text`, streaming one result per endpoint.
#[tauri::command]
pub async fn cert_watch_run(
    text: String,
    thresholds: Option<Thresholds>,
    on_event: Channel<WatchEvent>,
) -> Result<(), String> {
    let th = thresholds.unwrap_or_default();
    if th.fail_days > th.warn_days || th.warn_days > 3650 || th.fail_days < 0 {
        return Err(
            "Fail days must be 0 or more and no more than warn days (at most 3650).".into(),
        );
    }
    let (targets, bad) = core::parse_list(&text)?;
    if targets.is_empty() {
        return Err(if bad.is_empty() {
            "No endpoints. Type one host per line.".into()
        } else {
            "No line could be read as an endpoint.".into()
        });
    }
    if RUNNING.swap(true, Ordering::AcqRel) {
        return Err("A check is already running.".into());
    }
    let _guard = RunGuard;
    CANCEL.store(false, Ordering::Relaxed);
    let _ = on_event.send(WatchEvent::Started {
        total: targets.len(),
        bad,
    });
    let queue = Arc::new(std::sync::Mutex::new(
        targets.into_iter().enumerate().collect::<Vec<_>>(),
    ));
    let on_event = Arc::new(on_event);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..PARALLEL {
        let q = queue.clone();
        let ch = on_event.clone();
        set.spawn_blocking(move || {
            loop {
                if CANCEL.load(Ordering::Relaxed) {
                    return;
                }
                let next = q
                    .lock()
                    .map(|mut v| {
                        if v.is_empty() {
                            None
                        } else {
                            Some(v.remove(0))
                        }
                    })
                    .unwrap_or(None);
                let Some((index, t)) = next else { return };
                let req = LiveRequest {
                    target: t.host.clone(),
                    port: Some(t.port),
                    connect_ip: String::new(),
                    sni: true,
                    starttls: t.starttls,
                };
                let outcome = match live::inspect(&req) {
                    Ok(r) => core::grade(t, &r, th, now_ms()),
                    Err(e) => core::failed(t, e, now_ms()),
                };
                let _ = ch.send(WatchEvent::Result {
                    index,
                    outcome: Box::new(outcome),
                });
            }
        });
    }
    while set.join_next().await.is_some() {}
    let cancelled = CANCEL.swap(false, Ordering::Relaxed);
    let _ = on_event.send(WatchEvent::Done { cancelled });
    Ok(())
}

/// Stop after the endpoints in progress.
#[tauri::command]
pub fn cert_watch_cancel() {
    CANCEL.store(true, Ordering::Relaxed);
}

/// Results as CSV.
#[tauri::command]
pub fn cert_watch_csv(outcomes: Vec<Outcome>) -> String {
    core::csv(&outcomes)
}

/// Save exported text.
#[tauri::command]
pub fn cert_watch_save_text(path: String, contents: String) -> Result<(), String> {
    if contents.len() > 16 * 1024 * 1024 {
        return Err("The file is too large to save.".into());
    }
    std::fs::write(&path, contents).map_err(|e| format!("Could not save {path}: {e}"))
}
