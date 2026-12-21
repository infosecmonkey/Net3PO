//! Tauri commands for the client health report.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use serde::Serialize;
use tauri::ipc::Channel;

use super::collect::{self, CANCEL};
use super::core::{self, HealthRequest, Report};

/// One run at a time.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Clears RUNNING when the run ends, however it ends.
struct RunGuard;

impl Drop for RunGuard {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub step: String,
    pub done: usize,
    pub total: usize,
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// The outside services the internet checks use, for the UI to name.
#[tauri::command]
pub fn health_services() -> Vec<String> {
    vec![
        collect::PUBLIC_IP_URL.into(),
        collect::CAPTIVE_URL.into(),
        "RIPEstat (ISP name for the public IP)".into(),
        "speed.cloudflare.com (speed test, when turned on)".into(),
    ]
}

/// Run every check and return the graded report.
#[tauri::command]
pub async fn health_run(
    req: HealthRequest,
    on_progress: Channel<Progress>,
) -> Result<Report, String> {
    if req.targets.len() > core::MAX_TARGETS {
        return Err(format!("At most {} targets.", core::MAX_TARGETS));
    }
    if RUNNING.swap(true, Ordering::AcqRel) {
        return Err("A health check is already running.".into());
    }
    let _guard = RunGuard;
    CANCEL.store(false, Ordering::Relaxed);
    let started_ms = unix_ms();
    let t = Instant::now();
    let send = |step: &str, done: usize, total: usize| {
        let _ = on_progress.send(Progress {
            step: step.into(),
            done,
            total,
        });
    };
    let facts = collect::gather(&req, &send).await;
    let was_cancelled = CANCEL.swap(false, Ordering::Relaxed);
    let mut checks = core::evaluate(&facts);
    if was_cancelled {
        checks.push(core::Check {
            section: "Collection".into(),
            title: "Stopped".into(),
            status: core::Status::Skip,
            value: String::new(),
            detail: "The run was stopped before every check finished.".into(),
        });
    }
    let (pass, warn, fail) = core::counts(&checks);
    Ok(Report {
        facts,
        checks,
        pass,
        warn,
        fail,
        started_ms,
        took_ms: t.elapsed().as_millis() as u64,
    })
}

/// Stop the running check after its current step.
#[tauri::command]
pub fn health_cancel() {
    CANCEL.store(true, Ordering::Relaxed);
}

/// Plain-text summary for a ticket.
#[tauri::command]
pub fn health_summary(report: Report, ticket: String, location: String) -> String {
    core::summary(&report, &ticket, &location)
}
