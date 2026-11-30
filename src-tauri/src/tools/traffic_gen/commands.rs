//! Tauri commands for the Traffic Generator. Nothing is sent until the user
//! clicks Start or Replay, and every run can be stopped.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::Serialize;
use tauri::State;
use tauri::ipc::Channel;

use super::core::{self, GenConfig};
use super::flows::{self, Capture, FlowSummary};
use super::generate::{self, Event};
use super::replay::{self, ReplayConfig, ReplayEvent};

/// Running generators and replays, and the capture loaded for replay.
#[derive(Default)]
pub struct TrafficRegistry {
    runs: Arc<Mutex<HashMap<u32, Arc<AtomicBool>>>>,
    capture: Mutex<Option<Arc<Capture>>>,
}

/// Generator progress.
#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum GenEvent {
    Event(Event),
    Done { elapsed_ms: u64, cancelled: bool },
}

/// What the panel shows after opening a capture.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Loaded {
    pub format: String,
    pub packets: u64,
    pub flows: Vec<FlowSummary>,
    pub warnings: Vec<String>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Stop a running generator or replay.
#[tauri::command]
pub fn traffic_stop(registry: State<'_, TrafficRegistry>, run_id: u32) {
    if let Some(f) = lock(&registry.runs).get(&run_id) {
        f.store(true, Ordering::Relaxed);
    }
}

/// Generate traffic until the duration ends or Stop.
#[tauri::command]
pub async fn traffic_generate(
    registry: State<'_, TrafficRegistry>,
    run_id: u32,
    config: GenConfig,
    on_event: Channel<GenEvent>,
) -> Result<(), String> {
    let plan = core::plan(&config)?;
    let stop = Arc::new(AtomicBool::new(false));
    let runs = registry.runs.clone();
    lock(&runs).insert(run_id, stop.clone());
    let started = Instant::now();
    let events = on_event.clone();
    let flag = stop.clone();
    let res = tokio::task::spawn_blocking(move || {
        generate::run(&plan, &flag, &|e| {
            let _ = events.send(GenEvent::Event(e));
        })
    })
    .await;
    lock(&runs).remove(&run_id);
    let _ = on_event.send(GenEvent::Done {
        elapsed_ms: started.elapsed().as_millis() as u64,
        cancelled: stop.load(Ordering::Relaxed),
    });
    res.map_err(|e| format!("generator stopped: {e}"))
}

/// Open a capture and list its replayable flows. The flows stay loaded for
/// `traffic_replay` until another capture is opened.
#[tauri::command]
pub async fn traffic_load_pcap(
    registry: State<'_, TrafficRegistry>,
    path: String,
) -> Result<Loaded, String> {
    let cap = tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&path).map_err(|e| format!("could not open {path}: {e}"))?;
        flows::parse(std::io::BufReader::new(file), |_| true)
    })
    .await
    .map_err(|e| e.to_string())??;
    let loaded = Loaded {
        format: cap.format.clone(),
        packets: cap.packets,
        flows: flows::summaries(&cap),
        warnings: cap.warnings.clone(),
    };
    *lock(&registry.capture) = Some(Arc::new(cap));
    Ok(loaded)
}

/// Replay the selected flows of the loaded capture.
#[tauri::command]
pub async fn traffic_replay(
    registry: State<'_, TrafficRegistry>,
    run_id: u32,
    config: ReplayConfig,
    on_event: Channel<ReplayEvent>,
) -> Result<(), String> {
    let cap = lock(&registry.capture)
        .clone()
        .ok_or("open a capture first")?;
    let plan = replay::plan(&config, cap.flows.len())?;
    let stop = Arc::new(AtomicBool::new(false));
    let runs = registry.runs.clone();
    lock(&runs).insert(run_id, stop.clone());
    let flag = stop.clone();
    let res = tokio::task::spawn_blocking(move || {
        replay::run(&cap.flows, &plan, &flag, &|e| {
            let _ = on_event.send(e);
        })
    })
    .await;
    lock(&runs).remove(&run_id);
    res.map_err(|e| format!("replay stopped: {e}"))
}
