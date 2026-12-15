//! Tauri commands for the Call Analyzer. A capture is analyzed once on a
//! blocking thread (progress and cancel over a channel) and kept in a small
//! registry; call detail, message text and audio are served from it.

use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tauri::State;
use tauri::ipc::Channel;
use thiserror::Error;

use super::core::{self, Analysis, CallDetail, CallSummary, StreamOut, Totals};

/// Captures kept loaded at once.
const MAX_SETS: usize = 3;

#[derive(Debug, Error)]
pub enum CallError {
    #[error("could not open {0}: {1}")]
    Open(String, std::io::Error),
    #[error("not a PCAP or PCAPNG file")]
    NotCapture,
    #[error("this capture is no longer loaded; open it again")]
    NotLoaded,
    #[error("no such call")]
    NoCall,
    #[error("no such stream")]
    NoStream,
    #[error("could not write {0}: {1}")]
    Write(String, std::io::Error),
    #[error("{0}")]
    Read(String),
}

impl Serialize for CallError {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

struct Loaded {
    path: String,
    analysis: Analysis,
}

#[derive(Default)]
pub struct CallRegistry {
    sets: Mutex<HashMap<u32, Loaded>>,
    order: Mutex<Vec<u32>>,
    cancel: Mutex<HashMap<u32, Arc<AtomicBool>>>,
}

#[derive(Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum OpenEvent {
    Progress { bytes: u64, total: u64 },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenResult {
    pub name: String,
    pub path: String,
    pub format: String,
    pub totals: Totals,
    pub calls: Vec<CallSummary>,
    pub unmatched: Vec<StreamOut>,
    pub warnings: Vec<String>,
    pub cancelled: bool,
}

fn is_capture_magic(b: &[u8]) -> bool {
    matches!(
        b.get(..4),
        Some([0xd4, 0xc3, 0xb2, 0xa1])
            | Some([0xa1, 0xb2, 0xc3, 0xd4])
            | Some([0x4d, 0x3c, 0xb2, 0xa1])
            | Some([0xa1, 0xb2, 0x3c, 0x4d])
            | Some([0x0a, 0x0d, 0x0d, 0x0a])
    )
}

fn open_capture(path: &str) -> Result<(std::fs::File, u64), CallError> {
    let mut f = std::fs::File::open(path).map_err(|e| CallError::Open(path.into(), e))?;
    let total = f.metadata().map(|m| m.len()).unwrap_or(0);
    let mut head = [0u8; 4];
    let n = f
        .read(&mut head)
        .map_err(|e| CallError::Open(path.into(), e))?;
    if n < 4 || !is_capture_magic(&head) {
        return Err(CallError::NotCapture);
    }
    let f = std::fs::File::open(path).map_err(|e| CallError::Open(path.into(), e))?;
    Ok((f, total))
}

fn set_cancel(registry: &CallRegistry, id: u32) -> Arc<AtomicBool> {
    let c = Arc::new(AtomicBool::new(false));
    registry
        .cancel
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(id, c.clone());
    c
}

fn clear_cancel(registry: &CallRegistry, id: u32) {
    registry
        .cancel
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&id);
}

/// Analyze a capture file.
#[tauri::command]
pub async fn call_open(
    registry: State<'_, CallRegistry>,
    id: u32,
    path: String,
    on_event: Channel<OpenEvent>,
) -> Result<OpenResult, CallError> {
    let cancel = set_cancel(&registry, id);
    let p = path.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<Analysis, CallError> {
        let (f, total) = open_capture(&p)?;
        core::analyze(f, |bytes| {
            let _ = on_event.send(OpenEvent::Progress { bytes, total });
            !cancel.load(Ordering::Relaxed)
        })
        .map_err(CallError::Read)
    })
    .await
    .map_err(|e| CallError::Read(e.to_string()));
    clear_cancel(&registry, id);
    let analysis = res??;
    let name = std::path::Path::new(&path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.clone());
    let result = OpenResult {
        name,
        path: path.clone(),
        format: analysis.format.clone(),
        totals: analysis.totals.clone(),
        calls: analysis.calls.iter().map(|c| c.summary.clone()).collect(),
        unmatched: analysis.unmatched.clone(),
        warnings: analysis.warnings.clone(),
        cancelled: analysis.cancelled,
    };
    let mut sets = registry.sets.lock().unwrap_or_else(|p| p.into_inner());
    let mut order = registry.order.lock().unwrap_or_else(|p| p.into_inner());
    sets.insert(id, Loaded { path, analysis });
    order.retain(|x| *x != id);
    order.push(id);
    while order.len() > MAX_SETS {
        let old = order.remove(0);
        sets.remove(&old);
    }
    Ok(result)
}

#[tauri::command]
pub fn call_cancel(registry: State<'_, CallRegistry>, id: u32) {
    if let Some(c) = registry
        .cancel
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&id)
    {
        c.store(true, Ordering::Relaxed);
    }
}

#[tauri::command]
pub fn call_close(registry: State<'_, CallRegistry>, id: u32) {
    registry
        .sets
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&id);
    registry
        .order
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|x| *x != id);
}

/// Ladder, flags, SDP and streams for one call.
#[tauri::command]
pub fn call_detail(
    registry: State<'_, CallRegistry>,
    id: u32,
    call: usize,
) -> Result<CallDetail, CallError> {
    let sets = registry.sets.lock().unwrap_or_else(|p| p.into_inner());
    let l = sets.get(&id).ok_or(CallError::NotLoaded)?;
    l.analysis.calls.get(call).cloned().ok_or(CallError::NoCall)
}

/// Full text of one SIP message (null when it was over the memory cap).
#[tauri::command]
pub fn call_message(
    registry: State<'_, CallRegistry>,
    id: u32,
    call: usize,
    msg: usize,
) -> Result<Option<String>, CallError> {
    let sets = registry.sets.lock().unwrap_or_else(|p| p.into_inner());
    let l = sets.get(&id).ok_or(CallError::NotLoaded)?;
    let texts = l.analysis.texts.get(call).ok_or(CallError::NoCall)?;
    Ok(texts.get(msg).cloned().flatten())
}

/// Save one G.711 stream as a WAV file at `out`.
#[tauri::command]
pub async fn call_save_audio(
    registry: State<'_, CallRegistry>,
    id: u32,
    stream: usize,
    out: String,
) -> Result<u64, CallError> {
    let (path, key) = {
        let sets = registry.sets.lock().unwrap_or_else(|p| p.into_inner());
        let l = sets.get(&id).ok_or(CallError::NotLoaded)?;
        let key = *l
            .analysis
            .stream_keys
            .get(stream)
            .ok_or(CallError::NoStream)?;
        (l.path.clone(), key)
    };
    let cancel = set_cancel(&registry, id);
    let res = tokio::task::spawn_blocking(move || -> Result<u64, CallError> {
        let (f, _) = open_capture(&path)?;
        let wav = core::stream_wav(f, key, |_| !cancel.load(Ordering::Relaxed))
            .map_err(CallError::Read)?;
        std::fs::write(&out, &wav).map_err(|e| CallError::Write(out.clone(), e))?;
        Ok(wav.len() as u64)
    })
    .await
    .map_err(|e| CallError::Read(e.to_string()));
    clear_cancel(&registry, id);
    res?
}
