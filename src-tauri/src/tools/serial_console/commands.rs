//! Tauri commands for the serial console.
//!
//! Each session is one OS thread that owns the port: it drains a bounded
//! outbound queue, applies control requests (break, DTR, RTS, close), and
//! reads with a short timeout, streaming bytes to the UI over a Tauri
//! channel. A single owner avoids concurrent reads and writes on one handle,
//! which Windows serializes for non-overlapped ports. Unplugging the adapter
//! ends the session with "device removed".

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, ErrorKind as IoKind, Write};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde::Serialize;
use serialport::{SerialPort, SerialPortType};
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State};

use super::core::{
    self, Flow, LineStamper, Parity, PortEntry, PortKind, RawPort, SerialError, SerialSettings,
};

/// Most sessions open at once.
const MAX_SESSIONS: usize = 8;
/// Largest single write from the terminal.
const MAX_WRITE: usize = 64 * 1024;
/// Most bytes waiting to be sent. At 9600 baud this is about four minutes.
const MAX_PENDING: usize = 256 * 1024;
/// Read buffer, and so the largest chunk streamed to the UI.
const READ_CHUNK: usize = 4096;
/// Bytes handed to one write call, so reads keep flowing during a paste.
const WRITE_CHUNK: usize = 256;
/// Read and write timeout. Bounds keystroke latency on Windows.
const IO_TIMEOUT: Duration = Duration::from_millis(20);
/// How long Send Break holds the line.
const BREAK_TIME: Duration = Duration::from_millis(300);
/// How often a Unix session checks its device node still exists.
const PRESENCE_CHECK: Duration = Duration::from_secs(1);

enum Ctl {
    Break,
    Dtr(bool),
    Rts(bool),
    Close,
}

struct Logger {
    file: BufWriter<File>,
    stamper: Option<LineStamper>,
}

struct Session {
    path: String,
    ctl: Sender<Ctl>,
    out: Arc<Mutex<VecDeque<u8>>>,
    log: Arc<Mutex<Option<Logger>>>,
}

/// Open serial sessions by id.
#[derive(Default)]
pub struct SerialRegistry {
    sessions: Mutex<HashMap<u32, Session>>,
    next: AtomicU32,
}

impl SerialRegistry {
    fn with<T>(&self, id: u32, f: impl FnOnce(&Session) -> T) -> Result<T, String> {
        let map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        map.get(&id)
            .map(f)
            .ok_or_else(|| SerialError::Closed.to_string())
    }

    fn remove(&self, id: u32) {
        self.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
    }
}

/// Events streamed to the terminal.
#[derive(Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum SerialEvent {
    /// Base64 of raw bytes (they may split UTF-8 sequences).
    Data { b64: String },
    /// Logging stopped on a write error.
    LogStopped { reason: String },
    /// The session ended.
    Closed { reason: String },
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// List serial ports, USB first.
#[tauri::command]
pub async fn serial_list_ports() -> Result<Vec<PortEntry>, String> {
    tauri::async_runtime::spawn_blocking(list_ports)
        .await
        .map_err(|e| e.to_string())?
}

fn list_ports() -> Result<Vec<PortEntry>, String> {
    // Without libudev the crate scans /sys/class/tty and panics if it is
    // missing (some containers), so check first.
    if cfg!(target_os = "linux") && !std::path::Path::new("/sys/class/tty").is_dir() {
        return Ok(Vec::new());
    }
    let ports = serialport::available_ports().map_err(|e| format!("could not list ports: {e}"))?;
    let raw = ports
        .into_iter()
        .map(|p| {
            let mut r = RawPort {
                path: p.port_name,
                ..Default::default()
            };
            r.kind = Some(match p.port_type {
                SerialPortType::UsbPort(u) => {
                    r.vid = Some(u.vid);
                    r.pid = Some(u.pid);
                    r.manufacturer = u.manufacturer;
                    r.product = u.product;
                    r.serial_number = u.serial_number;
                    PortKind::Usb
                }
                SerialPortType::PciPort => PortKind::Pci,
                SerialPortType::BluetoothPort => PortKind::Bluetooth,
                SerialPortType::Unknown => PortKind::Other,
            });
            r
        })
        .collect();
    Ok(core::build_port_list(raw))
}

fn open_error(path: &str, e: serialport::Error) -> SerialError {
    match e.kind() {
        serialport::ErrorKind::NoDevice => SerialError::Busy {
            path: path.to_string(),
            reason: e.to_string(),
        },
        serialport::ErrorKind::Io(IoKind::PermissionDenied) => SerialError::PermissionDenied {
            path: path.to_string(),
            hint: core::permission_hint().to_string(),
        },
        serialport::ErrorKind::Io(IoKind::NotFound) => SerialError::NotFound(path.to_string()),
        _ => SerialError::Open {
            path: path.to_string(),
            reason: e.to_string(),
        },
    }
}

fn open_port(path: &str, s: &SerialSettings) -> Result<Box<dyn SerialPort>, SerialError> {
    let builder = serialport::new(path, s.baud)
        .data_bits(match s.data_bits {
            5 => serialport::DataBits::Five,
            6 => serialport::DataBits::Six,
            7 => serialport::DataBits::Seven,
            _ => serialport::DataBits::Eight,
        })
        .parity(match s.parity {
            Parity::None => serialport::Parity::None,
            Parity::Even => serialport::Parity::Even,
            Parity::Odd => serialport::Parity::Odd,
        })
        .stop_bits(if s.stop_bits == 2 {
            serialport::StopBits::Two
        } else {
            serialport::StopBits::One
        })
        .flow_control(match s.flow {
            Flow::None => serialport::FlowControl::None,
            Flow::Hardware => serialport::FlowControl::Hardware,
            Flow::Software => serialport::FlowControl::Software,
        })
        .timeout(IO_TIMEOUT);
    let mut port = builder.open().map_err(|e| open_error(path, e))?;
    // Assert DTR (and RTS unless the UART drives it for flow control) so
    // adapters and devices that wait for them start talking. Best effort.
    let _ = port.write_data_terminal_ready(true);
    if s.flow != Flow::Hardware {
        let _ = port.write_request_to_send(true);
    }
    Ok(port)
}

/// A newly opened session.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Opened {
    pub session: u32,
    /// Settings in short form, such as `9600 8N1`.
    pub summary: String,
}

/// Open a port. Output streams on `on_event`.
#[tauri::command]
pub async fn serial_open(
    app: AppHandle,
    registry: State<'_, SerialRegistry>,
    path: String,
    settings: SerialSettings,
    on_event: Channel<SerialEvent>,
) -> Result<Opened, String> {
    core::validate_path(&path).map_err(|e| e.to_string())?;
    settings.validate().map_err(|e| e.to_string())?;
    {
        let map = lock(&registry.sessions);
        if map.len() >= MAX_SESSIONS {
            return Err(SerialError::TooManySessions(MAX_SESSIONS).to_string());
        }
        if map.values().any(|s| s.path == path) {
            return Err(SerialError::AlreadyOpen(path).to_string());
        }
    }
    let open_path = path.clone();
    let port = tauri::async_runtime::spawn_blocking(move || open_port(&open_path, &settings))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;

    let id = registry.next.fetch_add(1, Ordering::Relaxed) + 1;
    let (ctl_tx, ctl_rx) = mpsc::channel();
    let out = Arc::new(Mutex::new(VecDeque::new()));
    let log = Arc::new(Mutex::new(None));
    lock(&registry.sessions).insert(
        id,
        Session {
            path: path.clone(),
            ctl: ctl_tx,
            out: out.clone(),
            log: log.clone(),
        },
    );
    let io = Io {
        port,
        path,
        ctl: ctl_rx,
        out,
        log,
        events: on_event,
    };
    let spawned = std::thread::Builder::new()
        .name(format!("serial-{id}"))
        .spawn(move || {
            let mut io = io;
            let reason = io.run();
            let _ = io.events.send(SerialEvent::Closed { reason });
            app.state::<SerialRegistry>().remove(id);
        });
    if let Err(e) = spawned {
        registry.remove(id);
        return Err(format!("could not start the session: {e}"));
    }
    Ok(Opened {
        session: id,
        summary: settings.summary(),
    })
}

struct Io {
    port: Box<dyn SerialPort>,
    path: String,
    ctl: Receiver<Ctl>,
    out: Arc<Mutex<VecDeque<u8>>>,
    log: Arc<Mutex<Option<Logger>>>,
    events: Channel<SerialEvent>,
}

impl Io {
    /// Run until closed or the device goes away. Returns the close reason.
    fn run(&mut self) -> String {
        let mut buf = vec![0u8; READ_CHUNK];
        let mut chunk = Vec::with_capacity(WRITE_CHUNK);
        let mut last_check = Instant::now();
        loop {
            // Control requests.
            loop {
                match self.ctl.try_recv() {
                    Ok(Ctl::Close) | Err(TryRecvError::Disconnected) => {
                        return "Disconnected".to_string();
                    }
                    Ok(Ctl::Break) => {
                        if self.port.set_break().is_ok() {
                            std::thread::sleep(BREAK_TIME);
                            let _ = self.port.clear_break();
                        }
                    }
                    Ok(Ctl::Dtr(on)) => {
                        let _ = self.port.write_data_terminal_ready(on);
                    }
                    Ok(Ctl::Rts(on)) => {
                        let _ = self.port.write_request_to_send(on);
                    }
                    Err(TryRecvError::Empty) => break,
                }
            }

            // Outbound bytes, a chunk at a time.
            chunk.clear();
            {
                let q = lock(&self.out);
                chunk.extend(q.iter().take(WRITE_CHUNK));
            }
            if !chunk.is_empty() {
                match self.port.write(&chunk) {
                    Ok(n) => {
                        let mut q = lock(&self.out);
                        let n = n.min(q.len());
                        q.drain(..n);
                    }
                    Err(e) if transient(e.kind()) => {}
                    Err(e) => return self.gone(&e.to_string()),
                }
            }

            // Inbound bytes.
            match self.port.read(&mut buf) {
                Ok(0) => {
                    if !self.present() {
                        return self.gone("end of file");
                    }
                    std::thread::sleep(IO_TIMEOUT);
                }
                Ok(n) => {
                    let data = &buf[..n];
                    self.write_log(data);
                    let b64 = base64::engine::general_purpose::STANDARD.encode(data);
                    if self.events.send(SerialEvent::Data { b64 }).is_err() {
                        return "Disconnected".to_string();
                    }
                }
                Err(e) if transient(e.kind()) => {}
                Err(e) => return self.gone(&e.to_string()),
            }

            // Windows reports unplugging as a read error; Unix may not.
            if cfg!(unix) && last_check.elapsed() >= PRESENCE_CHECK {
                last_check = Instant::now();
                if !self.present() {
                    return "Disconnected: device removed".to_string();
                }
            }
        }
    }

    /// Close reason for a fatal I/O error.
    fn gone(&self, err: &str) -> String {
        if self.present() {
            format!("Disconnected: {err}")
        } else {
            "Disconnected: device removed".to_string()
        }
    }

    /// Whether the device still exists. Unix checks the device node; Windows
    /// re-enumerates (only called after an error).
    fn present(&self) -> bool {
        if cfg!(unix) {
            std::path::Path::new(&self.path).exists()
        } else {
            match serialport::available_ports() {
                Ok(ports) => ports
                    .iter()
                    .any(|p| p.port_name.eq_ignore_ascii_case(&self.path)),
                Err(_) => true,
            }
        }
    }

    fn write_log(&self, data: &[u8]) {
        let mut guard = lock(&self.log);
        let Some(logger) = guard.as_mut() else {
            return;
        };
        let result = match logger.stamper.as_mut() {
            Some(st) => {
                let now = core::log_stamp(&jiff::Zoned::now());
                let mut out = Vec::with_capacity(data.len() + 64);
                st.stamp(data, &now, &mut out);
                logger.file.write_all(&out)
            }
            None => logger.file.write_all(data),
        }
        .and_then(|_| logger.file.flush());
        if let Err(e) = result {
            *guard = None;
            let _ = self.events.send(SerialEvent::LogStopped {
                reason: e.to_string(),
            });
        }
    }
}

/// Timeouts and interrupts are normal with a short read timeout.
fn transient(k: IoKind) -> bool {
    matches!(
        k,
        IoKind::TimedOut | IoKind::WouldBlock | IoKind::Interrupted
    )
}

/// Queue bytes to send.
#[tauri::command]
pub fn serial_write(
    registry: State<'_, SerialRegistry>,
    session: u32,
    data: String,
) -> Result<(), String> {
    if data.len() > MAX_WRITE {
        return Err(SerialError::WriteTooLarge(MAX_WRITE).to_string());
    }
    registry.with(session, |s| {
        let mut q = lock(&s.out);
        if q.len() + data.len() > MAX_PENDING {
            return Err(SerialError::BufferFull.to_string());
        }
        q.extend(data.as_bytes());
        Ok(())
    })?
}

fn control(registry: &SerialRegistry, session: u32, c: Ctl) -> Result<(), String> {
    registry
        .with(session, |s| s.ctl.send(c).is_ok())?
        .then_some(())
        .ok_or_else(|| SerialError::Closed.to_string())
}

/// Hold a break condition for about 300 ms.
#[tauri::command]
pub fn serial_break(registry: State<'_, SerialRegistry>, session: u32) -> Result<(), String> {
    control(&registry, session, Ctl::Break)
}

/// Set the DTR and/or RTS lines.
#[tauri::command]
pub fn serial_set_lines(
    registry: State<'_, SerialRegistry>,
    session: u32,
    dtr: Option<bool>,
    rts: Option<bool>,
) -> Result<(), String> {
    if let Some(on) = dtr {
        control(&registry, session, Ctl::Dtr(on))?;
    }
    if let Some(on) = rts {
        control(&registry, session, Ctl::Rts(on))?;
    }
    Ok(())
}

/// Close a session. Already closed is fine.
#[tauri::command]
pub fn serial_close(registry: State<'_, SerialRegistry>, session: u32) -> Result<(), String> {
    let _ = control(&registry, session, Ctl::Close);
    Ok(())
}

/// Start appending received bytes to `path`, optionally timestamping lines.
#[tauri::command]
pub fn serial_log_start(
    registry: State<'_, SerialRegistry>,
    session: u32,
    path: String,
    timestamps: bool,
) -> Result<(), String> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| SerialError::Log(e.to_string()).to_string())?;
    registry.with(session, |s| {
        *lock(&s.log) = Some(Logger {
            file: BufWriter::new(file),
            stamper: timestamps.then(LineStamper::default),
        });
    })
}

/// Stop logging. Not logging is fine.
#[tauri::command]
pub fn serial_log_stop(registry: State<'_, SerialRegistry>, session: u32) -> Result<(), String> {
    registry.with(session, |s| {
        if let Some(mut l) = lock(&s.log).take() {
            let _ = l.file.flush();
        }
    })
}
