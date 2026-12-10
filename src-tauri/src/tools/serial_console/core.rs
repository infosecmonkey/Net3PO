//! Pure logic for the serial console: line settings and their validation,
//! USB chipset detection by VID:PID, port list sorting and de-duplication,
//! per-line timestamps for session logs, and error messages.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Lowest baud rate accepted.
pub const MIN_BAUD: u32 = 50;
/// Highest baud rate accepted. Common USB adapters top out around 3 to 4 Mbaud.
pub const MAX_BAUD: u32 = 4_000_000;

/// Errors shown to the user.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SerialError {
    #[error("baud rate must be between {MIN_BAUD} and {MAX_BAUD}")]
    InvalidBaud,
    #[error("data bits must be 5, 6, 7 or 8")]
    InvalidDataBits,
    #[error("stop bits must be 1 or 2")]
    InvalidStopBits,
    #[error("no port selected")]
    NoPort,
    #[error("port name is too long")]
    PortTooLong,
    #[error("permission denied opening {path}. {hint}")]
    PermissionDenied { path: String, hint: String },
    #[error(
        "{path} is unavailable ({reason}). It may be open in another program (screen, minicom, PuTTY, another tab) or unplugged."
    )]
    Busy { path: String, reason: String },
    #[error("{0} was not found. Is the adapter plugged in?")]
    NotFound(String),
    #[error("could not open {path}: {reason}")]
    Open { path: String, reason: String },
    #[error("{0} is already open in another tab")]
    AlreadyOpen(String),
    #[error("too many serial sessions open (limit {0})")]
    TooManySessions(usize),
    #[error("session is closed")]
    Closed,
    #[error("write is too large (limit {0} bytes)")]
    WriteTooLarge(usize),
    #[error("send buffer is full; wait for the device to catch up")]
    BufferFull,
    #[error("log file: {0}")]
    Log(String),
}

/// Parity bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Parity {
    None,
    Even,
    Odd,
}

/// Flow control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Flow {
    None,
    /// RTS/CTS.
    Hardware,
    /// XON/XOFF.
    Software,
}

/// Line settings for opening a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SerialSettings {
    pub baud: u32,
    pub data_bits: u8,
    pub parity: Parity,
    pub stop_bits: u8,
    pub flow: Flow,
}

impl Default for SerialSettings {
    /// 9600 8N1, no flow control: the console default on most network gear.
    fn default() -> Self {
        Self {
            baud: 9600,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
            flow: Flow::None,
        }
    }
}

impl SerialSettings {
    /// Check every field is in range.
    pub fn validate(&self) -> Result<(), SerialError> {
        if !(MIN_BAUD..=MAX_BAUD).contains(&self.baud) {
            return Err(SerialError::InvalidBaud);
        }
        if !(5..=8).contains(&self.data_bits) {
            return Err(SerialError::InvalidDataBits);
        }
        if !(1..=2).contains(&self.stop_bits) {
            return Err(SerialError::InvalidStopBits);
        }
        Ok(())
    }

    /// Short form such as `9600 8N1`.
    pub fn summary(&self) -> String {
        let p = match self.parity {
            Parity::None => 'N',
            Parity::Even => 'E',
            Parity::Odd => 'O',
        };
        format!("{} {}{}{}", self.baud, self.data_bits, p, self.stop_bits)
    }
}

/// Validate a port path from the UI.
pub fn validate_path(path: &str) -> Result<(), SerialError> {
    if path.trim().is_empty() {
        return Err(SerialError::NoPort);
    }
    if path.len() > 256 {
        return Err(SerialError::PortTooLong);
    }
    Ok(())
}

/// How the OS reports a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum PortKind {
    Usb,
    Pci,
    Bluetooth,
    Other,
}

impl PortKind {
    fn rank(self) -> u8 {
        match self {
            PortKind::Usb => 0,
            PortKind::Pci => 1,
            PortKind::Other => 2,
            PortKind::Bluetooth => 3,
        }
    }
}

/// A port as enumerated, before sorting and de-duplication.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawPort {
    pub path: String,
    pub kind: Option<PortKind>,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial_number: Option<String>,
}

/// A port for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortEntry {
    pub path: String,
    pub kind: PortKind,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial_number: Option<String>,
    /// Detected USB-serial chipset, when known.
    pub chipset: Option<String>,
    /// Other device nodes for the same port (macOS `/dev/tty.*`).
    pub aliases: Vec<String>,
}

/// Name a USB-serial chipset from its VID:PID. Falls back to the device path
/// for CDC-ACM devices (`ttyACM*` on Linux, `usbmodem*` on macOS).
pub fn chipset(vid: u16, pid: u16, path: &str) -> Option<String> {
    let name: Option<&str> = match (vid, pid) {
        (0x0403, 0x6001) => Some("FTDI FT232R"),
        (0x0403, 0x6010) => Some("FTDI FT2232"),
        (0x0403, 0x6011) => Some("FTDI FT4232"),
        (0x0403, 0x6014) => Some("FTDI FT232H"),
        (0x0403, 0x6015) => Some("FTDI FT-X series"),
        (0x0403, _) => Some("FTDI"),
        (0x067B, 0x2303) => Some("Prolific PL2303"),
        (0x067B, 0x23A3) => Some("Prolific PL2303GC"),
        (0x067B, _) => Some("Prolific PL2303 family"),
        (0x0557, 0x2008) => Some("ATEN UC-232A (Prolific PL2303)"),
        (0x10C4, 0xEA60) => Some("Silicon Labs CP210x"),
        (0x10C4, 0xEA70) => Some("Silicon Labs CP2105"),
        (0x10C4, 0xEA71) => Some("Silicon Labs CP2108"),
        (0x10C4, _) => Some("Silicon Labs"),
        (0x1A86, 0x7523) => Some("WCH CH340"),
        (0x1A86, 0x7522) => Some("WCH CH340K"),
        (0x1A86, 0x5523) => Some("WCH CH341"),
        (0x1A86, 0x55D3) => Some("WCH CH343"),
        (0x1A86, 0x55D4) => Some("WCH CH9102"),
        (0x1A86, _) => Some("WCH CH34x family"),
        (0x04D8, _) => Some("Microchip (CDC-ACM)"),
        (0x05A6, 0x0009) => Some("Cisco USB console (CDC-ACM)"),
        (0x0483, 0x5740) => Some("STMicro virtual COM (CDC-ACM)"),
        (0x2341, _) => Some("Arduino (CDC-ACM)"),
        (0x2E8A, _) => Some("Raspberry Pi (CDC-ACM)"),
        (0x303A, _) => Some("Espressif USB serial"),
        (0x1366, _) => Some("SEGGER J-Link (CDC-ACM)"),
        _ => None,
    };
    if let Some(n) = name {
        return Some(n.to_string());
    }
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    if base.starts_with("ttyACM") || base.contains("usbmodem") {
        return Some("USB CDC-ACM".to_string());
    }
    None
}

/// Compare strings with digit runs as numbers, so `COM2` sorts before `COM10`.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        match (a.first(), b.first()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let na = a.iter().take_while(|c| c.is_ascii_digit()).count();
                let nb = b.iter().take_while(|c| c.is_ascii_digit()).count();
                let da = trim_zeros(&a[..na]);
                let db = trim_zeros(&b[..nb]);
                let ord = da.len().cmp(&db.len()).then_with(|| da.cmp(db));
                if ord != Ordering::Equal {
                    return ord;
                }
                a = &a[na..];
                b = &b[nb..];
            }
            (Some(x), Some(y)) => {
                let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
                if ord != Ordering::Equal {
                    return ord;
                }
                a = &a[1..];
                b = &b[1..];
            }
        }
    }
}

fn trim_zeros(d: &[u8]) -> &[u8] {
    let n = d.iter().take_while(|&&c| c == b'0').count();
    if n == d.len() {
        &d[d.len().saturating_sub(1)..]
    } else {
        &d[n..]
    }
}

/// Turn the raw enumeration into the UI list: drop exact duplicates, fold
/// macOS `/dev/tty.X` into its `/dev/cu.X` twin (the callout device is the
/// one to open for a console), detect chipsets, and sort USB ports first,
/// then by path in natural order.
pub fn build_port_list(raw: Vec<RawPort>) -> Vec<PortEntry> {
    let mut out: Vec<PortEntry> = Vec::new();
    let mut ttys: Vec<RawPort> = Vec::new();
    for p in raw {
        if p.path.is_empty() || out.iter().any(|e| e.path == p.path) {
            continue;
        }
        if p.path.starts_with("/dev/tty.") {
            ttys.push(p);
            continue;
        }
        out.push(entry(p));
    }
    for t in ttys {
        let twin = t.path.replacen("/dev/tty.", "/dev/cu.", 1);
        if let Some(cu) = out.iter_mut().find(|e| e.path == twin) {
            if !cu.aliases.contains(&t.path) {
                cu.aliases.push(t.path);
            }
        } else if !out.iter().any(|e| e.path == t.path) {
            out.push(entry(t));
        }
    }
    out.sort_by(|a, b| {
        a.kind
            .rank()
            .cmp(&b.kind.rank())
            .then_with(|| natural_cmp(&a.path, &b.path))
    });
    out
}

fn entry(p: RawPort) -> PortEntry {
    let chipset = match (p.vid, p.pid) {
        (Some(v), Some(d)) => chipset(v, d, &p.path),
        _ => None,
    };
    // macOS reports its Bluetooth serial service as a PCI port.
    let kind = match p.kind {
        Some(PortKind::Usb) => PortKind::Usb,
        _ if p.path.contains("Bluetooth") => PortKind::Bluetooth,
        k => k.unwrap_or(PortKind::Other),
    };
    PortEntry {
        kind,
        vid: p.vid,
        pid: p.pid,
        manufacturer: clean(p.manufacturer),
        product: clean(p.product),
        serial_number: clean(p.serial_number),
        chipset,
        aliases: Vec::new(),
        path: p.path,
    }
}

/// Drop empty strings and cap length, since descriptors come from the device.
fn clean(s: Option<String>) -> Option<String> {
    let s = s?;
    let t: String = s
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    if t.is_empty() { None } else { Some(t) }
}

/// What to do about a permission error on this OS.
pub fn permission_hint() -> &'static str {
    if cfg!(target_os = "linux") {
        "Serial devices belong to the dialout group (uucp on Arch). Run `sudo usermod -aG dialout $USER`, then log out and back in."
    } else if cfg!(windows) {
        "The port is probably open in another program (PuTTY, another terminal) or another tab."
    } else {
        "The port may be open in another program. Close it, unplug and replug the adapter, and try again."
    }
}

/// Timestamp written at the start of each logged line, local time with
/// milliseconds.
pub fn log_stamp(t: &jiff::Zoned) -> String {
    t.strftime("%Y-%m-%d %H:%M:%S%.3f").to_string()
}

/// Inserts a timestamp at the start of every line of a byte stream, for
/// session logs. State carries across chunks, so a line split over two reads
/// gets one stamp.
#[derive(Debug, Clone)]
pub struct LineStamper {
    at_line_start: bool,
}

impl Default for LineStamper {
    fn default() -> Self {
        Self {
            at_line_start: true,
        }
    }
}

impl LineStamper {
    /// Append `data` to `out`, prefixing each new line with `[stamp] `.
    pub fn stamp(&mut self, data: &[u8], stamp: &str, out: &mut Vec<u8>) {
        for &b in data {
            if self.at_line_start && b != b'\n' && b != b'\r' {
                out.push(b'[');
                out.extend_from_slice(stamp.as_bytes());
                out.extend_from_slice(b"] ");
                self.at_line_start = false;
            }
            out.push(b);
            if b == b'\n' {
                self.at_line_start = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(path: &str) -> RawPort {
        RawPort {
            path: path.into(),
            kind: Some(PortKind::Other),
            ..Default::default()
        }
    }

    fn usb(path: &str, vid: u16, pid: u16) -> RawPort {
        RawPort {
            path: path.into(),
            kind: Some(PortKind::Usb),
            vid: Some(vid),
            pid: Some(pid),
            ..Default::default()
        }
    }

    #[test]
    fn default_is_9600_8n1() {
        let s = SerialSettings::default();
        assert_eq!(s.summary(), "9600 8N1");
        assert_eq!(s.flow, Flow::None);
        assert!(s.validate().is_ok());
    }

    #[test]
    fn validates_ranges() {
        let ok = SerialSettings::default();
        let bad = |f: fn(&mut SerialSettings)| {
            let mut s = ok;
            f(&mut s);
            s.validate()
        };
        assert_eq!(bad(|s| s.baud = 0), Err(SerialError::InvalidBaud));
        assert_eq!(bad(|s| s.baud = 5_000_000), Err(SerialError::InvalidBaud));
        assert_eq!(bad(|s| s.data_bits = 4), Err(SerialError::InvalidDataBits));
        assert_eq!(bad(|s| s.data_bits = 9), Err(SerialError::InvalidDataBits));
        assert_eq!(bad(|s| s.stop_bits = 0), Err(SerialError::InvalidStopBits));
        assert_eq!(bad(|s| s.stop_bits = 3), Err(SerialError::InvalidStopBits));
        assert!(bad(|s| s.baud = 921_600).is_ok());
        assert!(bad(|s| s.data_bits = 7).is_ok());
    }

    #[test]
    fn parses_settings_json() {
        let s: SerialSettings = serde_json::from_str(
            r#"{"baud":115200,"dataBits":7,"parity":"even","stopBits":2,"flow":"hardware"}"#,
        )
        .unwrap();
        assert_eq!(s.summary(), "115200 7E2");
        assert_eq!(s.flow, Flow::Hardware);
        assert!(serde_json::from_str::<SerialSettings>(r#"{"baud":9600}"#).is_err());
        assert!(
            serde_json::from_str::<SerialSettings>(
                r#"{"baud":9600,"dataBits":8,"parity":"mark","stopBits":1,"flow":"none"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn validates_path() {
        assert_eq!(validate_path(" "), Err(SerialError::NoPort));
        assert_eq!(
            validate_path(&"x".repeat(300)),
            Err(SerialError::PortTooLong)
        );
        assert!(validate_path("COM3").is_ok());
    }

    #[test]
    fn detects_chipsets() {
        let c = |v, p| chipset(v, p, "/dev/ttyUSB0");
        assert_eq!(c(0x0403, 0x6001).as_deref(), Some("FTDI FT232R"));
        assert_eq!(c(0x0403, 0x1234).as_deref(), Some("FTDI"));
        assert_eq!(c(0x067B, 0x2303).as_deref(), Some("Prolific PL2303"));
        assert_eq!(c(0x10C4, 0xEA60).as_deref(), Some("Silicon Labs CP210x"));
        assert_eq!(c(0x1A86, 0x7523).as_deref(), Some("WCH CH340"));
        assert_eq!(c(0x1A86, 0x55D4).as_deref(), Some("WCH CH9102"));
        assert_eq!(c(0x1A86, 0x0001).as_deref(), Some("WCH CH34x family"));
        assert_eq!(c(0x04D8, 0x000A).as_deref(), Some("Microchip (CDC-ACM)"));
        assert_eq!(c(0xFFFF, 0xFFFF), None);
        assert_eq!(
            chipset(0xFFFF, 1, "/dev/ttyACM0").as_deref(),
            Some("USB CDC-ACM")
        );
        assert_eq!(
            chipset(0xFFFF, 1, "/dev/cu.usbmodem1101").as_deref(),
            Some("USB CDC-ACM")
        );
    }

    #[test]
    fn natural_order() {
        let mut v = vec!["COM10", "COM2", "COM1", "com3", "COM02"];
        v.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(v, vec!["COM1", "COM2", "COM02", "com3", "COM10"]);
        assert_eq!(natural_cmp("ttyUSB9", "ttyUSB10"), Ordering::Less);
    }

    #[test]
    fn folds_macos_tty_into_cu() {
        let list = build_port_list(vec![
            usb("/dev/tty.usbserial-A1", 0x0403, 0x6001),
            usb("/dev/cu.usbserial-A1", 0x0403, 0x6001),
            raw("/dev/tty.Bluetooth-Incoming-Port"),
        ]);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].path, "/dev/cu.usbserial-A1");
        assert_eq!(list[0].aliases, vec!["/dev/tty.usbserial-A1".to_string()]);
        assert_eq!(list[0].chipset.as_deref(), Some("FTDI FT232R"));
        // A tty node with no cu twin is kept.
        assert_eq!(list[1].path, "/dev/tty.Bluetooth-Incoming-Port");
    }

    #[test]
    fn sorts_usb_first_and_drops_duplicates() {
        let list = build_port_list(vec![
            raw("/dev/ttyS0"),
            usb("/dev/ttyUSB10", 0x067B, 0x2303),
            usb("/dev/ttyUSB2", 0x10C4, 0xEA60),
            usb("/dev/ttyUSB2", 0x10C4, 0xEA60),
            RawPort {
                path: "/dev/rfcomm0".into(),
                kind: Some(PortKind::Bluetooth),
                ..Default::default()
            },
            RawPort {
                path: String::new(),
                ..Default::default()
            },
        ]);
        let paths: Vec<_> = list.iter().map(|p| p.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/dev/ttyUSB2",
                "/dev/ttyUSB10",
                "/dev/ttyS0",
                "/dev/rfcomm0"
            ]
        );
    }

    #[test]
    fn cleans_descriptors() {
        let mut p = usb("COM4", 0x0403, 0x6001);
        p.product = Some("  FT232R\u{0} USB UART ".into());
        p.manufacturer = Some("   ".into());
        p.serial_number = Some("x".repeat(500));
        let e = &build_port_list(vec![p])[0];
        assert_eq!(e.product.as_deref(), Some("FT232R USB UART"));
        assert_eq!(e.manufacturer, None);
        assert_eq!(e.serial_number.as_ref().map(|s| s.len()), Some(128));
    }

    #[test]
    fn formats_log_stamp() {
        let t: jiff::Zoned = "2026-01-02T03:04:05.678+00:00[UTC]".parse().unwrap();
        assert_eq!(log_stamp(&t), "2026-01-02 03:04:05.678");
    }

    #[test]
    fn stamps_each_line_across_chunks() {
        let mut s = LineStamper::default();
        let mut out = Vec::new();
        s.stamp(b"Router>sh", "T1", &mut out);
        s.stamp(b"ow ver\r\nline2\n\nend", "T2", &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "[T1] Router>show ver\r\n[T2] line2\n\n[T2] end"
        );
    }
}
