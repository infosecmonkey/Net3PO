//! Optional log file for the connectivity monitor: failures (or every
//! result) appended as one line each, with a recovery line when a failing
//! target answers again. Line building is pure and unit tested; the writer
//! flushes every line so a crash loses nothing.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;

use serde::Deserialize;

use super::probes::{Kind, Sample, Target};

/// Most bytes written to the log in one monitor run. Past this, logging
/// stops with an error instead of filling the disk.
pub const MAX_LOG_BYTES: u64 = 1024 * 1024 * 1024;
/// Longest status or detail text copied into a line (probe output can be
/// long, and HTTP reasons come from the network).
const MAX_FIELD: usize = 200;

/// What to write.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum LogMode {
    /// Failures and recoveries only.
    #[default]
    Failures,
    /// Every result.
    All,
}

/// Log settings sent by the UI.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogSpec {
    pub path: String,
    #[serde(default)]
    pub mode: LogMode,
}

/// Local time with offset, ISO 8601 with milliseconds:
/// `2026-12-09T15:04:05.123-05:00`.
pub fn timestamp(at_ms: i64) -> String {
    let tz = jiff::tz::TimeZone::system();
    match jiff::Timestamp::from_millisecond(at_ms) {
        Ok(t) => t
            .to_zoned(tz)
            .strftime("%Y-%m-%dT%H:%M:%S%.3f%:z")
            .to_string(),
        Err(_) => at_ms.to_string(),
    }
}

/// `HH:MM:SS` (hours may exceed 24).
pub fn hms(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

/// One line of text: no control characters, bounded length.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_FIELD)
        .collect::<String>()
        .trim()
        .to_string()
}

/// How a target is named in the log.
pub fn label(t: &Target) -> String {
    let a = clean(t.address.trim());
    match t.kind {
        Kind::Tcp => format!("{a}:{}", t.port),
        _ => a,
    }
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Tcp => "tcp",
        Kind::Http => "http",
        Kind::Icmp => "icmp",
    }
}

/// Failure run of one target.
#[derive(Debug, Default, Clone, Copy)]
struct Run {
    failures: u64,
    since_ms: i64,
}

/// Turns samples into log lines, tracking failure runs per target.
#[derive(Debug, Default)]
pub struct LineBuilder {
    mode: LogMode,
    runs: HashMap<u32, Run>,
}

impl LineBuilder {
    pub fn new(mode: LogMode) -> Self {
        Self {
            mode,
            runs: HashMap::new(),
        }
    }

    /// The line to write for this sample, if any. `ts` formats a Unix time
    /// in milliseconds (injected so tests do not depend on the time zone).
    pub fn line(&mut self, t: &Target, s: &Sample, ts: impl Fn(i64) -> String) -> Option<String> {
        let at = ts(s.at_ms);
        let who = format!("{} {}", label(t), kind_name(t.kind));
        let status = clean(&s.status);
        if !s.ok {
            let run = self.runs.entry(t.id).or_insert(Run {
                failures: 0,
                since_ms: s.at_ms,
            });
            run.failures += 1;
            let detail = clean(&s.detail);
            let mut line = format!("{at} FAIL {who} {status}");
            if !detail.is_empty() && t.kind != Kind::Icmp {
                line.push_str(&format!(" ({detail})"));
            }
            return Some(line);
        }
        let ms = s.ms.map(|m| format!(" {m:.1} ms")).unwrap_or_default();
        let mut line = format!("{at} OK {who} {status}{ms}");
        match self.runs.remove(&t.id) {
            Some(run) => {
                let n = run.failures;
                line.push_str(&format!(
                    " after {n} failure{}, down {}",
                    if n == 1 { "" } else { "s" },
                    hms(s.at_ms - run.since_ms)
                ));
                Some(line)
            }
            None if self.mode == LogMode::All => Some(line),
            None => None,
        }
    }
}

/// Appends lines to the log file, flushing each one, and stops at
/// [`MAX_LOG_BYTES`].
pub struct LogWriter {
    out: BufWriter<File>,
    written: u64,
    limit: u64,
}

impl LogWriter {
    /// Open (or create) the file for appending.
    pub fn open(path: &Path) -> Result<Self, String> {
        if path.as_os_str().is_empty() {
            return Err("choose a log file".into());
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("could not open log file {}: {e}", path.display()))?;
        Ok(Self {
            out: BufWriter::with_capacity(8 * 1024, file),
            written: 0,
            limit: MAX_LOG_BYTES,
        })
    }

    #[cfg(test)]
    fn with_limit(mut self, limit: u64) -> Self {
        self.limit = limit;
        self
    }

    /// Write one line and flush it to the OS.
    pub fn write_line(&mut self, line: &str) -> Result<(), String> {
        let n = line.len() as u64 + 1;
        if self.written + n > self.limit {
            return Err(format!(
                "log file reached the {} MB limit for one run; logging stopped",
                self.limit / (1024 * 1024)
            ));
        }
        self.out
            .write_all(line.as_bytes())
            .and_then(|_| self.out.write_all(b"\n"))
            .and_then(|_| self.out.flush())
            .map_err(|e| format!("could not write to the log file: {e}"))?;
        self.written += n;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(kind: Kind, address: &str, port: u16) -> Target {
        Target {
            id: 1,
            kind,
            address: address.into(),
            port,
        }
    }

    fn sample(at_ms: i64, ok: bool, status: &str) -> Sample {
        Sample {
            target: 1,
            seq: 0,
            at_ms,
            ok,
            ms: ok.then_some(12.34),
            status: status.into(),
            detail: "no answer within the timeout".into(),
        }
    }

    fn ts(ms: i64) -> String {
        format!("T{ms}")
    }

    #[test]
    fn failures_only_logs_fail_and_recovery() {
        let t = target(Kind::Icmp, "192.0.2.1", 0);
        let mut b = LineBuilder::new(LogMode::Failures);
        assert_eq!(b.line(&t, &sample(0, true, "echo reply"), ts), None);
        assert_eq!(
            b.line(&t, &sample(1000, false, "no reply"), ts).unwrap(),
            "T1000 FAIL 192.0.2.1 icmp no reply"
        );
        assert!(b.line(&t, &sample(2000, false, "no reply"), ts).is_some());
        assert_eq!(
            b.line(&t, &sample(84_000, true, "echo reply"), ts).unwrap(),
            "T84000 OK 192.0.2.1 icmp echo reply 12.3 ms after 2 failures, down 00:01:23"
        );
        assert_eq!(b.line(&t, &sample(85_000, true, "echo reply"), ts), None);
    }

    #[test]
    fn all_mode_logs_every_result_and_tcp_detail() {
        let t = target(Kind::Tcp, "198.51.100.7", 443);
        let mut b = LineBuilder::new(LogMode::All);
        assert_eq!(
            b.line(&t, &sample(5, true, "connected"), ts).unwrap(),
            "T5 OK 198.51.100.7:443 tcp connected 12.3 ms"
        );
        assert_eq!(
            b.line(&t, &sample(6, false, "timed out"), ts).unwrap(),
            "T6 FAIL 198.51.100.7:443 tcp timed out (no answer within the timeout)"
        );
        assert!(
            b.line(&t, &sample(1006, true, "connected"), ts)
                .unwrap()
                .ends_with("after 1 failure, down 00:00:01")
        );
    }

    #[test]
    fn hostile_text_stays_on_one_bounded_line() {
        let t = target(Kind::Http, "https://example.com/\nx", 0);
        let mut s = sample(0, false, "500");
        s.detail = format!("bad\r\n{}", "y".repeat(5000));
        let line = LineBuilder::new(LogMode::Failures)
            .line(&t, &s, ts)
            .unwrap();
        assert!(!line.contains('\n') && !line.contains('\r'));
        assert!(line.len() < 600);
    }

    #[test]
    fn timestamp_is_iso_with_offset() {
        let s = timestamp(1_765_310_645_123);
        // 2025-12-09T..:..:05.123 with a +hh:mm or -hh:mm offset.
        assert_eq!(s.len(), 29, "{s}");
        assert!(s.contains("05.123"), "{s}");
        let off = &s[23..];
        assert!(off.starts_with('+') || off.starts_with('-'), "{s}");
        assert_eq!(hms(3_723_000), "01:02:03");
    }

    #[test]
    fn writer_appends_and_enforces_limit() {
        let dir = std::env::temp_dir().join(format!("np-monlog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mon.log");
        let _ = std::fs::remove_file(&path);
        {
            let mut w = LogWriter::open(&path).unwrap();
            w.write_line("one").unwrap();
        }
        {
            let mut w = LogWriter::open(&path).unwrap().with_limit(8);
            w.write_line("two").unwrap();
            assert!(w.write_line("three").is_err());
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\ntwo\n");
        assert!(LogWriter::open(Path::new("")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
