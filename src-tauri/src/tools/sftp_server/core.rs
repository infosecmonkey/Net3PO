//! Pure helpers for the SFTP/SCP server: port list parsing, the virtual path
//! model and its confinement to the served folder, SCP command and header
//! parsing, and credential comparison. No Tauri types. The path functions
//! touch the filesystem, but only through temp dirs in tests.
//!
//! Path model: clients see the served folder as `/`. A client path is split
//! on `/`; empty and `.` parts are skipped, and `..`, NUL and backslash are
//! refused outright (on Windows also `:`, which would name a drive or an
//! alternate data stream). The joined path is then canonicalized and must
//! stay inside the canonical root, so a symlink cannot lead out of it.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Most ports in one list.
pub const MAX_PORTS: usize = 8;
/// Longest client path accepted.
pub const MAX_PATH_LEN: usize = 4096;
/// Longest file name in an SCP header.
pub const MAX_NAME_LEN: usize = 255;
/// Longest SCP exec command accepted.
pub const MAX_COMMAND_LEN: usize = 4096;

#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum PathError {
    #[error("path is not allowed")]
    Invalid,
    #[error("path escapes the served folder")]
    Escape,
    #[error("no such file or folder")]
    NotFound,
}

/// What clients may do in the served folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AccessMode {
    /// Downloads and listings only.
    ReadOnly,
    /// Uploads and new folders only; no listing, download or delete.
    WriteOnly,
    /// Everything, including delete and rename.
    ReadWrite,
}

impl AccessMode {
    pub fn can_read(self) -> bool {
        matches!(self, AccessMode::ReadOnly | AccessMode::ReadWrite)
    }
    pub fn can_write(self) -> bool {
        matches!(self, AccessMode::WriteOnly | AccessMode::ReadWrite)
    }
    /// Delete, remove folders, and rename over names.
    pub fn can_modify(self) -> bool {
        matches!(self, AccessMode::ReadWrite)
    }
    pub fn label(self) -> &'static str {
        match self {
            AccessMode::ReadOnly => "read-only",
            AccessMode::WriteOnly => "write-only",
            AccessMode::ReadWrite => "read + write",
        }
    }
}

/// Parse a port list such as `22, 2222` (commas and/or spaces). Duplicates
/// are dropped; order is kept.
pub fn parse_ports(input: &str) -> Result<Vec<u16>, String> {
    let mut out: Vec<u16> = Vec::new();
    for tok in input
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
    {
        let port: u16 = tok
            .parse()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| format!("\"{}\" is not a port (1 to 65535)", truncate(tok, 16)))?;
        if !out.contains(&port) {
            out.push(port);
        }
    }
    if out.is_empty() {
        return Err("enter at least one port".into());
    }
    if out.len() > MAX_PORTS {
        return Err(format!("at most {MAX_PORTS} ports"));
    }
    Ok(out)
}

/// Shorten untrusted text for messages and logs.
pub fn truncate(s: &str, max: usize) -> String {
    let clean: String = s.chars().filter(|c| !c.is_control()).take(max).collect();
    if s.chars().count() > max {
        format!("{clean}...")
    } else {
        clean
    }
}

/// Split a client path into its parts, refusing anything that could step
/// outside the root lexically. `/`, `.` and empty yield no parts (the root).
pub fn components(path: &str) -> Result<Vec<&str>, PathError> {
    if path.len() > MAX_PATH_LEN || path.contains('\0') || path.contains('\\') {
        return Err(PathError::Invalid);
    }
    let mut out = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => return Err(PathError::Escape),
            p => {
                if cfg!(windows) && !windows_safe(p) {
                    return Err(PathError::Invalid);
                }
                out.push(p);
            }
        }
    }
    Ok(out)
}

/// False for names Windows would treat specially: drive or stream syntax
/// (`:`), device names (`CON`, `NUL`, `COM1`...), and trailing dots or
/// spaces (silently stripped by Windows). Checked on Windows only.
pub fn windows_safe(name: &str) -> bool {
    if name.contains(':') || name.ends_with('.') || name.ends_with(' ') {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let device = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ((stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.len() == 4
        && stem.as_bytes()[3].is_ascii_digit());
    !device
}

/// Lexically normalize a client path for SFTP `realpath`: `..` steps up but
/// never above `/`. Touches no files. Refuses the same characters as
/// `components`.
pub fn normalize(path: &str) -> Result<String, PathError> {
    if path.len() > MAX_PATH_LEN || path.contains('\0') || path.contains('\\') {
        return Err(PathError::Invalid);
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

fn join(root: &Path, parts: &[&str]) -> PathBuf {
    let mut p = root.to_path_buf();
    for c in parts {
        p.push(c);
    }
    p
}

/// Resolve a client path that must exist (file or folder), following
/// symlinks, and confirm the result is inside `root` (already canonical).
pub fn resolve_existing(root: &Path, path: &str) -> Result<PathBuf, PathError> {
    let parts = components(path)?;
    let canon = fs::canonicalize(join(root, &parts)).map_err(|_| PathError::NotFound)?;
    if !canon.starts_with(root) {
        return Err(PathError::Escape);
    }
    Ok(canon)
}

/// Resolve a client path to a directory entry without following its final
/// part: the parent is canonicalized and confined, the name is kept as is.
/// Used for new files, and for delete and rename (which act on a link, not
/// its target). The root itself is refused.
pub fn resolve_entry(root: &Path, path: &str) -> Result<(PathBuf, OsString), PathError> {
    let parts = components(path)?;
    let (name, parent) = parts.split_last().ok_or(PathError::Invalid)?;
    let parent_canon = fs::canonicalize(join(root, parent)).map_err(|_| PathError::NotFound)?;
    if !parent_canon.starts_with(root) {
        return Err(PathError::Escape);
    }
    if !parent_canon.is_dir() {
        return Err(PathError::NotFound);
    }
    Ok((parent_canon, OsString::from(*name)))
}

/// The client-visible path of a real path inside `root`.
pub fn to_virtual(root: &Path, real: &Path) -> String {
    let rel = real.strip_prefix(root).unwrap_or(Path::new(""));
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    format!("/{}", parts.join("/"))
}

/// Temporary file an upload is written to, beside `target` so the final
/// rename stays on one filesystem. Hidden and unique per transfer.
pub fn upload_temp_path(target: &Path, id: u32) -> PathBuf {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    target.with_file_name(format!(".{name}.{}.{id}.part", std::process::id()))
}

/// True for a single safe file name (as sent in an SCP header).
pub fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
        && !name.chars().any(|c| c.is_control())
        && !(cfg!(windows) && !windows_safe(name))
}

/// Compare credentials in constant time. Both sides are hashed first so the
/// comparison does not depend on lengths either.
pub fn secrets_match(given: &str, expected: &str) -> bool {
    let a = Sha256::digest(given.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

// --- SCP ---

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScpDirection {
    /// `scp -t`: the client sends files to us.
    Sink,
    /// `scp -f`: the client fetches a file from us.
    Source,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScpRequest {
    pub direction: ScpDirection,
    pub path: String,
    /// `-p`: the client sends or wants times.
    pub preserve: bool,
    /// `-d`: the target must be a folder.
    pub target_is_dir: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScpError {
    #[error("only scp is available on this server (SFTP and SCP, no shell)")]
    NotScp,
    #[error("recursive copy (-r) is not supported; copy single files")]
    Recursive,
    #[error("bad scp command: {0}")]
    Bad(&'static str),
}

/// Split a command line into words with POSIX-like quoting: '...', "..."
/// (with \" and \\), and backslash escapes outside quotes.
fn shell_words(cmd: &str) -> Result<Vec<String>, ScpError> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = cmd.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(ch) => cur.push(ch),
                        None => return Err(ScpError::Bad("unclosed quote")),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(ch @ ('"' | '\\' | '$' | '`')) => cur.push(ch),
                            Some(ch) => {
                                cur.push('\\');
                                cur.push(ch);
                            }
                            None => return Err(ScpError::Bad("unclosed quote")),
                        },
                        Some(ch) => cur.push(ch),
                        None => return Err(ScpError::Bad("unclosed quote")),
                    }
                }
            }
            '\\' => {
                in_word = true;
                match chars.next() {
                    Some(ch) => cur.push(ch),
                    None => return Err(ScpError::Bad("trailing backslash")),
                }
            }
            c if c.is_control() => return Err(ScpError::Bad("control character")),
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    Ok(words)
}

/// Parse an exec command such as `scp -t /path` or `scp -p -f 'a b.txt'`.
pub fn parse_scp_command(cmd: &str) -> Result<ScpRequest, ScpError> {
    if cmd.len() > MAX_COMMAND_LEN {
        return Err(ScpError::Bad("command too long"));
    }
    let words = shell_words(cmd.trim())?;
    let mut it = words.into_iter();
    let prog = it.next().ok_or(ScpError::NotScp)?;
    if prog != "scp" && !prog.ends_with("/scp") {
        return Err(ScpError::NotScp);
    }
    let (mut sink, mut source, mut preserve, mut dir) = (false, false, false, false);
    let mut paths = Vec::new();
    let mut opts_done = false;
    for w in it {
        if !opts_done && w == "--" {
            opts_done = true;
        } else if !opts_done && w.len() > 1 && w.starts_with('-') {
            for f in w[1..].chars() {
                match f {
                    't' => sink = true,
                    'f' => source = true,
                    'p' => preserve = true,
                    'd' => dir = true,
                    'v' | 'q' | 'B' | 'C' | 'E' => {}
                    'r' => return Err(ScpError::Recursive),
                    _ => return Err(ScpError::Bad("unknown option")),
                }
            }
        } else {
            opts_done = true;
            paths.push(w);
        }
    }
    let direction = match (sink, source) {
        (true, false) => ScpDirection::Sink,
        (false, true) => ScpDirection::Source,
        _ => return Err(ScpError::Bad("expected exactly one of -t or -f")),
    };
    if paths.len() != 1 {
        return Err(ScpError::Bad(
            "expected one path (wildcards are not supported)",
        ));
    }
    let path = paths.remove(0);
    if direction == ScpDirection::Source && path.contains(['*', '?', '[']) {
        return Err(ScpError::Bad("wildcards are not supported"));
    }
    Ok(ScpRequest {
        direction,
        path,
        preserve,
        target_is_dir: dir,
    })
}

/// One SCP control line, without its trailing newline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScpMsg {
    File {
        mode: u32,
        size: u64,
        name: String,
    },
    Dir {
        name: String,
    },
    EndDir,
    Time {
        mtime: u64,
        atime: u64,
    },
    /// `\x01` (warning) or `\x02` (fatal) from the peer.
    PeerError {
        fatal: bool,
        message: String,
    },
}

/// Parse an SCP control line (without the trailing `\n`). Strict: exact
/// field counts, octal mode, decimal numbers, a plain file name.
pub fn parse_scp_line(line: &[u8]) -> Result<ScpMsg, &'static str> {
    let (&kind, rest) = line.split_first().ok_or("empty control line")?;
    if kind == 1 || kind == 2 {
        let message = String::from_utf8_lossy(rest).into_owned();
        return Ok(ScpMsg::PeerError {
            fatal: kind == 2,
            message: truncate(&message, 200),
        });
    }
    let rest = std::str::from_utf8(rest).map_err(|_| "control line is not UTF-8")?;
    match kind {
        b'C' | b'D' => {
            let mut f = rest.splitn(3, ' ');
            let mode = f.next().ok_or("missing mode")?;
            let size = f.next().ok_or("missing size")?;
            let name = f.next().ok_or("missing name")?;
            if !(3..=4).contains(&mode.len()) || !mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return Err("bad mode");
            }
            let mode = u32::from_str_radix(mode, 8).map_err(|_| "bad mode")?;
            let size = parse_decimal(size).ok_or("bad size")?;
            if !is_plain_name(name) {
                return Err("bad file name");
            }
            let name = name.to_string();
            Ok(if kind == b'C' {
                ScpMsg::File { mode, size, name }
            } else {
                ScpMsg::Dir { name }
            })
        }
        b'E' if rest.is_empty() => Ok(ScpMsg::EndDir),
        b'T' => {
            let f: Vec<&str> = rest.split(' ').collect();
            if f.len() != 4 {
                return Err("bad time line");
            }
            let n: Option<Vec<u64>> = f.iter().map(|s| parse_decimal(s)).collect();
            let n = n.ok_or("bad time line")?;
            if n[1] > 999_999 || n[3] > 999_999 {
                return Err("bad time line");
            }
            Ok(ScpMsg::Time {
                mtime: n[0],
                atime: n[2],
            })
        }
        _ => Err("unknown control line"),
    }
}

fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The `C` line we send for a download.
pub fn scp_file_line(mode: u32, size: u64, name: &str) -> String {
    format!("C{:04o} {size} {name}\n", mode & 0o7777)
}

/// Explain a failed TCP bind in practitioner terms.
pub fn bind_error_message(addr: &str, port: u16, kind: std::io::ErrorKind, raw: &str) -> String {
    use std::io::ErrorKind::*;
    match kind {
        PermissionDenied => format!(
            "cannot listen on {addr} port {port}: permission denied. Ports below 1024 need extra rights on Linux (CAP_NET_BIND_SERVICE); macOS allows them only when listening on All interfaces. Use a high port such as 2222."
        ),
        AddrInUse => format!(
            "cannot listen on {addr} port {port}: already in use. An SSH server (sshd, Remote Login, OpenSSH Server) may hold it; pick another port."
        ),
        AddrNotAvailable => format!(
            "cannot listen on {addr} port {port}: that address is not on this computer any more."
        ),
        _ => format!("cannot listen on {addr} port {port}: {raw}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_parse_lists() {
        assert_eq!(parse_ports("22, 2222").unwrap(), vec![22, 2222]);
        assert_eq!(parse_ports(" 2222 22,22 ,").unwrap(), vec![2222, 22]);
        assert_eq!(parse_ports("2222").unwrap(), vec![2222]);
    }

    #[test]
    fn ports_reject_bad_input() {
        assert!(parse_ports("").is_err());
        assert!(parse_ports(" , ").is_err());
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("65536").is_err());
        assert!(parse_ports("22-25").is_err());
        assert!(parse_ports("ssh").is_err());
        assert!(parse_ports("1 2 3 4 5 6 7 8 9").is_err());
    }

    #[test]
    fn components_refuse_escapes() {
        assert_eq!(components("/").unwrap(), Vec::<&str>::new());
        assert_eq!(components("").unwrap(), Vec::<&str>::new());
        assert_eq!(components("./a//b/").unwrap(), vec!["a", "b"]);
        assert_eq!(components("/a/b").unwrap(), vec!["a", "b"]);
        assert_eq!(components("../x").unwrap_err(), PathError::Escape);
        assert_eq!(components("/a/../../x").unwrap_err(), PathError::Escape);
        assert_eq!(components("a\\b").unwrap_err(), PathError::Invalid);
        assert_eq!(components("a\0b").unwrap_err(), PathError::Invalid);
        assert_eq!(
            components(&"a/".repeat(3000)).unwrap_err(),
            PathError::Invalid
        );
    }

    #[test]
    fn normalize_clamps_at_root() {
        assert_eq!(normalize(".").unwrap(), "/");
        assert_eq!(normalize("/a/b/..").unwrap(), "/a");
        assert_eq!(normalize("../../..").unwrap(), "/");
        assert_eq!(normalize("a/./b").unwrap(), "/a/b");
    }

    fn temp_root(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("omnipacket_sftpd_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::canonicalize(&d).unwrap()
    }

    #[test]
    fn resolve_inside_root() {
        let root = temp_root("res");
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(root.join("sub/f.txt"), b"x").unwrap();
        assert_eq!(resolve_existing(&root, "/").unwrap(), root);
        assert_eq!(
            resolve_existing(&root, "/sub/f.txt").unwrap(),
            root.join("sub/f.txt")
        );
        assert_eq!(
            resolve_existing(&root, "missing").unwrap_err(),
            PathError::NotFound
        );
        let (parent, name) = resolve_entry(&root, "sub/new.bin").unwrap();
        assert_eq!(parent, root.join("sub"));
        assert_eq!(name, "new.bin");
        assert_eq!(
            resolve_entry(&root, "nodir/new.bin").unwrap_err(),
            PathError::NotFound
        );
        assert_eq!(resolve_entry(&root, "/").unwrap_err(), PathError::Invalid);
        assert_eq!(to_virtual(&root, &root.join("sub/f.txt")), "/sub/f.txt");
        assert_eq!(to_virtual(&root, &root), "/");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_cannot_escape() {
        let base = temp_root("link");
        let root = base.join("root");
        fs::create_dir(&root).unwrap();
        fs::write(base.join("secret.txt"), b"s").unwrap();
        std::os::unix::fs::symlink(base.join("secret.txt"), root.join("leak.txt")).unwrap();
        std::os::unix::fs::symlink(&base, root.join("up")).unwrap();
        assert_eq!(
            resolve_existing(&root, "leak.txt").unwrap_err(),
            PathError::Escape
        );
        assert_eq!(
            resolve_existing(&root, "up/secret.txt").unwrap_err(),
            PathError::Escape
        );
        assert_eq!(
            resolve_entry(&root, "up/new.txt").unwrap_err(),
            PathError::Escape
        );
        // The link itself can be named (for delete), its parent is the root.
        let (parent, name) = resolve_entry(&root, "leak.txt").unwrap();
        assert_eq!(parent, root);
        assert_eq!(name, "leak.txt");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn windows_names() {
        assert!(windows_safe("running.cfg"));
        assert!(windows_safe("console.log"));
        assert!(windows_safe("COM10.txt"));
        for bad in [
            "CON", "nul.txt", "com1", "LPT9.cfg", "a:b", "C:", "trail.", "trail ",
        ] {
            assert!(!windows_safe(bad), "{bad:?}");
        }
    }

    #[test]
    fn plain_names() {
        assert!(is_plain_name("running-config.cfg"));
        assert!(is_plain_name("a b.txt"));
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b", "a\nb"] {
            assert!(!is_plain_name(bad), "{bad:?}");
        }
        assert!(!is_plain_name(&"x".repeat(256)));
    }

    #[test]
    fn secrets_compare() {
        assert!(secrets_match("pw", "pw"));
        assert!(!secrets_match("pw", "pW"));
        assert!(!secrets_match("", "pw"));
        assert!(!secrets_match("pw ", "pw"));
    }

    #[test]
    fn scp_commands_parse() {
        let r = parse_scp_command("scp -t /configs").unwrap();
        assert_eq!(r.direction, ScpDirection::Sink);
        assert_eq!(r.path, "/configs");
        assert!(!r.preserve && !r.target_is_dir);

        let r = parse_scp_command("scp -v -p -d -t -- 'a b/'").unwrap();
        assert!(r.preserve && r.target_is_dir);
        assert_eq!(r.path, "a b/");

        let r = parse_scp_command("/usr/bin/scp -pf \"fw image.bin\"").unwrap();
        assert_eq!(r.direction, ScpDirection::Source);
        assert_eq!(r.path, "fw image.bin");

        let r = parse_scp_command("scp -f a\\ b.txt").unwrap();
        assert_eq!(r.path, "a b.txt");

        let r = parse_scp_command("scp -t -- -odd").unwrap();
        assert_eq!(r.path, "-odd");
    }

    #[test]
    fn scp_commands_reject() {
        assert_eq!(parse_scp_command("ls -la").unwrap_err(), ScpError::NotScp);
        assert_eq!(parse_scp_command("").unwrap_err(), ScpError::NotScp);
        assert_eq!(
            parse_scp_command("scp -r -t /").unwrap_err(),
            ScpError::Recursive
        );
        assert!(parse_scp_command("scp -t").is_err());
        assert!(parse_scp_command("scp -t -f x").is_err());
        assert!(parse_scp_command("scp -t a b").is_err());
        assert!(parse_scp_command("scp -x -t a").is_err());
        assert!(parse_scp_command("scp -f '*.cfg").is_err());
        assert!(parse_scp_command("scp -f *.cfg").is_err());
        assert!(parse_scp_command("scp -t a\nb").is_err());
        assert!(parse_scp_command(&format!("scp -t {}", "a".repeat(5000))).is_err());
    }

    #[test]
    fn scp_lines_parse() {
        assert_eq!(
            parse_scp_line(b"C0644 1234 running.cfg").unwrap(),
            ScpMsg::File {
                mode: 0o644,
                size: 1234,
                name: "running.cfg".into()
            }
        );
        assert_eq!(
            parse_scp_line(b"C644 0 a b.txt").unwrap(),
            ScpMsg::File {
                mode: 0o644,
                size: 0,
                name: "a b.txt".into()
            }
        );
        assert_eq!(
            parse_scp_line(b"D0755 0 dir").unwrap(),
            ScpMsg::Dir { name: "dir".into() }
        );
        assert_eq!(parse_scp_line(b"E").unwrap(), ScpMsg::EndDir);
        assert_eq!(
            parse_scp_line(b"T1700000000 0 1700000001 0").unwrap(),
            ScpMsg::Time {
                mtime: 1_700_000_000,
                atime: 1_700_000_001
            }
        );
        assert_eq!(
            parse_scp_line(b"\x02scp: denied").unwrap(),
            ScpMsg::PeerError {
                fatal: true,
                message: "scp: denied".into()
            }
        );
    }

    #[test]
    fn scp_lines_reject() {
        for bad in [
            &b""[..],
            b"C0644 12",
            b"C0644 12 ",
            b"C0644 -1 a",
            b"C0644 1e3 a",
            b"C0844 1 a",
            b"C06444 1 a",
            b"C0644 1 ../a",
            b"C0644 1 a/b",
            b"C0644 99999999999999999999999 a",
            b"Ex",
            b"T1 0 2",
            b"T1 0 2 9999999",
            b"X",
            b"C0644 1 \xff",
        ] {
            assert!(parse_scp_line(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn scp_file_line_format() {
        assert_eq!(scp_file_line(0o100644, 5, "a.txt"), "C0644 5 a.txt\n");
    }

    #[test]
    fn access_modes() {
        assert!(AccessMode::ReadOnly.can_read() && !AccessMode::ReadOnly.can_write());
        assert!(!AccessMode::WriteOnly.can_read() && AccessMode::WriteOnly.can_write());
        assert!(!AccessMode::WriteOnly.can_modify());
        assert!(AccessMode::ReadWrite.can_modify());
    }

    #[test]
    fn bind_errors_explain() {
        let m = bind_error_message("0.0.0.0", 22, std::io::ErrorKind::PermissionDenied, "x");
        assert!(m.contains("CAP_NET_BIND_SERVICE") && m.contains("2222"));
        let m = bind_error_message("0.0.0.0", 2222, std::io::ErrorKind::AddrInUse, "x");
        assert!(m.contains("already in use"));
    }
}
