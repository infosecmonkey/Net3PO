//! Pure FTP server helpers: command-line parsing, port lists and ranges,
//! PORT/EPRT parsing with bounce protection, virtual path handling confined to
//! the served folder, directory listing formats (`ls -l` and MLSx facts),
//! reply formatting and credential checks. The socket loops live in
//! `commands.rs`. The path functions touch the filesystem, only through temp
//! dirs in tests.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Longest control line accepted, including CRLF.
pub const MAX_LINE: usize = 1024;
/// Most control ports one server listens on.
pub const MAX_PORTS: usize = 16;
/// Longest virtual path accepted.
pub const MAX_PATH: usize = 4096;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FtpError {
    #[error("{0}")]
    Input(String),
    #[error("path escapes the served folder")]
    PathEscape,
    #[error("invalid path")]
    BadPath,
    #[error("no such file or folder")]
    NotFound,
    #[error("malformed address")]
    BadAddress,
    #[error("data connection must go to the client's own address")]
    Bounce,
    #[error("data ports below 1024 are refused")]
    PrivilegedPort,
    #[error("network protocol not supported")]
    UnsupportedProtocol,
    #[error("syntax error")]
    Syntax,
}

/// What logged-in users may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Access {
    /// Download and list only.
    ReadOnly,
    /// Drop box: upload new files and make folders. No download, listing,
    /// overwrite, delete or rename.
    WriteOnly,
    /// Everything.
    ReadWrite,
}

impl Access {
    /// Download, list, SIZE, MDTM.
    pub fn can_read(self) -> bool {
        matches!(self, Access::ReadOnly | Access::ReadWrite)
    }
    /// Upload new files and make folders.
    pub fn can_write(self) -> bool {
        matches!(self, Access::WriteOnly | Access::ReadWrite)
    }
    /// Overwrite, append, delete, rename, remove folders.
    pub fn can_modify(self) -> bool {
        matches!(self, Access::ReadWrite)
    }
    pub fn label(self) -> &'static str {
        match self {
            Access::ReadOnly => "read-only",
            Access::WriteOnly => "write-only",
            Access::ReadWrite => "read-write",
        }
    }
}

/// Parse a control port list such as "21, 2121". Ports are separated by
/// commas or spaces; duplicates are dropped.
pub fn parse_port_list(s: &str) -> Result<Vec<u16>, FtpError> {
    let mut out: Vec<u16> = Vec::new();
    for tok in s.split(|c: char| c == ',' || c.is_whitespace()) {
        if tok.is_empty() {
            continue;
        }
        let port: u16 =
            tok.parse().ok().filter(|p| *p > 0).ok_or_else(|| {
                FtpError::Input(format!("invalid port \"{tok}\": use 1 to 65535"))
            })?;
        if !out.contains(&port) {
            out.push(port);
        }
    }
    if out.is_empty() {
        return Err(FtpError::Input("enter at least one control port".into()));
    }
    if out.len() > MAX_PORTS {
        return Err(FtpError::Input(format!(
            "at most {MAX_PORTS} control ports"
        )));
    }
    Ok(out)
}

/// Parse a passive port range such as "50000-50100" (or one port). Ports below
/// 1024 are refused so passive mode never needs admin rights.
pub fn parse_port_range(s: &str) -> Result<(u16, u16), FtpError> {
    let bad = || {
        FtpError::Input(format!(
            "invalid passive range \"{}\": use e.g. 50000-50100",
            s.trim()
        ))
    };
    let (lo, hi) = match s.trim().split_once('-') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (s.trim(), s.trim()),
    };
    let lo: u16 = lo.parse().map_err(|_| bad())?;
    let hi: u16 = hi.parse().map_err(|_| bad())?;
    if lo < 1024 || hi < lo {
        return Err(bad());
    }
    Ok((lo, hi))
}

/// One parsed control command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// Upper-cased verb, e.g. "RETR".
    pub verb: String,
    /// Everything after the first space, CRLF removed. May be empty.
    pub arg: String,
}

/// Remove Telnet IAC sequences (clients send IP and Synch before ABOR).
fn strip_telnet(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == 0xFF {
            match raw.get(i + 1) {
                Some(0xFF) => {
                    out.push(0xFF);
                    i += 2;
                }
                // WILL, WONT, DO, DONT carry one option byte.
                Some(251..=254) => i += 3,
                Some(_) => i += 2,
                None => i += 1,
            }
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

/// Parse one control line (with or without CRLF).
pub fn parse_command(raw: &[u8]) -> Result<Command, FtpError> {
    let bytes = strip_telnet(raw);
    let mut line = String::from_utf8_lossy(&bytes).into_owned();
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    if line.contains('\0') {
        return Err(FtpError::Syntax);
    }
    let (verb, arg) = match line.split_once(' ') {
        Some((v, a)) => (v, a),
        None => (line.as_str(), ""),
    };
    if verb.is_empty() || verb.len() > 8 || !verb.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(FtpError::Syntax);
    }
    Ok(Command {
        verb: verb.to_ascii_uppercase(),
        arg: arg.to_string(),
    })
}

/// Parse a PORT argument "h1,h2,h3,h4,p1,p2".
pub fn parse_port_cmd(arg: &str) -> Result<SocketAddr, FtpError> {
    let parts: Vec<u8> = arg
        .trim()
        .split(',')
        .map(|p| p.trim().parse::<u8>())
        .collect::<Result<_, _>>()
        .map_err(|_| FtpError::BadAddress)?;
    if parts.len() != 6 {
        return Err(FtpError::BadAddress);
    }
    let ip = Ipv4Addr::new(parts[0], parts[1], parts[2], parts[3]);
    let port = u16::from(parts[4]) << 8 | u16::from(parts[5]);
    Ok(SocketAddr::new(IpAddr::V4(ip), port))
}

/// Parse an EPRT argument "|1|192.0.2.1|6275|" (RFC 2428). The first
/// character is the delimiter.
pub fn parse_eprt(arg: &str) -> Result<SocketAddr, FtpError> {
    let arg = arg.trim();
    let delim = arg.chars().next().ok_or(FtpError::BadAddress)?;
    if !(33..=126).contains(&(delim as u32)) {
        return Err(FtpError::BadAddress);
    }
    let fields: Vec<&str> = arg.split(delim).collect();
    // "", proto, addr, port, ""
    if fields.len() != 5 || !fields[0].is_empty() || !fields[4].is_empty() {
        return Err(FtpError::BadAddress);
    }
    let ip: IpAddr = match fields[1] {
        "1" => IpAddr::V4(
            fields[2]
                .parse::<Ipv4Addr>()
                .map_err(|_| FtpError::BadAddress)?,
        ),
        "2" => IpAddr::V6(
            fields[2]
                .parse::<Ipv6Addr>()
                .map_err(|_| FtpError::BadAddress)?,
        ),
        _ => return Err(FtpError::UnsupportedProtocol),
    };
    let port: u16 = fields[3].parse().map_err(|_| FtpError::BadAddress)?;
    if port == 0 {
        return Err(FtpError::BadAddress);
    }
    Ok(SocketAddr::new(ip, port))
}

/// Fold an IPv4-mapped IPv6 address to IPv4 so comparisons match.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Bounce protection for active mode: the data connection may only go back to
/// the control connection's own address, and never to a privileged port.
pub fn check_active_target(target: SocketAddr, control_peer: IpAddr) -> Result<(), FtpError> {
    if normalize_ip(target.ip()) != normalize_ip(control_peer) {
        return Err(FtpError::Bounce);
    }
    if target.port() < 1024 {
        return Err(FtpError::PrivilegedPort);
    }
    Ok(())
}

/// 227 reply for PASV.
pub fn format_pasv(ip: Ipv4Addr, port: u16) -> String {
    let o = ip.octets();
    format!(
        "227 Entering Passive Mode ({},{},{},{},{},{}).",
        o[0],
        o[1],
        o[2],
        o[3],
        port >> 8,
        port & 0xFF
    )
}

/// 229 reply for EPSV.
pub fn format_epsv(port: u16) -> String {
    format!("229 Entering Extended Passive Mode (|||{port}|)")
}

/// Join `arg` onto the virtual working directory `cwd` and normalize it. The
/// result always starts with '/', where '/' is the served folder. A ".." that
/// would climb above the folder is an error, as are backslashes, NUL and ':'
/// (drive letters and alternate data streams on Windows).
pub fn virtual_path(cwd: &str, arg: &str) -> Result<String, FtpError> {
    if arg.len() > MAX_PATH || arg.contains(['\\', ':']) || arg.chars().any(char::is_control) {
        return Err(FtpError::BadPath);
    }
    let mut parts: Vec<&str> = Vec::new();
    if !arg.starts_with('/') {
        parts.extend(cwd.split('/').filter(|s| !s.is_empty()));
    }
    for seg in arg.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(FtpError::PathEscape);
                }
            }
            s => parts.push(s),
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

/// Parent of a normalized virtual path ("/" stays "/").
pub fn virtual_parent(vpath: &str) -> &str {
    match vpath.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &vpath[..i],
    }
}

/// Final name of a virtual path, if any.
pub fn virtual_name(vpath: &str) -> Option<&str> {
    vpath.rsplit('/').next().filter(|n| !n.is_empty())
}

fn joined(root: &Path, vpath: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for seg in vpath.split('/').filter(|s| !s.is_empty()) {
        p.push(seg);
    }
    p
}

/// Resolve an existing file or folder. `root` must be canonical. Symlinks are
/// followed, and the target must still be inside the root.
pub fn real_existing(root: &Path, vpath: &str) -> Result<PathBuf, FtpError> {
    let canon = fs::canonicalize(joined(root, vpath)).map_err(|_| FtpError::NotFound)?;
    if !canon.starts_with(root) {
        return Err(FtpError::PathEscape);
    }
    Ok(canon)
}

/// Resolve a directory entry for create, delete or rename: the parent is
/// resolved (and must be a folder inside the root), the final name is not
/// followed, so a symlink at that name is acted on itself, never its target.
pub fn real_entry(root: &Path, vpath: &str) -> Result<PathBuf, FtpError> {
    let name = virtual_name(vpath).ok_or(FtpError::BadPath)?;
    let parent = real_existing(root, virtual_parent(vpath))?;
    if !parent.is_dir() {
        return Err(FtpError::NotFound);
    }
    Ok(parent.join(name))
}

/// Drop leading `ls`-style options ("-la", "-a") from a LIST/NLST argument.
pub fn strip_list_options(arg: &str) -> &str {
    let mut rest = arg.trim_start();
    while rest.starts_with('-') {
        rest = match rest.split_once(char::is_whitespace) {
            Some((_, r)) => r.trim_start(),
            None => "",
        };
    }
    rest
}

/// Facts about one listed entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryInfo {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Modification time, Unix seconds (UTC).
    pub mtime: i64,
    /// Unix permission bits, when the platform has them.
    pub mode: Option<u32>,
    pub readonly: bool,
}

/// (year, month 1-12, day) for days since 1970-01-01 (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// (year, month, day, hour, minute, second) in UTC.
fn utc_parts(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
    let tod = secs.rem_euclid(86_400);
    (
        y,
        m,
        d,
        (tod / 3600) as u32,
        (tod % 3600 / 60) as u32,
        (tod % 60) as u32,
    )
}

/// MDTM / MLSx timestamp, "YYYYMMDDHHMMSS" UTC.
pub fn ftp_time(secs: i64) -> String {
    let (y, m, d, hh, mm, ss) = utc_parts(secs);
    format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}")
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn mode_string(e: &EntryInfo) -> String {
    let kind = if e.is_dir { 'd' } else { '-' };
    let bits = match e.mode {
        Some(m) => m & 0o777,
        None if e.is_dir => 0o755,
        None if e.readonly => 0o444,
        None => 0o644,
    };
    let mut s = String::with_capacity(10);
    s.push(kind);
    for shift in [6, 3, 0] {
        let b = (bits >> shift) & 7;
        s.push(if b & 4 != 0 { 'r' } else { '-' });
        s.push(if b & 2 != 0 { 'w' } else { '-' });
        s.push(if b & 1 != 0 { 'x' } else { '-' });
    }
    s
}

/// One `ls -l` style line (no CRLF), the format every FTP client parses.
/// Times within six months of `now` show the time, older ones the year.
pub fn list_line(e: &EntryInfo, now: i64) -> String {
    let (y, m, d, hh, mm, _) = utc_parts(e.mtime);
    let mon = MONTHS[(m as usize).saturating_sub(1).min(11)];
    let recent = (now - e.mtime).abs() < 180 * 86_400;
    let when = if recent {
        format!("{mon} {d:>2} {hh:02}:{mm:02}")
    } else {
        format!("{mon} {d:>2}  {y}")
    };
    format!(
        "{} {:>3} ftp      ftp      {:>12} {} {}",
        mode_string(e),
        if e.is_dir { 2 } else { 1 },
        e.size,
        when,
        e.name
    )
}

/// MLSD / MLST facts for one entry (RFC 3659), followed by a space and the
/// name. `perm` reflects what this session may do, not the OS bits.
pub fn mlsx_line(e: &EntryInfo, access: Access) -> String {
    let perm = if e.is_dir {
        let mut p = String::from("el");
        if access.can_write() {
            p.push_str("cm");
        }
        if access.can_modify() {
            p.push_str("dfp");
        }
        p
    } else {
        let mut p = String::new();
        if access.can_read() {
            p.push('r');
        }
        if access.can_modify() {
            p.push_str("wadf");
        }
        p
    };
    format!(
        "type={};size={};modify={};perm={}; {}",
        if e.is_dir { "dir" } else { "file" },
        e.size,
        ftp_time(e.mtime),
        perm,
        e.name
    )
}

/// Quote a path for a 257 reply (embedded quotes are doubled).
pub fn quote_path(p: &str) -> String {
    format!("\"{}\"", p.replace('"', "\"\""))
}

/// FEAT reply body lines (each starts with a space per RFC 2389).
pub const FEATURES: &[&str] = &[
    " EPRT",
    " EPSV",
    " MDTM",
    " MLST type*;size*;modify*;perm*;",
    " PASV",
    " REST STREAM",
    " SIZE",
    " UTF8",
];

/// True for the conventional anonymous user names.
pub fn is_anonymous_name(user: &str) -> bool {
    user.eq_ignore_ascii_case("anonymous") || user.eq_ignore_ascii_case("ftp")
}

/// Compare two byte strings in time that depends only on their length.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A configured login. The password is kept only as a salted SHA-256 hash.
pub struct Credentials {
    salt: [u8; 16],
    user_hash: [u8; 32],
    pass_hash: [u8; 32],
}

fn salted(salt: &[u8; 16], data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(data);
    h.finalize().into()
}

impl Credentials {
    pub fn new(user: &str, password: &str, salt: [u8; 16]) -> Self {
        Self {
            salt,
            user_hash: salted(&salt, user.as_bytes()),
            pass_hash: salted(&salt, password.as_bytes()),
        }
    }

    /// Check a login. Both parts are always compared, in constant time.
    pub fn check(&self, user: &str, password: &str) -> bool {
        let u = ct_eq(&salted(&self.salt, user.as_bytes()), &self.user_hash);
        let p = ct_eq(&salted(&self.salt, password.as_bytes()), &self.pass_hash);
        u & p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_lists() {
        assert_eq!(parse_port_list("21, 2121").unwrap(), vec![21, 2121]);
        assert_eq!(parse_port_list(" 2121 ").unwrap(), vec![2121]);
        assert_eq!(parse_port_list("21 2121,21").unwrap(), vec![21, 2121]);
        assert!(parse_port_list("").is_err());
        assert!(parse_port_list("0").is_err());
        assert!(parse_port_list("70000").is_err());
        assert!(parse_port_list("21,ftp").is_err());
        let many = (2000..2020)
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert!(parse_port_list(&many).is_err());
    }

    #[test]
    fn port_ranges() {
        assert_eq!(parse_port_range("50000-50100").unwrap(), (50000, 50100));
        assert_eq!(parse_port_range(" 50000 - 50000 ").unwrap(), (50000, 50000));
        assert_eq!(parse_port_range("60000").unwrap(), (60000, 60000));
        assert!(parse_port_range("50100-50000").is_err());
        assert!(parse_port_range("20-30").is_err());
        assert!(parse_port_range("a-b").is_err());
    }

    #[test]
    fn command_parsing() {
        let c = parse_command(b"retr file name.txt\r\n").unwrap();
        assert_eq!(c.verb, "RETR");
        assert_eq!(c.arg, "file name.txt");
        let c = parse_command(b"PWD\r\n").unwrap();
        assert_eq!(c.verb, "PWD");
        assert_eq!(c.arg, "");
        // Telnet IP + Synch before ABOR.
        let c = parse_command(b"\xff\xf4\xff\xf2ABOR\r\n").unwrap();
        assert_eq!(c.verb, "ABOR");
        assert!(parse_command(b"\r\n").is_err());
        assert!(parse_command(b"RE1R x\r\n").is_err());
        assert!(parse_command(b"TOOLONGVERB\r\n").is_err());
        assert!(parse_command(b"RETR a\0b\r\n").is_err());
    }

    #[test]
    fn port_and_eprt_parsing() {
        assert_eq!(
            parse_port_cmd("192,0,2,10,195,80").unwrap(),
            "192.0.2.10:50000".parse().unwrap()
        );
        assert!(parse_port_cmd("192,0,2,10,195").is_err());
        assert!(parse_port_cmd("192,0,2,300,1,1").is_err());
        assert_eq!(
            parse_eprt("|1|198.51.100.7|6275|").unwrap(),
            "198.51.100.7:6275".parse().unwrap()
        );
        assert_eq!(
            parse_eprt("!2!2001:db8::1!5282!").unwrap(),
            "[2001:db8::1]:5282".parse().unwrap()
        );
        assert_eq!(parse_eprt("|3|x|1|"), Err(FtpError::UnsupportedProtocol));
        assert!(parse_eprt("|1|198.51.100.7|0|").is_err());
        assert!(parse_eprt("|1|2001:db8::1|80|").is_err());
        assert!(parse_eprt("1|198.51.100.7|80").is_err());
    }

    #[test]
    fn bounce_rejection() {
        let peer: IpAddr = "192.0.2.10".parse().unwrap();
        assert!(check_active_target("192.0.2.10:50000".parse().unwrap(), peer).is_ok());
        assert_eq!(
            check_active_target("203.0.113.5:50000".parse().unwrap(), peer),
            Err(FtpError::Bounce)
        );
        assert_eq!(
            check_active_target("192.0.2.10:25".parse().unwrap(), peer),
            Err(FtpError::PrivilegedPort)
        );
        // An IPv4-mapped control peer matches its IPv4 form.
        let mapped: IpAddr = "::ffff:192.0.2.10".parse().unwrap();
        assert!(check_active_target("192.0.2.10:50000".parse().unwrap(), mapped).is_ok());
    }

    #[test]
    fn pasv_formats() {
        assert_eq!(
            format_pasv(Ipv4Addr::new(192, 0, 2, 1), 50000),
            "227 Entering Passive Mode (192,0,2,1,195,80)."
        );
        assert_eq!(
            format_epsv(50001),
            "229 Entering Extended Passive Mode (|||50001|)"
        );
    }

    #[test]
    fn virtual_paths() {
        assert_eq!(virtual_path("/", "a/b").unwrap(), "/a/b");
        assert_eq!(virtual_path("/a", "b/../c").unwrap(), "/a/c");
        assert_eq!(virtual_path("/a/b", "/x").unwrap(), "/x");
        assert_eq!(virtual_path("/a/b", "..").unwrap(), "/a");
        assert_eq!(virtual_path("/a", "").unwrap(), "/a");
        assert_eq!(virtual_path("/", "./x/./").unwrap(), "/x");
        assert_eq!(virtual_path("/", ".."), Err(FtpError::PathEscape));
        assert_eq!(
            virtual_path("/a", "../../etc/passwd"),
            Err(FtpError::PathEscape)
        );
        assert_eq!(virtual_path("/", "/../x"), Err(FtpError::PathEscape));
        assert_eq!(virtual_path("/", "..\\x"), Err(FtpError::BadPath));
        assert_eq!(virtual_path("/", "C:/Windows"), Err(FtpError::BadPath));
        assert_eq!(virtual_parent("/a/b"), "/a");
        assert_eq!(virtual_parent("/a"), "/");
        assert_eq!(virtual_name("/a/b"), Some("b"));
        assert_eq!(virtual_name("/"), None);
    }

    fn temp_root(tag: &str) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("omnipacket_ftp_core_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn real_paths_stay_inside_root() {
        let base = temp_root("conf");
        let root = base.join("root");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/f.txt"), b"x").unwrap();
        fs::write(base.join("secret.txt"), b"s").unwrap();
        let root = fs::canonicalize(&root).unwrap();

        assert_eq!(real_existing(&root, "/").unwrap(), root);
        assert!(
            real_existing(&root, "/sub/f.txt")
                .unwrap()
                .ends_with("f.txt")
        );
        assert_eq!(real_existing(&root, "/missing"), Err(FtpError::NotFound));
        assert!(
            real_entry(&root, "/sub/new.txt")
                .unwrap()
                .ends_with("new.txt")
        );
        assert_eq!(real_entry(&root, "/"), Err(FtpError::BadPath));
        assert_eq!(real_entry(&root, "/nodir/x"), Err(FtpError::NotFound));

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("secret.txt"), root.join("link.txt")).unwrap();
            std::os::unix::fs::symlink(&base, root.join("up")).unwrap();
            assert_eq!(real_existing(&root, "/link.txt"), Err(FtpError::PathEscape));
            assert_eq!(
                real_existing(&root, "/up/secret.txt"),
                Err(FtpError::PathEscape)
            );
            // A new entry under an escaping symlinked folder is refused.
            assert_eq!(real_entry(&root, "/up/new.txt"), Err(FtpError::PathEscape));
            // The link itself can be named (to delete it), not followed.
            assert_eq!(
                real_entry(&root, "/link.txt").unwrap(),
                root.join("link.txt")
            );
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn list_options_are_stripped() {
        assert_eq!(strip_list_options("-la"), "");
        assert_eq!(strip_list_options("-l -a /pub"), "/pub");
        assert_eq!(strip_list_options("sub"), "sub");
    }

    #[test]
    fn times_and_listing() {
        // 2024-02-29 13:05:09 UTC
        let t = 1_709_211_909;
        assert_eq!(ftp_time(t), "20240229130509");
        assert_eq!(ftp_time(0), "19700101000000");
        let file = EntryInfo {
            name: "fw.bin".into(),
            is_dir: false,
            size: 1234,
            mtime: t,
            mode: Some(0o100644),
            readonly: false,
        };
        assert_eq!(
            list_line(&file, t + 60),
            "-rw-r--r--   1 ftp      ftp              1234 Feb 29 13:05 fw.bin"
        );
        assert_eq!(
            list_line(&file, t + 400 * 86_400),
            "-rw-r--r--   1 ftp      ftp              1234 Feb 29  2024 fw.bin"
        );
        let dir = EntryInfo {
            name: "configs".into(),
            is_dir: true,
            size: 0,
            mtime: t,
            mode: None,
            readonly: false,
        };
        assert!(list_line(&dir, t).starts_with("drwxr-xr-x   2 "));
        assert_eq!(
            mlsx_line(&file, Access::ReadOnly),
            "type=file;size=1234;modify=20240229130509;perm=r; fw.bin"
        );
        assert_eq!(
            mlsx_line(&dir, Access::ReadWrite),
            "type=dir;size=0;modify=20240229130509;perm=elcmdfp; configs"
        );
        assert_eq!(quote_path("/a\"b"), "\"/a\"\"b\"");
    }

    #[test]
    fn access_levels() {
        assert!(Access::ReadOnly.can_read() && !Access::ReadOnly.can_write());
        assert!(!Access::WriteOnly.can_read() && Access::WriteOnly.can_write());
        assert!(!Access::WriteOnly.can_modify() && Access::ReadWrite.can_modify());
    }

    #[test]
    fn credentials() {
        let c = Credentials::new("netops", "pw-one", [7; 16]);
        assert!(c.check("netops", "pw-one"));
        assert!(!c.check("netops", "pw-two"));
        assert!(!c.check("other", "pw-one"));
        assert!(!c.check("", ""));
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(is_anonymous_name("Anonymous") && is_anonymous_name("ftp"));
    }
}
