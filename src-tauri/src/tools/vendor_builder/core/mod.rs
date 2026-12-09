//! Shared pieces for the vendor command builders: output assembly and field
//! validation. As in the Fortinet builder, every value that reaches a command
//! is a well-formed address, port, number, or name, so a field can never
//! break the line or smuggle in a second command.
//!
//! Output conventions (shared with the Fortinet builder's Send to SSH):
//! - Lines starting with `#` are notes for the reader and are never sent.
//! - A `# Caution: ...` note marks the lines after it, up to the next blank
//!   line, as disruptive (the UI highlights them).
//! - A `# When finished ...` note starts the block that is held back until
//!   the user clicks Send stop.

pub mod ftd;
pub mod ios;
pub mod panos;

use std::net::{IpAddr, Ipv4Addr};

pub use crate::tools::fortinet_builder::core::{BuildError, BuildResult};
use crate::tools::fortinet_builder::core::{opt_int as fb_opt_int, opt_port as fb_opt_port};

fn err<T>(field: &str, message: impl Into<String>) -> BuildResult<T> {
    Err(BuildError {
        field: field.to_string(),
        message: message.into(),
    })
}

/// Trimmed value, or None when blank.
fn present(s: &str) -> Option<&str> {
    let t = s.trim();
    (!t.is_empty()).then_some(t)
}

/// Assembles builder output: sections of commands, optional caution blocks,
/// and an optional held-back block.
#[derive(Debug, Default)]
pub struct Out {
    lines: Vec<String>,
    stop_header: String,
    stop: Vec<String>,
}

impl Out {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one command (or note) line.
    pub fn line(&mut self, s: impl Into<String>) {
        self.lines.push(s.into());
    }

    /// Start a new section with a `# title` note, separated by a blank line.
    pub fn section(&mut self, title: &str) {
        self.gap();
        self.lines.push(format!("# {title}"));
    }

    /// Add disruptive commands under a `# Caution: reason` note.
    pub fn caution(&mut self, reason: &str, cmds: Vec<String>) {
        if cmds.is_empty() {
            return;
        }
        self.gap();
        self.lines.push(format!("# Caution: {reason}"));
        self.lines.extend(cmds);
        // Close the highlighted block.
        self.lines.push(String::new());
    }

    /// Add a line to the held-back block shown under `# When finished, <what>:`.
    pub fn stop(&mut self, what: &str, s: impl Into<String>) {
        if self.stop_header.is_empty() {
            self.stop_header = format!("# When finished, {what}:");
        }
        self.stop.push(s.into());
    }

    /// Add a note line inside the held-back block.
    pub fn stop_note(&mut self, what: &str, note: &str) {
        self.stop(what, format!("# {note}"));
    }

    pub fn is_empty(&self) -> bool {
        self.lines
            .iter()
            .all(|l| l.is_empty() || l.starts_with('#'))
            && self.stop.is_empty()
    }

    fn gap(&mut self) {
        if self.lines.last().is_some_and(|l| !l.is_empty()) {
            self.lines.push(String::new());
        }
    }

    /// Final text, with no leading, trailing, or doubled blank lines.
    pub fn finish(mut self) -> String {
        if !self.stop.is_empty() {
            self.gap();
            self.lines.push(self.stop_header.clone());
            self.lines.append(&mut self.stop);
        }
        let mut out: Vec<String> = Vec::with_capacity(self.lines.len());
        for l in self.lines {
            if l.is_empty() && out.last().is_none_or(|p: &String| p.is_empty()) {
                continue;
            }
            out.push(l);
        }
        while out.last().is_some_and(|l| l.is_empty()) {
            out.pop();
        }
        out.join("\n")
    }
}

/// Unwrap a required value or fail with `message`.
pub fn required<T>(field: &str, v: Option<T>, message: &str) -> BuildResult<T> {
    match v {
        Some(v) => Ok(v),
        None => err(field, message),
    }
}

/// Optional IPv4 address.
pub fn opt_ipv4(field: &str, s: &str) -> BuildResult<Option<Ipv4Addr>> {
    match present(s) {
        None => Ok(None),
        Some(t) => t
            .parse::<Ipv4Addr>()
            .map(Some)
            .or_else(|_| err(field, format!("'{t}' is not an IPv4 address"))),
    }
}

/// Optional TCP/UDP port, 1 to 65535.
pub fn opt_port(field: &str, s: &str) -> BuildResult<Option<u16>> {
    fb_opt_port(field, s)
}

/// Optional integer within `[min, max]`.
pub fn opt_int(field: &str, s: &str, min: u64, max: u64) -> BuildResult<Option<u64>> {
    fb_opt_int(field, s, min, max)
}

/// Optional IPv4 host or prefix, normalized to CIDR (a bare host is /32).
pub fn opt_prefix_v4(field: &str, s: &str) -> BuildResult<Option<String>> {
    let Some(t) = present(s) else {
        return Ok(None);
    };
    let (addr, len) = t.split_once('/').unwrap_or((t, "32"));
    let Ok(ip) = addr.parse::<Ipv4Addr>() else {
        return err(
            field,
            format!("'{t}' is not an IPv4 host or prefix (use e.g. 10.1.1.0/24)"),
        );
    };
    match len.parse::<u8>() {
        Ok(n) if n <= 32 => Ok(Some(format!("{ip}/{n}"))),
        _ => err(field, "prefix length must be 0 to 32"),
    }
}

/// Optional ping/traceroute target: IPv4, IPv6, or a DNS host name.
pub fn opt_target(field: &str, s: &str) -> BuildResult<Option<String>> {
    let Some(t) = present(s) else {
        return Ok(None);
    };
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Ok(Some(ip.to_string()));
    }
    crate::tools::fortinet_builder::core::target_host(field, t)
        .map(Some)
        .map_err(|_| BuildError {
            field: field.to_string(),
            message: format!("'{t}' is not an IP address or host name"),
        })
}

/// Optional interface name as Cisco and PAN-OS write them (for example
/// `GigabitEthernet0/0/1`, `Tunnel10`, `ethernet1/1.20`, `ae1`): starts with
/// a letter; letters, digits and `/ . : _ -`; at most 64 characters.
pub fn opt_ifname(field: &str, s: &str) -> BuildResult<Option<String>> {
    let Some(t) = present(s) else {
        return Ok(None);
    };
    if t.len() > 64 {
        return err(field, "interface names are at most 64 characters");
    }
    if !t.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return err(field, "an interface name starts with a letter");
    }
    if let Some(c) = t
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | ':' | '_' | '-')))
    {
        return err(field, format!("'{c}' is not allowed in an interface name"));
    }
    Ok(Some(t.to_string()))
}

/// Optional object name (VRF, capture, nameif, gateway, tunnel, zone,
/// application): starts with a letter or digit; letters, digits and
/// `. _ - :`; at most `max` characters.
pub fn opt_name(field: &str, s: &str, max: usize) -> BuildResult<Option<String>> {
    let Some(t) = present(s) else {
        return Ok(None);
    };
    if t.len() > max {
        return err(field, format!("names are at most {max} characters"));
    }
    if !t.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return err(field, "a name starts with a letter or digit");
    }
    if let Some(c) = t
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':')))
    {
        return err(field, format!("'{c}' is not allowed in a name"));
    }
    Ok(Some(t.to_string()))
}

/// Optional name that may contain spaces (PAN-OS rule names), returned in
/// double quotes. Letters, digits, spaces and `. _ -`; at most 63 characters.
pub fn opt_quoted_name(field: &str, s: &str) -> BuildResult<Option<String>> {
    let Some(t) = present(s) else {
        return Ok(None);
    };
    if t.len() > 63 {
        return err(field, "names are at most 63 characters");
    }
    if let Some(c) = t
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-')))
    {
        return err(field, format!("'{c}' is not allowed in a name"));
    }
    Ok(Some(format!("\"{t}\"")))
}

/// Optional file name for an on-box capture file: letters, digits and
/// `. _ -`, not starting with a dot, at most 64 characters.
pub fn opt_file(field: &str, s: &str) -> BuildResult<Option<String>> {
    let Some(t) = present(s) else {
        return Ok(None);
    };
    if t.len() > 64 {
        return err(field, "file names are at most 64 characters");
    }
    if t.starts_with('.') {
        return err(field, "a file name cannot start with a dot");
    }
    if let Some(c) = t
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
    {
        return err(field, format!("'{c}' is not allowed in a file name"));
    }
    Ok(Some(t.to_string()))
}

/// Optional SCP destination `user@host:/path`. User: letters, digits and
/// `. _ -`; host: IPv4 or host name; path: letters, digits and `/ . _ -`.
pub fn opt_scp_dest(field: &str, s: &str) -> BuildResult<Option<String>> {
    let Some(t) = present(s) else {
        return Ok(None);
    };
    let bad = || {
        err(
            field,
            "use user@host:/path, for example admin@192.0.2.50:/tmp/",
        )
    };
    let Some((user, rest)) = t.split_once('@') else {
        return bad();
    };
    let Some((host, path)) = rest.split_once(':') else {
        return bad();
    };
    let user_ok = !user.is_empty()
        && user.len() <= 32
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    let path_ok = path.len() <= 200
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'));
    if !user_ok || !path_ok || opt_target(field, host).ok().flatten().is_none() {
        return bad();
    }
    Ok(Some(t.to_string()))
}

/// Source for a Cisco ping or traceroute: an address or an interface name.
pub fn opt_ip_or_ifname(field: &str, s: &str) -> BuildResult<Option<String>> {
    let Some(t) = present(s) else {
        return Ok(None);
    };
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Ok(Some(ip.to_string()));
    }
    if t.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return err(
            field,
            format!("'{t}' is not an IP address or interface name"),
        );
    }
    opt_ifname(field, t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_sections_caution_and_stop() {
        let mut o = Out::new();
        o.line("show a");
        o.section("More");
        o.line("show b");
        o.caution("disruptive", vec!["clear x".into()]);
        o.line("show c");
        o.stop("stop the debug", "undebug all");
        assert_eq!(
            o.finish(),
            "show a\n\n# More\nshow b\n\n# Caution: disruptive\nclear x\n\nshow c\n\n\
             # When finished, stop the debug:\nundebug all"
        );
    }

    #[test]
    fn out_trims_blank_lines() {
        let mut o = Out::new();
        o.caution("x", vec!["clear y".into()]);
        assert_eq!(o.finish(), "# Caution: x\nclear y");
        let mut o = Out::new();
        o.section("Only a note");
        assert!(o.is_empty());
    }

    #[test]
    fn prefixes() {
        assert_eq!(
            opt_prefix_v4("p", "10.1.1.10").unwrap().as_deref(),
            Some("10.1.1.10/32")
        );
        assert_eq!(
            opt_prefix_v4("p", "10.1.1.0/24").unwrap().as_deref(),
            Some("10.1.1.0/24")
        );
        assert!(opt_prefix_v4("p", "10.1.1.0/33").is_err());
        assert!(opt_prefix_v4("p", "2001:db8::/32").is_err());
    }

    #[test]
    fn interface_names() {
        for ok in [
            "GigabitEthernet0/0/1",
            "Gi1/0/1",
            "Tunnel10",
            "ethernet1/1.20",
            "Port-channel1",
            "ae1",
        ] {
            assert_eq!(opt_ifname("i", ok).unwrap().as_deref(), Some(ok));
        }
        for bad in [
            "Gi0/0 both",
            "Gi0/0;reload",
            "Gi0/0\nreload",
            "1/0/1",
            "Gi0/0|inc",
            &"G".repeat(65),
        ] {
            assert!(opt_ifname("i", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_reject_injection() {
        assert_eq!(
            opt_name("n", "CUST-A", 32).unwrap().as_deref(),
            Some("CUST-A")
        );
        for bad in ["a b", "a;b", "a\nb", "a|b", "-x", "a'b", "a\"b"] {
            assert!(opt_name("n", bad, 32).is_err(), "{bad}");
        }
        assert!(opt_name("n", "abcdef", 5).is_err());
        assert_eq!(
            opt_quoted_name("r", "Allow Web").unwrap().as_deref(),
            Some("\"Allow Web\"")
        );
        assert!(opt_quoted_name("r", "a\"; x").is_err());
        assert!(opt_quoted_name("r", "a\nb").is_err());
    }

    #[test]
    fn files_and_scp() {
        assert_eq!(
            opt_file("f", "rx.pcap").unwrap().as_deref(),
            Some("rx.pcap")
        );
        for bad in [".hidden", "../x", "a/b", "a b", "a;b"] {
            assert!(opt_file("f", bad).is_err(), "{bad}");
        }
        assert!(
            opt_scp_dest("s", "admin@192.0.2.50:/tmp/")
                .unwrap()
                .is_some()
        );
        assert!(
            opt_scp_dest("s", "admin@files.example.com:/x")
                .unwrap()
                .is_some()
        );
        for bad in [
            "admin@192.0.2.50",
            "192.0.2.50:/tmp",
            "a b@192.0.2.50:/tmp",
            "admin@192.0.2.50:/tmp;reboot",
            "admin@192.0.2.50:/tmp\nx",
        ] {
            assert!(opt_scp_dest("s", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn targets_and_sources() {
        assert_eq!(
            opt_target("t", "192.0.2.1").unwrap().as_deref(),
            Some("192.0.2.1")
        );
        assert_eq!(
            opt_target("t", "2001:DB8::1").unwrap().as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(
            opt_target("t", "example.com").unwrap().as_deref(),
            Some("example.com")
        );
        assert!(opt_target("t", "example.com; reload").is_err());
        assert!(opt_target("t", "1.2.3").is_err());
        assert_eq!(
            opt_ip_or_ifname("s", "Loopback0").unwrap().as_deref(),
            Some("Loopback0")
        );
        assert_eq!(
            opt_ip_or_ifname("s", "10.0.0.1").unwrap().as_deref(),
            Some("10.0.0.1")
        );
        assert!(opt_ip_or_ifname("s", "10.0.0").is_err());
    }
}
