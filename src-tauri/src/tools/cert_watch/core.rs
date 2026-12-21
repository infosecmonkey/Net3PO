//! Certificate expiry watch: read a list of TLS endpoints, grade each
//! result against warn and fail thresholds, and summarize. No I/O here.

use serde::{Deserialize, Serialize};

use crate::tools::tls_inspector::cert::CertInfo;
use crate::tools::tls_inspector::live::{LiveResult, parse_target};
use crate::tools::tls_inspector::starttls::StartTls;

/// Most endpoints per run.
pub const MAX_TARGETS: usize = 200;
/// Longest list text accepted.
pub const MAX_TEXT: usize = 64 * 1024;

/// One endpoint to check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Target {
    /// The line as typed (without the label).
    pub input: String,
    pub host: String,
    pub port: u16,
    pub starttls: StartTls,
    /// Text after `#` on the line.
    pub label: String,
}

/// A line that could not be read.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BadLine {
    pub line: usize,
    pub text: String,
    pub error: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Fail,
    Warn,
    Pass,
}

/// The result for one endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Outcome {
    pub target: Target,
    pub status: Status,
    /// Short reason: "expires in 12 days", "untrusted chain", "connect failed".
    pub summary: String,
    pub error: Option<String>,
    pub address: String,
    pub subject: String,
    pub issuer: String,
    pub not_after_ms: Option<i64>,
    pub days_left: Option<i64>,
    /// Earliest expiry anywhere in the presented chain, when it is not the leaf.
    pub chain_expiry: Option<(String, i64)>,
    pub trusted: Option<bool>,
    pub name_match: Option<bool>,
    pub protocol: String,
    pub notes: Vec<String>,
    pub checked_ms: i64,
}

/// Thresholds in days.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Thresholds {
    pub warn_days: i64,
    pub fail_days: i64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            warn_days: 30,
            fail_days: 7,
        }
    }
}

fn starttls_of_scheme(s: &str) -> Option<StartTls> {
    Some(match s.to_ascii_lowercase().as_str() {
        "https" | "tls" | "ldaps" | "imaps" | "pop3s" | "smtps" | "ftps" => StartTls::None,
        "smtp" | "submission" => StartTls::Smtp,
        "imap" => StartTls::Imap,
        "pop3" | "pop" => StartTls::Pop3,
        "ftp" => StartTls::Ftp,
        _ => return None,
    })
}

fn default_port(scheme: &str) -> Option<u16> {
    Some(match scheme.to_ascii_lowercase().as_str() {
        "https" | "tls" => 443,
        "ldaps" => 636,
        "imaps" => 993,
        "pop3s" => 995,
        "smtps" => 465,
        "ftps" => 990,
        "smtp" => 25,
        "submission" => 587,
        "imap" => 143,
        "pop3" | "pop" => 110,
        "ftp" => 21,
        _ => return None,
    })
}

/// STARTTLS a plain port needs, by convention.
fn starttls_of_port(port: u16) -> StartTls {
    match port {
        25 | 587 => StartTls::Smtp,
        143 => StartTls::Imap,
        110 => StartTls::Pop3,
        21 => StartTls::Ftp,
        _ => StartTls::None,
    }
}

/// Read one endpoint per line: `host`, `host:port`, `[v6]:port`, a URL, or
/// `smtp://host:587` for STARTTLS. Text after `#` is a label. Blank lines
/// and lines starting with `#` are skipped.
pub fn parse_list(text: &str) -> Result<(Vec<Target>, Vec<BadLine>), String> {
    if text.len() > MAX_TEXT {
        return Err(format!("The list is larger than {} KB.", MAX_TEXT / 1024));
    }
    let mut out: Vec<Target> = Vec::new();
    let mut bad = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        // A label follows " #" (a URL fragment has no space before #).
        let (spec, label) = match t.find(" #") {
            Some(p) => (t[..p].trim(), t[p + 2..].trim()),
            None => (t, ""),
        };
        let scheme = spec.split_once("://").map(|(s, _)| s);
        let parsed = parse_target(spec);
        match parsed {
            Err(e) => bad.push(BadLine {
                line: i + 1,
                text: t.to_string(),
                error: e,
            }),
            Ok((host, port)) => {
                let (starttls, port) = match scheme {
                    Some(s) => match starttls_of_scheme(s) {
                        Some(st) => (st, port.or_else(|| default_port(s)).unwrap_or(443)),
                        None => {
                            bad.push(BadLine { line: i + 1, text: t.to_string(), error: format!("{s}:// is not a TLS scheme (https, smtp, submission, imap, pop3, ftp, ldaps, imaps, pop3s, smtps)") });
                            continue;
                        }
                    },
                    None => {
                        let p = port.unwrap_or(443);
                        (starttls_of_port(p), p)
                    }
                };
                if out
                    .iter()
                    .any(|x| x.host == host && x.port == port && x.starttls == starttls)
                {
                    continue;
                }
                out.push(Target {
                    input: spec.to_string(),
                    host,
                    port,
                    starttls,
                    label: label.to_string(),
                });
            }
        }
        if out.len() > MAX_TARGETS {
            return Err(format!("At most {MAX_TARGETS} endpoints per run."));
        }
    }
    Ok((out, bad))
}

fn days_text(d: i64) -> String {
    match d {
        i64::MIN..=-2 => format!("expired {} days ago", -d),
        -1 => "expired yesterday".into(),
        0 => "expires today".into(),
        1 => "expires tomorrow".into(),
        _ => format!("expires in {d} days"),
    }
}

/// Grade a successful handshake.
pub fn grade(target: Target, r: &LiveResult, th: Thresholds, now_ms: i64) -> Outcome {
    let leaf: Option<&CertInfo> = r.chain.first();
    let mut notes = Vec::new();
    let mut status = Status::Pass;
    let mut reasons: Vec<String> = Vec::new();
    let days = leaf.map(|c| c.days_left);
    match days {
        Some(d) if d < 0 => {
            status = Status::Fail;
            reasons.push(days_text(d));
        }
        Some(d) if d < th.fail_days => {
            status = Status::Fail;
            reasons.push(days_text(d));
        }
        Some(d) if d < th.warn_days => {
            status = Status::Warn;
            reasons.push(days_text(d));
        }
        Some(d) => reasons.push(days_text(d)),
        None => {
            status = Status::Fail;
            reasons.push("no certificate presented".into());
        }
    }
    // An intermediate that expires before the leaf breaks the chain first.
    let chain_expiry = r
        .chain
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, c)| !c.self_signed)
        .min_by_key(|(_, c)| c.not_after_ms)
        .filter(|(_, c)| leaf.is_some_and(|l| c.not_after_ms < l.not_after_ms))
        .map(|(_, c)| (c.subject_cn.clone(), c.days_left));
    if let Some((cn, d)) = &chain_expiry {
        let s = if *d < th.fail_days {
            Status::Fail
        } else if *d < th.warn_days {
            Status::Warn
        } else {
            Status::Pass
        };
        if s < Status::Pass {
            reasons.push(format!("intermediate {cn} {}", days_text(*d)));
        }
        notes.push(format!(
            "The intermediate {cn} expires before the server certificate ({}).",
            days_text(*d)
        ));
        status = status.min(s);
    }
    if !r.trust.chain_trusted {
        status = Status::Fail;
        reasons.push("untrusted chain".into());
        if !r.trust.chain_error.is_empty() {
            notes.push(r.trust.chain_error.clone());
        }
    }
    let name_ok = r.trust.name_match.is_some();
    if !name_ok {
        status = Status::Fail;
        reasons.push(format!("name does not match {}", r.trust.checked_name));
    }
    if let Some(l) = leaf {
        if l.validity == crate::tools::tls_inspector::cert::Validity::NotYetValid {
            status = Status::Fail;
            reasons.push("not valid yet".into());
        }
        notes.extend(l.notes.iter().cloned());
    }
    notes.extend(r.chain_notes.iter().cloned());
    Outcome {
        target,
        status,
        summary: reasons.join(", "),
        error: None,
        address: r.address.clone(),
        subject: leaf
            .map(|c| {
                if c.subject_cn.is_empty() {
                    c.subject.clone()
                } else {
                    c.subject_cn.clone()
                }
            })
            .unwrap_or_default(),
        issuer: leaf.map(|c| c.issuer.clone()).unwrap_or_default(),
        not_after_ms: leaf.map(|c| c.not_after_ms),
        days_left: days,
        chain_expiry,
        trusted: Some(r.trust.chain_trusted),
        name_match: Some(name_ok),
        protocol: r.protocol.clone(),
        notes,
        checked_ms: now_ms,
    }
}

/// A failed check (no handshake).
pub fn failed(target: Target, error: String, now_ms: i64) -> Outcome {
    Outcome {
        summary: "check failed".into(),
        error: Some(error),
        target,
        status: Status::Fail,
        address: String::new(),
        subject: String::new(),
        issuer: String::new(),
        not_after_ms: None,
        days_left: None,
        chain_expiry: None,
        trusted: None,
        name_match: None,
        protocol: String::new(),
        notes: Vec::new(),
        checked_ms: now_ms,
    }
}

fn csv_cell(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Results as CSV, worst first.
pub fn csv(outcomes: &[Outcome]) -> String {
    let mut rows: Vec<&Outcome> = outcomes.iter().collect();
    rows.sort_by_key(|o| (o.status, o.days_left.unwrap_or(i64::MIN)));
    let mut out = String::from(
        "status,host,port,starttls,label,days_left,not_after,subject,issuer,trusted,name_match,summary,error\n",
    );
    for o in rows {
        let not_after = o
            .not_after_ms
            .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok())
            .map(|t| t.strftime("%Y-%m-%d").to_string())
            .unwrap_or_default();
        let st = match o.target.starttls {
            StartTls::None => "",
            StartTls::Smtp => "smtp",
            StartTls::Imap => "imap",
            StartTls::Pop3 => "pop3",
            StartTls::Ftp => "ftp",
        };
        let cells = [
            format!("{:?}", o.status).to_lowercase(),
            o.target.host.clone(),
            o.target.port.to_string(),
            st.to_string(),
            o.target.label.clone(),
            o.days_left.map(|d| d.to_string()).unwrap_or_default(),
            not_after,
            o.subject.clone(),
            o.issuer.clone(),
            o.trusted.map(|b| b.to_string()).unwrap_or_default(),
            o.name_match.map(|b| b.to_string()).unwrap_or_default(),
            o.summary.clone(),
            o.error.clone().unwrap_or_default(),
        ];
        out.push_str(
            &cells
                .iter()
                .map(|c| csv_cell(c))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lists() {
        let text = "# public web\nwww.example.com\nexample.org:8443  # admin portal\nsmtp://mail.example.com # MX\nsubmission://mail.example.com\nmail.example.com:143\nhttps://shop.example.com/path#frag\nldaps://dc1.example.com\n[2001:db8::1]:443\nwww.example.com:443\nbad host\nfoo://x.example.com\n";
        let (t, bad) = parse_list(text).unwrap();
        let summary: Vec<(String, u16, StartTls, String)> = t
            .iter()
            .map(|x| (x.host.clone(), x.port, x.starttls, x.label.clone()))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("www.example.com".into(), 443, StartTls::None, "".into()),
                (
                    "example.org".into(),
                    8443,
                    StartTls::None,
                    "admin portal".into()
                ),
                ("mail.example.com".into(), 25, StartTls::Smtp, "MX".into()),
                ("mail.example.com".into(), 587, StartTls::Smtp, "".into()),
                ("mail.example.com".into(), 143, StartTls::Imap, "".into()),
                ("shop.example.com".into(), 443, StartTls::None, "".into()),
                ("dc1.example.com".into(), 636, StartTls::None, "".into()),
                ("2001:db8::1".into(), 443, StartTls::None, "".into()),
            ]
        );
        assert_eq!(bad.len(), 2);
        assert_eq!(bad[0].line, 11);
        assert!(bad[1].error.contains("not a TLS scheme"));
        let many: String = (0..201).map(|i| format!("h{i}.example.com\n")).collect();
        assert!(parse_list(&many).is_err());
    }

    use crate::tools::tls_inspector::cert::{Decoded, decode};
    use crate::tools::tls_inspector::live::{Timing, Trust};

    fn certs() -> (CertInfo, CertInfo) {
        let one = |pem: &str| match decode(pem.as_bytes(), 0).items.into_iter().next() {
            Some(Decoded::Certificate { cert, .. }) => *cert,
            _ => panic!("no cert"),
        };
        (
            one(include_str!("../tls_inspector/testdata/leaf.pem")),
            one(include_str!("../tls_inspector/testdata/ca.pem")),
        )
    }

    fn result(chain: Vec<CertInfo>, trusted: bool, name: bool) -> LiveResult {
        LiveResult {
            host: "www.example.com".into(),
            port: 443,
            address: "192.0.2.10:443".into(),
            sni_sent: Some("www.example.com".into()),
            starttls: StartTls::None,
            transcript: Vec::new(),
            protocol: "TLSv1.3".into(),
            cipher_suite: String::new(),
            key_exchange: String::new(),
            alpn: String::new(),
            timing: Timing {
                connect_ms: 1,
                starttls_ms: None,
                handshake_ms: 2,
            },
            chain,
            chain_notes: Vec::new(),
            trust: Trust {
                chain_trusted: trusted,
                chain_error: if trusted {
                    String::new()
                } else {
                    "unknown issuer".into()
                },
                name_match: name.then(|| "www.example.com".into()),
                checked_name: "www.example.com".into(),
                store: String::new(),
            },
        }
    }

    fn target() -> Target {
        Target {
            input: "www.example.com".into(),
            host: "www.example.com".into(),
            port: 443,
            starttls: StartTls::None,
            label: String::new(),
        }
    }

    #[test]
    fn grades() {
        let (mut leaf, mut ca) = certs();
        leaf.validity = crate::tools::tls_inspector::cert::Validity::Valid;
        let th = Thresholds::default();
        leaf.days_left = 90;
        ca.days_left = 3000;
        ca.not_after_ms = leaf.not_after_ms + 1;
        ca.self_signed = false;
        let o = grade(
            target(),
            &result(vec![leaf.clone(), ca.clone()], true, true),
            th,
            0,
        );
        assert_eq!(
            (o.status, o.summary.as_str()),
            (Status::Pass, "expires in 90 days")
        );
        assert_eq!(o.days_left, Some(90));
        leaf.days_left = 20;
        assert_eq!(
            grade(target(), &result(vec![leaf.clone()], true, true), th, 0).status,
            Status::Warn
        );
        leaf.days_left = 3;
        assert_eq!(
            grade(target(), &result(vec![leaf.clone()], true, true), th, 0).status,
            Status::Fail
        );
        leaf.days_left = -4;
        assert_eq!(
            grade(target(), &result(vec![leaf.clone()], true, true), th, 0).summary,
            "expired 4 days ago"
        );
        leaf.days_left = 200;
        let o = grade(target(), &result(vec![leaf.clone()], false, false), th, 0);
        assert_eq!(o.status, Status::Fail);
        assert!(o.summary.contains("untrusted chain") && o.summary.contains("name does not match"));
        // An intermediate expiring first is reported.
        ca.not_after_ms = leaf.not_after_ms - 1;
        ca.days_left = 10;
        let o = grade(target(), &result(vec![leaf, ca], true, true), th, 0);
        assert_eq!(o.status, Status::Warn);
        assert!(o.summary.contains("intermediate"), "{}", o.summary);
        assert!(o.chain_expiry.is_some());
    }

    #[test]
    fn csv_is_safe() {
        let t = Target {
            input: "x".into(),
            host: "x.example.com".into(),
            port: 443,
            starttls: StartTls::None,
            label: "=cmd, \"q\"".into(),
        };
        let o = failed(t, "connect failed".into(), 0);
        let c = csv(&[o]);
        assert!(
            c.lines()
                .nth(1)
                .unwrap()
                .starts_with("fail,x.example.com,443,,\"'=cmd, \"\"q\"\"\"")
        );
    }
}

#[cfg(test)]
mod live_check {
    use super::*;
    use crate::tools::tls_inspector::live::{LiveRequest, inspect};

    /// `cargo test -- --ignored cert_watch_live --nocapture`
    #[test]
    #[ignore = "touches the network"]
    fn cert_watch_live() {
        let (targets, _) = parse_list(
            "www.example.com\nexpired.badssl.com\nwrong.host.badssl.com\nsmtp.gmail.com:587\n",
        )
        .unwrap();
        for t in targets {
            let req = LiveRequest {
                target: t.host.clone(),
                port: Some(t.port),
                connect_ip: String::new(),
                sni: true,
                starttls: t.starttls,
            };
            let o = match inspect(&req) {
                Ok(r) => grade(t, &r, Thresholds::default(), 0),
                Err(e) => failed(t, e, 0),
            };
            eprintln!(
                "{:?} {}:{} {} | {:?}",
                o.status, o.target.host, o.target.port, o.summary, o.error
            );
        }
    }
}
