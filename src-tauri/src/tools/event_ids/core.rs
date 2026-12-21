//! Event ID lookup: one searchable view over Event Log Analyzer's
//! explanations, the extra table in `kb`, and the coded-value tables.

use serde::Serialize;

use super::codes::{self, Code, CodeKind};
use super::kb;
use crate::tools::event_log::explain::{self, Explanation};

/// Keys of Event Log Analyzer's own table (event_log::explain), so they can
/// be listed. A test checks every key resolves.
const ANALYZER: &[(&str, u32)] = &[
    (kb::SEC, 4624),
    (kb::SEC, 4625),
    (kb::SEC, 4634),
    (kb::SEC, 4647),
    (kb::SEC, 4648),
    (kb::SEC, 4672),
    (kb::SEC, 4688),
    (kb::SEC, 4697),
    (kb::SEC, 4698),
    (kb::SEC, 4702),
    (kb::SEC, 4699),
    (kb::SEC, 4700),
    (kb::SEC, 4701),
    (kb::SEC, 4719),
    (kb::SEC, 4720),
    (kb::SEC, 4722),
    (kb::SEC, 4725),
    (kb::SEC, 4723),
    (kb::SEC, 4724),
    (kb::SEC, 4726),
    (kb::SEC, 4728),
    (kb::SEC, 4732),
    (kb::SEC, 4756),
    (kb::SEC, 4738),
    (kb::SEC, 4740),
    (kb::SEC, 4767),
    (kb::SEC, 4768),
    (kb::SEC, 4769),
    (kb::SEC, 4771),
    (kb::SEC, 4776),
    (kb::SEC, 4798),
    (kb::SEC, 4799),
    (kb::SEC, 5140),
    (kb::SEC, 5145),
    (kb::SEC, 1102),
    ("microsoft-windows-eventlog", 1102),
    ("microsoft-windows-eventlog", 104),
    (kb::SCM, 7045),
    (kb::SCM, 7036),
    (kb::SCM, 7034),
    (kb::SCM, 7031),
    (kb::SCM, 7040),
    ("eventlog", 6005),
    ("eventlog", 6006),
    ("eventlog", 6008),
    ("microsoft-windows-kernel-power", 41),
    ("user32", 1074),
    (kb::TASKS, 106),
    (kb::TASKS, 200),
    (kb::TASKS, 201),
    (kb::PS, 4104),
    (kb::PS, 4103),
    (kb::DEFENDER, 1116),
    (kb::DEFENDER, 1117),
    (kb::DEFENDER, 5001),
    (kb::LSM, 21),
    (kb::LSM, 24),
    (kb::LSM, 25),
    (
        "microsoft-windows-terminalservices-remoteconnectionmanager",
        1149,
    ),
    (kb::SYSMON, 1),
    (kb::SYSMON, 3),
    (kb::SYSMON, 5),
    (kb::SYSMON, 6),
    (kb::SYSMON, 7),
    (kb::SYSMON, 8),
    (kb::SYSMON, 10),
    (kb::SYSMON, 11),
    (kb::SYSMON, 12),
    (kb::SYSMON, 13),
    (kb::SYSMON, 14),
    (kb::SYSMON, 15),
    (kb::SYSMON, 17),
    (kb::SYSMON, 18),
    (kb::SYSMON, 22),
    (kb::SYSMON, 23),
    (kb::SYSMON, 26),
    (kb::SYSMON, 25),
];

/// Most events returned for one search.
pub const MAX_EVENTS: usize = 400;

/// One event ID under one provider.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EventInfo {
    /// Provider name as Windows writes it.
    pub provider: &'static str,
    /// Log the event is written to.
    pub channel: &'static str,
    /// Short group for filtering (Security, Sysmon, Defender ...).
    pub group: &'static str,
    pub id: u32,
    pub title: &'static str,
    pub meaning: &'static str,
    pub look_at: &'static [&'static str],
    pub caution: &'static str,
    /// Which coded tables apply to this event's fields.
    pub decodes: Vec<CodeKind>,
}

/// Search results.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Results {
    pub events: Vec<EventInfo>,
    pub codes: Vec<Code>,
    pub truncated: bool,
    /// Total events known, for the empty-search header.
    pub known: usize,
}

/// Display provider, channel and group for a lower-case provider key.
fn provider_info(key: &str) -> (&'static str, &'static str, &'static str) {
    match key {
        kb::SEC => (
            "Microsoft-Windows-Security-Auditing",
            "Security",
            "Security",
        ),
        kb::SYSMON => (
            "Microsoft-Windows-Sysmon",
            "Microsoft-Windows-Sysmon/Operational",
            "Sysmon",
        ),
        kb::DEFENDER => (
            "Microsoft-Windows-Windows Defender",
            "Microsoft-Windows-Windows Defender/Operational",
            "Defender",
        ),
        kb::TASKS => (
            "Microsoft-Windows-TaskScheduler",
            "Microsoft-Windows-TaskScheduler/Operational",
            "Task Scheduler",
        ),
        kb::PS => (
            "Microsoft-Windows-PowerShell",
            "Microsoft-Windows-PowerShell/Operational",
            "PowerShell",
        ),
        kb::WINPS => ("PowerShell", "Windows PowerShell", "PowerShell"),
        kb::SCM => ("Service Control Manager", "System", "System"),
        kb::LSM => (
            "Microsoft-Windows-TerminalServices-LocalSessionManager",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            "Remote Desktop",
        ),
        "microsoft-windows-terminalservices-remoteconnectionmanager" => (
            "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
            "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
            "Remote Desktop",
        ),
        kb::RDPCORE => (
            "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS",
            "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational",
            "Remote Desktop",
        ),
        kb::FIREWALL => (
            "Microsoft-Windows-Windows Firewall With Advanced Security",
            "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
            "Firewall",
        ),
        kb::GP => ("Microsoft-Windows-GroupPolicy", "System", "Group Policy"),
        kb::WMI => (
            "Microsoft-Windows-WMI-Activity",
            "Microsoft-Windows-WMI-Activity/Operational",
            "WMI",
        ),
        kb::APPLOCKER => (
            "Microsoft-Windows-AppLocker",
            "Microsoft-Windows-AppLocker/EXE and DLL, /MSI and Script",
            "AppLocker",
        ),
        "microsoft-windows-eventlog" => (
            "Microsoft-Windows-Eventlog",
            "Security (1102) or System (104)",
            "System",
        ),
        "eventlog" => ("EventLog", "System", "System"),
        "microsoft-windows-kernel-power" => ("Microsoft-Windows-Kernel-Power", "System", "System"),
        "microsoft-windows-kernel-general" => {
            ("Microsoft-Windows-Kernel-General", "System", "System")
        }
        "user32" => ("User32", "System", "System"),
        "microsoft-windows-wer-systemerrorreporting" => (
            "Microsoft-Windows-WER-SystemErrorReporting",
            "System",
            "System",
        ),
        "microsoft-windows-dns-client" => ("Microsoft-Windows-DNS-Client", "System", "System"),
        "netlogon" => ("NETLOGON", "System", "Active Directory"),
        "microsoft-windows-time-service" => ("Microsoft-Windows-Time-Service", "System", "System"),
        "schannel" => ("Schannel", "System", "System"),
        "microsoft-windows-tcpip" => ("Tcpip", "System", "System"),
        "disk" => ("disk", "System", "System"),
        "microsoft-windows-ntfs" => ("Microsoft-Windows-Ntfs", "System", "System"),
        "microsoft-windows-distributedcom" => (
            "DCOM (Microsoft-Windows-DistributedCOM)",
            "System",
            "System",
        ),
        "microsoft-windows-windowsupdateclient" => {
            ("Microsoft-Windows-WindowsUpdateClient", "System", "System")
        }
        "microsoft-windows-security-kerberos" => (
            "Microsoft-Windows-Security-Kerberos",
            "System",
            "Active Directory",
        ),
        "microsoft-windows-activedirectory_domainservice" => (
            "Microsoft-Windows-ActiveDirectory_DomainService",
            "Directory Service",
            "Active Directory",
        ),
        "lsasrv" => ("LsaSrv", "System", "Active Directory"),
        "microsoft-windows-ntlm" => (
            "Microsoft-Windows-NTLM",
            "Microsoft-Windows-NTLM/Operational",
            "Active Directory",
        ),
        "application error" => ("Application Error", "Application", "Application"),
        "application hang" => ("Application Hang", "Application", "Application"),
        ".net runtime" => (".NET Runtime", "Application", "Application"),
        "windows error reporting" => ("Windows Error Reporting", "Application", "Application"),
        "msiinstaller" => ("MsiInstaller", "Application", "Application"),
        "microsoft-windows-user profiles service" => (
            "Microsoft-Windows-User Profiles Service",
            "Application",
            "Application",
        ),
        "vss" => ("VSS", "Application", "Application"),
        "microsoft-windows-bits-client" => (
            "Microsoft-Windows-Bits-Client",
            "Microsoft-Windows-Bits-Client/Operational",
            "System",
        ),
        "microsoft-windows-codeintegrity" => (
            "Microsoft-Windows-CodeIntegrity",
            "Microsoft-Windows-CodeIntegrity/Operational",
            "AppLocker",
        ),
        "microsoft-windows-smbserver" => (
            "Microsoft-Windows-SMBServer",
            "Microsoft-Windows-SMBServer/Audit",
            "System",
        ),
        _ => ("", "", "Other"),
    }
}

/// Coded tables that apply to an event's fields.
fn decodes_for(key: &str, id: u32) -> Vec<CodeKind> {
    match (key, id) {
        (kb::SEC, 4624 | 4634) => vec![CodeKind::LogonType],
        (kb::SEC, 4625) => vec![CodeKind::LogonType, CodeKind::NtStatus],
        (kb::SEC, 4776) => vec![CodeKind::NtStatus],
        (kb::SEC, 4768 | 4769) => vec![CodeKind::Kerberos, CodeKind::Encryption],
        (kb::SEC, 4771) => vec![CodeKind::Kerberos],
        _ => vec![],
    }
}

fn info(key: &'static str, id: u32, e: Explanation) -> EventInfo {
    let (provider, channel, group) = provider_info(key);
    EventInfo {
        provider: if provider.is_empty() { key } else { provider },
        channel,
        group,
        id,
        title: e.title,
        meaning: e.meaning,
        look_at: e.look_at,
        caution: e.caution,
        decodes: decodes_for(key, id),
    }
}

/// Every known event, sorted by group, then provider, then ID.
pub fn catalog() -> Vec<EventInfo> {
    let mut v: Vec<EventInfo> = ANALYZER
        .iter()
        .filter_map(|&(p, id)| explain::analyzer_table(p, id).map(|e| info(p, id, e)))
        .chain(kb::ENTRIES.iter().map(|r| {
            let e = Explanation {
                title: r.2,
                meaning: r.3,
                look_at: r.4,
                caution: r.5,
            };
            info(r.0, r.1, e)
        }))
        .collect();
    v.sort_by(|a, b| {
        group_rank(a.group)
            .cmp(&group_rank(b.group))
            .then(a.provider.cmp(b.provider))
            .then(a.id.cmp(&b.id))
    });
    v
}

/// Groups in display order.
pub const GROUPS: &[&str] = &[
    "Security",
    "Active Directory",
    "System",
    "Application",
    "Sysmon",
    "PowerShell",
    "Defender",
    "Remote Desktop",
    "Task Scheduler",
    "Firewall",
    "Group Policy",
    "WMI",
    "AppLocker",
    "Other",
];

fn group_rank(g: &str) -> usize {
    GROUPS.iter().position(|x| *x == g).unwrap_or(GROUPS.len())
}

fn is_hex_code(t: &str) -> bool {
    let d = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"));
    match d {
        Some(d) => !d.is_empty() && d.len() <= 8 && d.chars().all(|c| c.is_ascii_hexdigit()),
        // Bare 8-digit NTSTATUS such as c000006a.
        None => {
            t.len() == 8
                && t.chars().all(|c| c.is_ascii_hexdigit())
                && !t.chars().all(|c| c.is_ascii_digit())
        }
    }
}

fn haystack(e: &EventInfo) -> String {
    format!(
        "{} {} {} {} {} {} {}",
        e.group,
        e.provider,
        e.channel,
        e.title,
        e.meaning,
        e.look_at.join(" "),
        e.caution
    )
    .to_lowercase()
}

/// Search by event ID, hex code, provider or words. `group` limits events
/// to one group; empty means all.
pub fn search(query: &str, group: &str) -> Results {
    let all = catalog();
    let known = all.len();
    let q: String = query.chars().take(200).collect();
    let tokens: Vec<String> = q
        .split_whitespace()
        .map(|t| {
            t.trim_matches(|c: char| c == ',' || c == ';')
                .to_lowercase()
        })
        .filter(|t| !t.is_empty())
        .collect();

    let mut ids = Vec::new();
    let mut words = Vec::new();
    let mut codes_out: Vec<Code> = Vec::new();
    for t in &tokens {
        if is_hex_code(t) {
            for k in [CodeKind::NtStatus, CodeKind::Kerberos, CodeKind::Encryption] {
                if let Some(c) = codes::find(k, t) {
                    codes_out.push(c);
                }
            }
        } else if let Ok(n) = t.parse::<u32>() {
            ids.push(n);
        } else {
            words.push(t.clone());
        }
    }
    let only_codes = !tokens.is_empty() && ids.is_empty() && words.is_empty();
    // A number alone may be a logon type; words like "logon type 10" too.
    let logon_words = words
        .iter()
        .all(|w| matches!(w.as_str(), "logon" | "logontype" | "type"));
    if !ids.is_empty() && logon_words {
        for n in &ids {
            if let Some(c) = codes::find(CodeKind::LogonType, &n.to_string()) {
                codes_out.push(c);
            }
        }
    }
    let logon_only = !words.is_empty() && logon_words;
    if !words.is_empty() && !logon_only {
        let all_codes = codes::all();
        codes_out.extend(all_codes.into_iter().filter(|c| {
            let h = format!("{} {} {}", c.kind_label, c.name, c.meaning).to_lowercase();
            words.iter().all(|w| h.contains(w.as_str()))
        }));
    }
    codes_out.dedup_by(|a, b| a.kind == b.kind && a.code == b.code);

    let mut events: Vec<EventInfo> = if only_codes {
        Vec::new()
    } else {
        all.into_iter()
            .filter(|e| group.is_empty() || e.group == group)
            .filter(|e| ids.is_empty() || ids.contains(&e.id))
            .filter(|e| {
                if words.is_empty() || logon_only {
                    return true;
                }
                let h = haystack(e);
                words.iter().all(|w| h.contains(w.as_str()))
            })
            .collect()
    };
    let truncated = events.len() > MAX_EVENTS;
    events.truncate(MAX_EVENTS);
    Results {
        events,
        codes: codes_out,
        truncated,
        known,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_complete_and_unique() {
        for &(p, id) in ANALYZER {
            assert!(
                explain::analyzer_table(p, id).is_some(),
                "{p} {id} missing from the analyzer table"
            );
        }
        for r in kb::ENTRIES {
            assert!(
                explain::analyzer_table(r.0, r.1).is_none(),
                "{} {} is in both tables",
                r.0,
                r.1
            );
            assert_eq!(r.0, r.0.to_ascii_lowercase());
            assert!(
                !provider_info(r.0).0.is_empty(),
                "no provider name for {}",
                r.0
            );
        }
        let all = catalog();
        let mut keys: Vec<_> = all.iter().map(|e| (e.provider, e.id)).collect();
        keys.sort_unstable();
        let n = keys.len();
        keys.dedup();
        assert_eq!(keys.len(), n, "duplicate provider and ID");
        assert!(all.len() > 250);
        assert!(all.iter().all(|e| !e.title.contains('\u{2014}')
            && !e.meaning.contains('\u{2014}')
            && !e.caution.contains('\u{2014}')));
    }

    #[test]
    fn searches() {
        let r = search("4625", "");
        assert_eq!(r.events.len(), 1);
        assert_eq!(
            r.events[0].decodes,
            vec![CodeKind::LogonType, CodeKind::NtStatus]
        );
        // Same ID under several providers.
        let r = search("1", "");
        assert!(r.events.iter().any(|e| e.group == "Sysmon"));
        assert!(
            r.events
                .iter()
                .any(|e| e.provider == "Microsoft-Windows-Kernel-General")
        );
        assert!(
            search("sysmon 1", "")
                .events
                .iter()
                .all(|e| e.group == "Sysmon")
        );
        assert_eq!(search("1", "Sysmon").events.len(), 1);
        // Codes.
        let r = search("0xC000006A", "");
        assert!(r.events.is_empty());
        assert_eq!(r.codes[0].name, "STATUS_WRONG_PASSWORD");
        assert_eq!(
            search("c0000234", "").codes[0].name,
            "STATUS_ACCOUNT_LOCKED_OUT"
        );
        let r = search("0x18", "");
        assert!(
            r.codes
                .iter()
                .any(|c| c.kind == CodeKind::Kerberos && c.name == "KDC_ERR_PREAUTH_FAILED")
        );
        assert!(r.codes.iter().any(|c| c.kind == CodeKind::Encryption));
        let r = search("logon type 10", "");
        assert_eq!(r.codes.len(), 1);
        assert_eq!(r.codes[0].kind, CodeKind::LogonType);
        // Words.
        assert!(search("dcsync", "").events.iter().any(|e| e.id == 4662));
        assert!(
            search("locked", "")
                .codes
                .iter()
                .any(|c| c.code == "0xc0000234")
        );
        assert!(
            search("kerberoasting", "")
                .events
                .iter()
                .any(|e| e.id == 4769)
        );
        assert_eq!(
            search("", "").events.len(),
            search("", "").known.min(MAX_EVENTS)
        );
        assert!(
            search("Defender", "")
                .events
                .iter()
                .all(|e| e.group == "Defender" || haystack(e).contains("defender"))
        );
    }
}
