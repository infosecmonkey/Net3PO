//! Windows `icacls <path>` output in plain English: who gets what, where
//! it applies, what is inherited, and risky grants.

use serde::Serialize;

use super::mode::Command;

pub const MAX_LINES: usize = 5000;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Ace {
    pub path: String,
    pub principal: String,
    /// Friendly name when the principal is a well-known SID.
    pub principal_name: String,
    pub deny: bool,
    pub inherited: bool,
    /// Raw flags and rights, "(OI)(CI)(M)".
    pub raw: String,
    pub rights: String,
    pub applies_to: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Explained {
    pub aces: Vec<Ace>,
    pub paths: usize,
    pub warnings: Vec<String>,
    pub commands: Vec<Command>,
}

const WELL_KNOWN: &[(&str, &str)] = &[
    ("S-1-1-0", "Everyone"),
    ("S-1-3-0", "CREATOR OWNER"),
    ("S-1-3-1", "CREATOR GROUP"),
    ("S-1-5-7", "ANONYMOUS LOGON"),
    ("S-1-5-11", "Authenticated Users"),
    ("S-1-5-18", "SYSTEM"),
    ("S-1-5-19", "LOCAL SERVICE"),
    ("S-1-5-20", "NETWORK SERVICE"),
    ("S-1-5-32-544", "Administrators"),
    ("S-1-5-32-545", "Users"),
    ("S-1-5-32-546", "Guests"),
    ("S-1-5-32-547", "Power Users"),
    ("S-1-5-32-551", "Backup Operators"),
    ("S-1-15-2-1", "ALL APPLICATION PACKAGES"),
];

const SIMPLE: &[(&str, &str)] = &[
    ("F", "Full control"),
    ("M", "Modify"),
    ("RX", "Read and execute"),
    ("R", "Read"),
    ("W", "Write"),
    ("D", "Delete"),
    ("N", "No access"),
];

const SPECIFIC: &[(&str, &str)] = &[
    ("DE", "delete"),
    ("RC", "read permissions"),
    ("WDAC", "change permissions"),
    ("WO", "take ownership"),
    ("S", "synchronize"),
    ("AS", "access system security"),
    ("MA", "maximum allowed"),
    ("GR", "generic read"),
    ("GW", "generic write"),
    ("GE", "generic execute"),
    ("GA", "generic all"),
    ("RD", "read data / list folder"),
    ("WD", "write data / create files"),
    ("AD", "append data / create folders"),
    ("REA", "read extended attributes"),
    ("WEA", "write extended attributes"),
    ("X", "execute / traverse"),
    ("DC", "delete children"),
    ("RA", "read attributes"),
    ("WA", "write attributes"),
];

fn broad(principal: &str) -> bool {
    let p = principal.to_ascii_lowercase();
    [
        "everyone",
        "authenticated users",
        "\\users",
        "domain users",
        "anonymous logon",
        "guests",
    ]
    .iter()
    .any(|b| p == *b || p.ends_with(b) || p == b.trim_start_matches('\\'))
}

/// Split "principal:(flags)(rights)" into the two parts.
fn split_ace(s: &str) -> Option<(&str, &str)> {
    let i = s.find(":(")?;
    Some((s[..i].trim(), s[i + 1..].trim()))
}

fn explain_ace(path: &str, principal: &str, raw: &str) -> Ace {
    let groups: Vec<String> = raw
        .split(')')
        .map(|g| g.trim_start_matches('(').trim().to_string())
        .filter(|g| !g.is_empty())
        .collect();
    let mut deny = false;
    let mut inherited = false;
    let (mut oi, mut ci, mut io, mut np) = (false, false, false, false);
    let mut rights: Vec<String> = Vec::new();
    let mut warnings = Vec::new();
    for g in &groups {
        match g.as_str() {
            "OI" => oi = true,
            "CI" => ci = true,
            "IO" => io = true,
            "NP" => np = true,
            "I" => inherited = true,
            "DENY" => deny = true,
            other => {
                if let Some((_, name)) = SIMPLE.iter().find(|(k, _)| *k == other) {
                    rights.push(name.to_string());
                } else {
                    let parts: Vec<String> = other
                        .split(',')
                        .map(|p| {
                            SPECIFIC
                                .iter()
                                .find(|(k, _)| *k == p.trim())
                                .map(|(_, n)| n.to_string())
                                .unwrap_or_else(|| format!("{} (unknown)", p.trim()))
                        })
                        .collect();
                    rights.push(parts.join(", "));
                }
            }
        }
    }
    let applies = match (oi, ci, io) {
        (false, false, _) => "This object only",
        (true, true, false) => "This folder, subfolders and files",
        (false, true, false) => "This folder and subfolders",
        (true, false, false) => "This folder and files",
        (true, true, true) => "Subfolders and files only",
        (false, true, true) => "Subfolders only",
        (true, false, true) => "Files only",
    };
    let applies_to = if np {
        format!("{applies} (one level down only)")
    } else {
        applies.to_string()
    };
    let sid = principal.trim_start_matches('*');
    let principal_name = WELL_KNOWN
        .iter()
        .find(|(s, _)| *s == sid)
        .map(|(_, n)| n.to_string())
        .unwrap_or_default();
    let shown = if principal_name.is_empty() {
        principal.to_string()
    } else {
        principal_name.clone()
    };
    let rights_txt = rights.join("; ");
    let strong = groups.iter().any(|g| matches!(g.as_str(), "F" | "M" | "W"))
        || groups.iter().any(|g| {
            g.contains("WDAC") || g.contains("WO") || g.contains("GA") || g.contains("WD")
        });
    if !deny && strong && broad(&shown) {
        warnings.push(format!("{shown} can change or take over this object."));
    }
    if sid.starts_with("S-1-5-21-") && principal_name.is_empty() {
        warnings.push("A SID with no name: usually a deleted account or a domain the computer cannot reach. Remove it if the account is gone.".into());
    }
    if !deny
        && groups.iter().any(|g| g == "F")
        && !inherited
        && !matches!(
            shown.as_str(),
            "SYSTEM" | "Administrators" | "CREATOR OWNER"
        )
        && !shown.ends_with("\\Administrators")
        && !shown.ends_with("\\SYSTEM")
    {
        warnings.push(format!("Explicit Full control for {shown}: includes changing permissions and taking ownership. Modify is usually enough."));
    }
    if deny {
        warnings.push("Deny entries win over allow entries at the same level; an inherited allow does not override an explicit deny.".into());
    }
    Ace {
        path: path.to_string(),
        principal: principal.to_string(),
        principal_name,
        deny,
        inherited,
        raw: raw.to_string(),
        rights: if rights_txt.is_empty() {
            "(no rights listed)".into()
        } else {
            rights_txt
        },
        applies_to,
        warnings,
    }
}

/// Explain the output of `icacls <path>` (one or more paths).
pub fn explain(text: &str) -> Result<Explained, String> {
    let mut aces: Vec<Ace> = Vec::new();
    let mut path = String::new();
    let mut paths = 0;
    let lines: Vec<&str> = text.lines().take(MAX_LINES).collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim_end();
        i += 1;
        let t = line.trim();
        if t.is_empty()
            || t.starts_with("Successfully processed")
            || t.starts_with("Failed processing")
        {
            continue;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if indented && !path.is_empty() {
            if let Some((p, r)) = split_ace(t) {
                aces.push(explain_ace(&path, p, r));
            }
            continue;
        }
        // A path line: "<path> <principal>:(...)". The next indented line shows
        // where the principal column starts.
        let Some(colon) = t.find(":(") else { continue };
        let next_indent = lines
            .get(i)
            .filter(|l| l.starts_with(' '))
            .map(|l| l.len() - l.trim_start().len());
        let start = match next_indent {
            Some(n) if n > 0 && n < colon && line.is_char_boundary(n) => n,
            _ => {
                // One ACE only: the principal is the last word, or a known two-word name.
                let head = &t[..colon];
                let known = [
                    "NT AUTHORITY\\",
                    "BUILTIN\\",
                    "NT SERVICE\\",
                    "CREATOR OWNER",
                    "CREATOR GROUP",
                    "APPLICATION PACKAGE AUTHORITY\\",
                    "Authenticated Users",
                ];
                known
                    .iter()
                    .filter_map(|k| head.rfind(k))
                    .min()
                    .unwrap_or_else(|| head.rfind(' ').map(|p| p + 1).unwrap_or(0))
            }
        };
        // Tolerate a column that is off by a character or two: snap to a word start.
        let mut start = start;
        if start > 0 && start < t.len() && t.as_bytes()[start - 1] != b' ' {
            start = t[..start].rfind(' ').map(|p| p + 1).unwrap_or(0);
        }
        while start < colon && t.as_bytes()[start] == b' ' {
            start += 1;
        }
        if start == 0 {
            return Err(format!(
                "Cannot tell the path from the principal in \"{t}\". Paste the whole icacls output."
            ));
        }
        path = t[..start].trim().to_string();
        paths += 1;
        if let Some((p, r)) = split_ace(&t[start..]) {
            aces.push(explain_ace(&path, p, r));
        }
    }
    if aces.is_empty() {
        return Err("No permission entries. Paste the output of icacls <path>.".into());
    }
    let mut warnings = Vec::new();
    if aces.iter().all(|a| !a.inherited) {
        warnings.push("No inherited entries: inheritance is turned off here (icacls /inheritance:d or :r was used).".into());
    }
    let first = aces[0].path.clone();
    let q = format!("\"{first}\"");
    let mut commands = vec![Command {
        label: "Back up these permissions".into(),
        text: format!(
            "icacls {q} /save acl-backup.txt /t   # restore: icacls \"{}\" /restore acl-backup.txt",
            parent(&first)
        ),
    }];
    let explicit: Vec<&Ace> = aces
        .iter()
        .filter(|a| a.path == first && !a.inherited)
        .collect();
    if !explicit.is_empty() {
        let grants: Vec<String> = explicit
            .iter()
            .map(|a| {
                let flags = a.raw.replace("(I)", "");
                let sw = if a.deny { "/deny" } else { "/grant" };
                let flags = flags.replace("(DENY)", "");
                format!("{sw} \"{}:{}\"", a.principal, flags)
            })
            .collect();
        commands.push(Command {
            label: "Recreate the explicit entries on another path".into(),
            text: format!("icacls \"other-path\" {}", grants.join(" ")),
        });
    }
    commands.push(Command {
        label: "Reset to inherited permissions".into(),
        text: format!("icacls {q} /reset /t /c"),
    });
    Ok(Explained {
        aces,
        paths,
        warnings,
        commands,
    })
}

fn parent(p: &str) -> String {
    match p.trim_end_matches('\\').rfind('\\') {
        Some(i) if i > 2 => p[..i].to_string(),
        Some(i) => p[..=i].to_string(),
        None => p.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "C:\\Shares\\Finance Data BUILTIN\\Administrators:(OI)(CI)(F)\n                        NT AUTHORITY\\SYSTEM:(OI)(CI)(F)\n                        EXAMPLE\\Finance:(OI)(CI)(M)\n                        Everyone:(OI)(CI)(M)\n                        EXAMPLE\\Temp:(DENY)(W)\n                        *S-1-5-21-1111111111-2222222222-3333333333-1105:(OI)(CI)(RX)\n                        BUILTIN\\Users:(I)(CI)(AD)\n                        CREATOR OWNER:(I)(OI)(CI)(IO)(F)\n\nSuccessfully processed 1 files; Failed processing 0 files\n";

    #[test]
    fn explains_icacls() {
        let e = explain(SAMPLE).unwrap();
        assert_eq!(e.paths, 1);
        assert_eq!(e.aces.len(), 8);
        assert_eq!(e.aces[0].path, "C:\\Shares\\Finance Data");
        assert_eq!(e.aces[0].principal, "BUILTIN\\Administrators");
        assert_eq!(e.aces[0].rights, "Full control");
        assert_eq!(e.aces[0].applies_to, "This folder, subfolders and files");
        assert!(
            e.aces[3]
                .warnings
                .iter()
                .any(|w| w.contains("Everyone can change"))
        );
        assert!(
            e.aces[4].deny
                && e.aces[4].rights == "Write"
                && e.aces[4].applies_to == "This object only"
        );
        assert!(
            e.aces[5]
                .warnings
                .iter()
                .any(|w| w.contains("deleted account"))
        );
        assert_eq!(e.aces[6].rights, "append data / create folders");
        assert_eq!(e.aces[6].applies_to, "This folder and subfolders");
        assert!(e.aces[6].inherited);
        assert_eq!(e.aces[7].applies_to, "Subfolders and files only");
        assert!(e.aces[7].warnings.is_empty());
        let recreate = &e.commands[1].text;
        assert!(recreate.contains("/grant \"EXAMPLE\\Finance:(OI)(CI)(M)\""));
        assert!(recreate.contains("/deny \"EXAMPLE\\Temp:(W)\""));
        assert!(!recreate.contains("Users"));
    }

    #[test]
    fn single_ace_and_sids() {
        let e = explain("D:\\Logs\\app.log NT AUTHORITY\\SYSTEM:(I)(F)\n").unwrap();
        assert_eq!(e.aces[0].path, "D:\\Logs\\app.log");
        assert_eq!(e.aces[0].principal, "NT AUTHORITY\\SYSTEM");
        let e = explain("C:\\x *S-1-1-0:(RX)\n").unwrap();
        assert_eq!(e.aces[0].principal_name, "Everyone");
        assert!(e.warnings[0].contains("inheritance"));
        assert!(explain("nothing here\n").is_err());
        let s = explain("C:\\x Everyone:(OI)(CI)(RD,WD,X)\n").unwrap();
        assert_eq!(
            s.aces[0].rights,
            "read data / list folder, write data / create files, execute / traverse"
        );
        assert!(s.aces[0].warnings[0].contains("Everyone"));
    }
}
