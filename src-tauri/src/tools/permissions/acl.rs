//! POSIX ACLs as `getfacl` prints them: effective rights after the mask,
//! problems, and the `setfacl` commands that recreate them.

use serde::Serialize;

use super::mode::{Command, shell_quote};

/// Most ACL lines read.
pub const MAX_LINES: usize = 2000;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub default: bool,
    /// user, group, mask or other.
    pub tag: String,
    /// User or group name; empty for the owner, owning group, mask and other.
    pub qualifier: String,
    /// "rwx", "r-x" ...
    pub perms: String,
    /// After the mask, for entries the mask limits.
    pub effective: String,
    /// The mask removes something from this entry.
    pub masked: bool,
    pub meaning: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Acl {
    pub file: String,
    pub owner: String,
    pub group: String,
    pub flags: String,
    pub entries: Vec<Entry>,
    /// Mode bits `ls -l` shows for this ACL (group bits are the mask).
    pub ls_mode: String,
    pub warnings: Vec<String>,
    pub commands: Vec<Command>,
}

fn perm_bits(p: &str) -> Option<u8> {
    let p = p.trim();
    if p.len() == 3 {
        let c: Vec<char> = p.chars().collect();
        let ok = matches!(c[0], 'r' | '-')
            && matches!(c[1], 'w' | '-')
            && matches!(c[2], 'x' | 'X' | '-');
        if ok {
            return Some(
                ((c[0] == 'r') as u8 * 4) | ((c[1] == 'w') as u8 * 2) | (c[2] != '-') as u8,
            );
        }
    }
    // setfacl also takes "rx", "rw", "7".
    if let Ok(n) = p.parse::<u8>()
        && n <= 7
    {
        return Some(n);
    }
    if !p.is_empty() && p.chars().all(|c| "rwxX".contains(c)) {
        return Some(p.chars().fold(0, |a, c| {
            a | match c {
                'r' => 4,
                'w' => 2,
                _ => 1,
            }
        }));
    }
    None
}

fn perm_text(b: u8) -> String {
    format!(
        "{}{}{}",
        if b & 4 != 0 { 'r' } else { '-' },
        if b & 2 != 0 { 'w' } else { '-' },
        if b & 1 != 0 { 'x' } else { '-' }
    )
}

/// Permissions as setfacl takes them: "rx", or "-" for none.
fn spec_perm(p: &str) -> String {
    let s = p.replace('-', "");
    if s.is_empty() { "-".into() } else { s }
}

fn short_tag(tag: &str) -> &str {
    match tag {
        "user" => "u",
        "group" => "g",
        "mask" => "m",
        _ => "o",
    }
}

/// Parse `getfacl` output (one file).
pub fn parse(text: &str, is_dir: bool) -> Result<Acl, String> {
    let mut acl = Acl {
        file: String::new(),
        owner: String::new(),
        group: String::new(),
        flags: String::new(),
        entries: Vec::new(),
        ls_mode: String::new(),
        warnings: Vec::new(),
        commands: Vec::new(),
    };
    let mut raw: Vec<(bool, String, String, u8)> = Vec::new();
    for (n, line) in text.lines().take(MAX_LINES).enumerate() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if let Some(c) = l.strip_prefix('#') {
            let c = c.trim();
            if let Some(v) = c.strip_prefix("file:") {
                if !acl.file.is_empty() && !raw.is_empty() {
                    acl.warnings
                        .push("More than one file in the paste; only the first is shown.".into());
                    break;
                }
                acl.file = v.trim().to_string();
            } else if let Some(v) = c.strip_prefix("owner:") {
                acl.owner = v.trim().to_string();
            } else if let Some(v) = c.strip_prefix("group:") {
                acl.group = v.trim().to_string();
            } else if let Some(v) = c.strip_prefix("flags:") {
                acl.flags = v.trim().to_string();
            }
            continue;
        }
        // Drop the trailing "#effective:r-x" getfacl adds.
        let l = l.split('#').next().unwrap_or("").trim();
        let (default, body) = match l.strip_prefix("default:").or_else(|| l.strip_prefix("d:")) {
            Some(b) => (true, b),
            None => (false, l),
        };
        let parts: Vec<&str> = body.splitn(3, ':').collect();
        if parts.len() != 3 {
            return Err(format!("Line {}: \"{l}\" is not tag:name:perms", n + 1));
        }
        let tag = match parts[0] {
            "user" | "u" => "user",
            "group" | "g" => "group",
            "mask" | "m" => "mask",
            "other" | "o" => "other",
            t => {
                return Err(format!(
                    "Line {}: \"{t}\" is not user, group, mask or other",
                    n + 1
                ));
            }
        };
        let bits = perm_bits(parts[2]).ok_or_else(|| {
            format!(
                "Line {}: \"{}\" is not a permission (rwx, r-x, 5)",
                n + 1,
                parts[2]
            )
        })?;
        if (tag == "mask" || tag == "other") && !parts[1].is_empty() {
            return Err(format!("Line {}: {tag} entries take no name", n + 1));
        }
        raw.push((default, tag.to_string(), parts[1].to_string(), bits));
    }
    if raw.is_empty() {
        return Err("No ACL entries. Paste the output of getfacl <path>.".into());
    }
    for scope in [false, true] {
        let entries: Vec<&(bool, String, String, u8)> =
            raw.iter().filter(|e| e.0 == scope).collect();
        if entries.is_empty() {
            continue;
        }
        let mask = entries.iter().find(|e| e.1 == "mask").map(|e| e.3);
        let named = entries
            .iter()
            .any(|e| (e.1 == "user" || e.1 == "group") && !e.2.is_empty());
        let label = if scope { "Default ACL" } else { "ACL" };
        for need in ["user", "group", "other"] {
            if !entries.iter().any(|e| e.1 == need && e.2.is_empty()) {
                acl.warnings.push(format!(
                    "{label}: the {need}:: entry is missing; setfacl rejects an ACL without it."
                ));
            }
        }
        if named && mask.is_none() {
            acl.warnings.push(format!(
                "{label}: named entries need a mask:: entry (setfacl adds one unless -n is used)."
            ));
        }
        if scope && !is_dir {
            acl.warnings
                .push("Default entries only apply to directories.".into());
        }
        for e in &entries {
            let limited = e.1 == "group" || (e.1 == "user" && !e.2.is_empty());
            let eff = match (limited, mask) {
                (true, Some(m)) => e.3 & m,
                _ => e.3,
            };
            let who = match (e.1.as_str(), e.2.is_empty()) {
                ("user", true) => format!(
                    "The owner{}",
                    if acl.owner.is_empty() || scope {
                        String::new()
                    } else {
                        format!(" ({})", acl.owner)
                    }
                ),
                ("user", false) => format!("User {}", e.2),
                ("group", true) => format!(
                    "The owning group{}",
                    if acl.group.is_empty() || scope {
                        String::new()
                    } else {
                        format!(" ({})", acl.group)
                    }
                ),
                ("group", false) => format!("Group {}", e.2),
                ("mask", _) => "Mask".to_string(),
                _ => "Everyone else".to_string(),
            };
            let meaning = if e.1 == "mask" {
                "Upper limit for named users, named groups and the owning group.".to_string()
            } else {
                let bits = eff;
                let verbs: Vec<&str> = if is_dir {
                    [(4, "list"), (2, "create and delete"), (1, "enter")]
                        .iter()
                        .filter(|(b, _)| bits & b != 0)
                        .map(|(_, v)| *v)
                        .collect()
                } else {
                    [(4, "read"), (2, "write"), (1, "run")]
                        .iter()
                        .filter(|(b, _)| bits & b != 0)
                        .map(|(_, v)| *v)
                        .collect()
                };
                let can = if verbs.is_empty() {
                    "no access".to_string()
                } else {
                    verbs.join(", ")
                };
                let pre = if scope {
                    "New entries will give ".to_string() + &who.to_lowercase()
                } else {
                    who
                };
                format!("{pre}: {can}.")
            };
            if limited && eff != e.3 {
                acl.warnings.push(format!(
                    "{label}: {}{} is set to {} but the mask {} cuts it to {}.",
                    e.1,
                    if e.2.is_empty() {
                        String::new()
                    } else {
                        format!(":{}", e.2)
                    },
                    perm_text(e.3),
                    perm_text(mask.unwrap_or(7)),
                    perm_text(eff)
                ));
            }
            if e.1 == "other" && e.3 & 2 != 0 {
                acl.warnings
                    .push(format!("{label}: everyone else can write."));
            }
            acl.entries.push(Entry {
                default: scope,
                tag: e.1.clone(),
                qualifier: e.2.clone(),
                perms: perm_text(e.3),
                effective: perm_text(eff),
                masked: limited && eff != e.3,
                meaning,
            });
        }
        if !scope {
            let bits = |t: &str| {
                entries
                    .iter()
                    .find(|e| e.1 == t && e.2.is_empty())
                    .map(|e| e.3)
                    .unwrap_or(0)
            };
            let g = mask.unwrap_or_else(|| bits("group"));
            acl.ls_mode = format!(
                "{}{}{}{}{}",
                if is_dir { 'd' } else { '-' },
                perm_text(bits("user")),
                perm_text(g),
                perm_text(bits("other")),
                if named || mask.is_some() { "+" } else { "" }
            );
        }
    }
    // setfacl commands.
    let path = if acl.file.is_empty() {
        "path".to_string()
    } else {
        shell_quote(&acl.file)
    };
    let spec = |scope: bool| -> String {
        acl.entries
            .iter()
            .filter(|e| e.default == scope)
            .map(|e| {
                format!(
                    "{}:{}:{}",
                    short_tag(&e.tag),
                    e.qualifier,
                    spec_perm(&e.perms)
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let access = spec(false);
    if !access.is_empty() {
        acl.commands.push(Command {
            label: "Set exactly this ACL".into(),
            text: format!("setfacl --set {access} {path}"),
        });
    }
    let named: Vec<String> = acl
        .entries
        .iter()
        .filter(|e| !e.default && !e.qualifier.is_empty())
        .map(|e| {
            format!(
                "{}:{}:{}",
                short_tag(&e.tag),
                e.qualifier,
                spec_perm(&e.perms)
            )
        })
        .collect();
    if !named.is_empty() {
        acl.commands.push(Command {
            label: "Add only the named entries".into(),
            text: format!("setfacl -m {} {path}", named.join(",")),
        });
    }
    let def = spec(true);
    if !def.is_empty() {
        acl.commands.push(Command {
            label: "Default ACL (new entries inherit it)".into(),
            text: format!("setfacl -d --set {def} {path}"),
        });
    }
    acl.commands.push(Command {
        label: "Copy to another file".into(),
        text: format!("getfacl {path} | setfacl --set-file=- other-path"),
    });
    acl.commands.push(Command {
        label: "Back up a tree".into(),
        text: format!(
            "getfacl -R {path} > acl-backup.txt   # restore: setfacl --restore=acl-backup.txt"
        ),
    });
    acl.commands.push(Command {
        label: "Remove all ACL entries".into(),
        text: format!("setfacl -b {path}"),
    });
    Ok(acl)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# file: srv/projects\n# owner: alice\n# group: devs\n# flags: -s-\nuser::rwx\nuser:bob:rwx\t\t#effective:r-x\ngroup::r-x\ngroup:qa:r-x\nmask::r-x\nother::---\ndefault:user::rwx\ndefault:group::r-x\ndefault:group:qa:r-x\ndefault:mask::r-x\ndefault:other::---\n";

    #[test]
    fn parses_getfacl() {
        let a = parse(SAMPLE, true).unwrap();
        assert_eq!(
            (
                a.file.as_str(),
                a.owner.as_str(),
                a.group.as_str(),
                a.flags.as_str()
            ),
            ("srv/projects", "alice", "devs", "-s-")
        );
        assert_eq!(a.entries.len(), 11);
        let bob = &a.entries[1];
        assert_eq!(
            (bob.perms.as_str(), bob.effective.as_str(), bob.masked),
            ("rwx", "r-x", true)
        );
        assert!(
            a.warnings
                .iter()
                .any(|w| w.contains("user:bob is set to rwx but the mask r-x cuts it to r-x"))
        );
        assert_eq!(a.ls_mode, "drwxr-x---+");
        assert_eq!(
            a.commands[0].text,
            "setfacl --set u::rwx,u:bob:rwx,g::rx,g:qa:rx,m::rx,o::- srv/projects"
        );
        assert_eq!(
            a.commands[1].text,
            "setfacl -m u:bob:rwx,g:qa:rx srv/projects"
        );
        assert!(
            a.commands[2]
                .text
                .starts_with("setfacl -d --set u::rwx,g::rx,g:qa:rx,m::rx,o::-")
        );
        assert!(
            a.entries[0]
                .meaning
                .starts_with("The owner (alice): list, create and delete, enter")
        );
    }

    #[test]
    fn problems() {
        let a = parse("user::rw-\nuser:eve:rw-\ngroup::r--\nother::rw-\n", false).unwrap();
        assert!(a.warnings.iter().any(|w| w.contains("mask:: entry")));
        assert!(
            a.warnings
                .iter()
                .any(|w| w.contains("everyone else can write"))
        );
        assert!(
            parse("user::rwz\n", false)
                .unwrap_err()
                .contains("not a permission")
        );
        assert!(
            parse("bogus::rwx\n", false)
                .unwrap_err()
                .contains("not user")
        );
        assert!(
            parse("# file: x\n", false)
                .unwrap_err()
                .contains("No ACL entries")
        );
        let a = parse("user::rwx\nother::r-x\n", false).unwrap();
        assert!(
            a.warnings
                .iter()
                .any(|w| w.contains("group:: entry is missing"))
        );
        let d = parse("default:user::rwx\ndefault:group::r-x\ndefault:other::---\nuser::rwx\ngroup::r-x\nother::---\n", false).unwrap();
        assert!(
            d.warnings
                .iter()
                .any(|w| w.contains("only apply to directories"))
        );
    }
}
