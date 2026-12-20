//! Unix permission modes: octal, `ls -l` strings and chmod symbolic
//! operations, umask results, and what a mode means in practice.

use serde::Serialize;

pub const SETUID: u32 = 0o4000;
pub const SETGID: u32 = 0o2000;
pub const STICKY: u32 = 0o1000;
/// Longest mode or operation string accepted.
pub const MAX_INPUT: usize = 200;

/// Read, write, execute for one class.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Class {
    pub who: String,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub octal: u32,
}

/// A ready-to-copy command.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Command {
    pub label: String,
    pub text: String,
}

/// Everything about one mode.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModeInfo {
    pub mode: u32,
    /// Four digits, "0755".
    pub octal: String,
    /// Nine characters, "rwxr-xr-x".
    pub symbolic: String,
    /// As `ls -l` shows it, "drwxr-xr-x".
    pub ls: String,
    /// chmod symbolic form that sets exactly this mode, "u=rwx,g=rx,o=rx".
    pub chmod_symbolic: String,
    pub classes: Vec<Class>,
    pub setuid: bool,
    pub setgid: bool,
    pub sticky: bool,
    /// What the mode means, one point per line.
    pub meaning: Vec<String>,
    pub warnings: Vec<String>,
    pub commands: Vec<Command>,
}

fn rwx(bits: u32) -> [bool; 3] {
    [bits & 4 != 0, bits & 2 != 0, bits & 1 != 0]
}

/// Nine-character form with s/S/t/T for the special bits.
pub fn symbolic(mode: u32) -> String {
    let mut out = String::with_capacity(9);
    for (i, shift) in [6u32, 3, 0].iter().enumerate() {
        let [r, w, x] = rwx((mode >> shift) & 7);
        out.push(if r { 'r' } else { '-' });
        out.push(if w { 'w' } else { '-' });
        let special = match i {
            0 => mode & SETUID != 0,
            1 => mode & SETGID != 0,
            _ => mode & STICKY != 0,
        };
        let (on, off) = if i == 2 { ('t', 'T') } else { ('s', 'S') };
        out.push(match (special, x) {
            (true, true) => on,
            (true, false) => off,
            (false, true) => 'x',
            (false, false) => '-',
        });
    }
    out
}

fn class_letters(bits: u32) -> String {
    let [r, w, x] = rwx(bits);
    let mut s = String::new();
    if r {
        s.push('r');
    }
    if w {
        s.push('w');
    }
    if x {
        s.push('x');
    }
    s
}

/// chmod clauses that set exactly `mode`: "u=rwx,g=rx,o=rx".
pub fn chmod_symbolic(mode: u32) -> String {
    let mut u = class_letters((mode >> 6) & 7);
    let mut g = class_letters((mode >> 3) & 7);
    let mut o = class_letters(mode & 7);
    if mode & SETUID != 0 {
        u.push('s');
    }
    if mode & SETGID != 0 {
        g.push('s');
    }
    if mode & STICKY != 0 {
        o.push('t');
    }
    format!("u={u},g={g},o={o}")
}

fn parse_ls(s: &str) -> Option<(u32, Option<char>)> {
    let chars: Vec<char> = s.chars().collect();
    let (kind, body) = match chars.len() {
        9 => (None, &chars[..]),
        10 if "-dlcbps".contains(chars[0]) => (Some(chars[0]), &chars[1..]),
        10 | 11 if "+.@".contains(chars[chars.len() - 1]) && chars.len() > 9 => {
            let core = &chars[..chars.len() - 1];
            if core.len() == 10 && "-dlcbps".contains(core[0]) {
                (Some(core[0]), &core[1..])
            } else if core.len() == 9 {
                (None, core)
            } else {
                return None;
            }
        }
        _ => return None,
    };
    let mut mode = 0u32;
    for (i, c) in body.iter().enumerate() {
        let shift = 8 - i as u32;
        let pos = i % 3;
        let class = i / 3;
        match (pos, c) {
            (_, '-') => {}
            (0, 'r') | (1, 'w') | (2, 'x') => mode |= 1 << shift,
            (2, 's') if class < 2 => mode |= 1 << shift | if class == 0 { SETUID } else { SETGID },
            (2, 'S') if class < 2 => mode |= if class == 0 { SETUID } else { SETGID },
            (2, 't') if class == 2 => mode |= 1 << shift | STICKY,
            (2, 'T') if class == 2 => mode |= STICKY,
            _ => return None,
        }
    }
    Some((mode, kind))
}

/// Apply chmod symbolic clauses ("u+x,g-w,o=", "a+rX", "g=u") to `base`.
pub fn apply_symbolic(ops: &str, base: u32, is_dir: bool, umask: u32) -> Result<u32, String> {
    let mut mode = base & 0o7777;
    for clause in ops.split(',') {
        let clause = clause.trim();
        if clause.is_empty() {
            return Err("Empty clause between commas.".into());
        }
        let who_len = clause
            .find(['+', '-', '='])
            .ok_or_else(|| format!("\"{clause}\" has no +, - or ="))?;
        let who_txt = &clause[..who_len];
        if !who_txt.chars().all(|c| "ugoa".contains(c)) {
            return Err(format!("\"{who_txt}\" is not u, g, o or a"));
        }
        // No class given: like "a", but bits set in the umask are left alone.
        let (classes, masked) = if who_txt.is_empty() {
            (0o7777, true)
        } else {
            (who_txt.chars().fold(0u32, |m, c| m | who_mask(c)), false)
        };
        let mut rest = &clause[who_len..];
        while !rest.is_empty() {
            let op = rest.chars().next().unwrap_or('=');
            if !"+-=".contains(op) {
                return Err(format!("Expected +, - or = in \"{clause}\""));
            }
            rest = &rest[1..];
            let end = rest.find(['+', '-', '=']).unwrap_or(rest.len());
            let perms = &rest[..end];
            rest = &rest[end..];
            let mut bits = 0u32;
            if perms.len() == 1 && "ugo".contains(perms) {
                // Copy another class: g=u
                let src = match perms {
                    "u" => (mode >> 6) & 7,
                    "g" => (mode >> 3) & 7,
                    _ => mode & 7,
                };
                bits = src * 0o111;
            } else {
                for c in perms.chars() {
                    bits |= match c {
                        'r' => 0o444,
                        'w' => 0o222,
                        'x' => 0o111,
                        'X' => {
                            if is_dir || mode & 0o111 != 0 {
                                0o111
                            } else {
                                0
                            }
                        }
                        's' => SETUID | SETGID,
                        't' => STICKY,
                        _ => {
                            return Err(format!(
                                "\"{c}\" is not one of r, w, x, X, s, t (or u, g, o to copy)"
                            ));
                        }
                    };
                }
            }
            let mut affect = bits & classes;
            if masked {
                affect &= !umask;
            }
            match op {
                '+' => mode |= affect,
                '-' => mode &= !affect,
                _ => {
                    // = clears the classes' rwx (and their special bit) first.
                    let mut clear = classes & 0o777;
                    if classes & 0o700 != 0 {
                        clear |= SETUID;
                    }
                    if classes & 0o070 != 0 {
                        clear |= SETGID;
                    }
                    if classes & 0o007 != 0 && !masked {
                        clear |= STICKY;
                    }
                    if masked {
                        clear &= !umask;
                    }
                    mode = (mode & !clear) | affect;
                }
            }
        }
    }
    Ok(mode)
}

fn who_mask(c: char) -> u32 {
    match c {
        'u' => 0o700 | SETUID,
        'g' => 0o070 | SETGID,
        'o' => 0o007 | STICKY,
        _ => 0o7777,
    }
}

/// Read a mode written as octal, as `ls -l` shows it, or as chmod clauses
/// applied to `base`.
pub fn parse(input: &str, base: u32, is_dir: bool) -> Result<(u32, Option<char>), String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("Type a mode: 755, rwxr-xr-x, drwxr-sr-x or u+x,g-w.".into());
    }
    if s.len() > MAX_INPUT {
        return Err("The mode is too long.".into());
    }
    if s.chars().all(|c| c.is_ascii_digit()) {
        if s.chars().any(|c| c > '7') {
            return Err(format!("\"{s}\" is not octal: digits are 0 to 7."));
        }
        if s.len() > 5 || (s.len() == 5 && !s.starts_with('0')) {
            return Err(
                "An octal mode has at most four digits (special, user, group, other).".into(),
            );
        }
        let v = u32::from_str_radix(s, 8).map_err(|e| e.to_string())?;
        return Ok((v & 0o7777, None));
    }
    if let Some(v) = parse_ls(s) {
        return Ok(v);
    }
    apply_symbolic(s, base, is_dir, 0o022).map(|m| (m, None))
}

/// Explain a mode.
pub fn info(mode: u32, kind: Option<char>, is_dir: bool, path: &str) -> ModeInfo {
    let mode = mode & 0o7777;
    let is_dir = is_dir || kind == Some('d');
    let type_char = kind.unwrap_or(if is_dir { 'd' } else { '-' });
    let names = ["Owner (u)", "Group (g)", "Others (o)"];
    let classes: Vec<Class> = [6u32, 3, 0]
        .iter()
        .zip(names)
        .map(|(sh, who)| {
            let b = (mode >> sh) & 7;
            let [read, write, exec] = rwx(b);
            Class {
                who: who.into(),
                read,
                write,
                exec,
                octal: b,
            }
        })
        .collect();
    let (setuid, setgid, sticky) = (mode & SETUID != 0, mode & SETGID != 0, mode & STICKY != 0);
    let mut meaning = Vec::new();
    let mut warnings = Vec::new();
    let what = |b: u32| -> String {
        let [r, w, x] = rwx(b);
        let mut v: Vec<&str> = Vec::new();
        if is_dir {
            if r {
                v.push("list names");
            }
            if x {
                v.push("enter and open files by name");
            }
            if w && x {
                v.push("create, rename and delete entries");
            }
        } else {
            if r {
                v.push("read");
            }
            if w {
                v.push("change");
            }
            if x {
                v.push("run");
            }
        }
        if v.is_empty() {
            "no access".into()
        } else {
            v.join(", ")
        }
    };
    for c in &classes {
        meaning.push(format!("{}: {}.", c.who, what(c.octal)));
    }
    if setuid {
        meaning.push(if is_dir {
            "setuid on a directory: ignored by Linux and macOS (some BSDs use it for ownership of new files).".into()
        } else {
            "setuid: the program runs with the file owner's privileges.".into()
        });
        if !is_dir && !classes[0].exec {
            warnings.push("setuid without owner execute (S): it has no effect.".into());
        }
    }
    if setgid {
        meaning.push(if is_dir {
            "setgid on a directory: new files and subdirectories get this directory's group.".into()
        } else {
            "setgid: the program runs with the file group's privileges.".into()
        });
        if !is_dir && !classes[1].exec {
            warnings.push("setgid without group execute (S): on Linux this marks the file for mandatory locking instead.".into());
        }
    }
    if sticky {
        meaning.push(if is_dir {
            "Sticky on a directory: only an entry's owner, the directory owner or root can delete or rename it (as on /tmp).".into()
        } else {
            "Sticky on a file: ignored by Linux and macOS.".into()
        });
    }
    if mode & 0o002 != 0 {
        if is_dir && !sticky {
            warnings.push("World-writable directory without the sticky bit: anyone can delete or replace other users' files in it.".into());
        } else if !is_dir {
            warnings.push("World-writable: any user on the system can change this file.".into());
        }
    }
    if mode & 0o777 == 0o777 {
        warnings.push("777 gives everyone full access. Scope it to a group instead.".into());
    }
    if is_dir {
        for c in &classes {
            if c.read && !c.exec {
                warnings.push(format!("{}: read without execute on a directory lists names but cannot open anything in it.", c.who));
            }
            if c.write && !c.exec {
                warnings.push(format!(
                    "{}: write without execute on a directory has no effect.",
                    c.who
                ));
            }
        }
    }
    let (u, g, o) = (classes[0].octal, classes[1].octal, classes[2].octal);
    if (u & g) != g || (u & o) != o {
        meaning.push("The owner has fewer rights than the group or others. Only the first class that matches applies: the owner gets the owner bits, even if others get more.".into());
    }
    if !is_dir && setuid && classes[0].exec && mode & 0o022 != 0 {
        warnings.push("A setuid program that others can write to lets them run their own code with the owner's rights.".into());
    }
    let p = if path.trim().is_empty() {
        "path".to_string()
    } else {
        shell_quote(path.trim())
    };
    let octal = format!("{mode:04o}");
    let mut commands = vec![
        Command {
            label: "Octal".into(),
            text: format!("chmod {octal} {p}"),
        },
        Command {
            label: "Symbolic".into(),
            text: format!("chmod {} {p}", chmod_symbolic(mode)),
        },
    ];
    if is_dir {
        let file_mode = mode & !0o111 & 0o777;
        commands.push(Command {
            label: "Tree: directories".into(),
            text: format!("find {p} -type d -exec chmod {octal} {{}} +"),
        });
        commands.push(Command {
            label: "Tree: files (no execute)".into(),
            text: format!("find {p} -type f -exec chmod {file_mode:04o} {{}} +"),
        });
        let cap = chmod_symbolic(mode & 0o777).replace('x', "X");
        commands.push(Command {
            label: "Tree in one go (X: execute on directories only)".into(),
            text: format!("chmod -R {cap} {p}"),
        });
    }
    ModeInfo {
        mode,
        octal,
        symbolic: symbolic(mode),
        ls: format!("{type_char}{}", symbolic(mode)),
        chmod_symbolic: chmod_symbolic(mode),
        classes,
        setuid,
        setgid,
        sticky,
        meaning,
        warnings,
        commands,
    }
}

/// Quote a path for a POSIX shell when it needs it.
pub fn shell_quote(s: &str) -> String {
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-~+@%:".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// What a umask produces.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UmaskInfo {
    pub umask: String,
    /// `umask -S` form: what is allowed, "u=rwx,g=rx,o=rx".
    pub symbolic: String,
    pub file: ModeInfo,
    pub dir: ModeInfo,
    pub notes: Vec<String>,
}

/// Read a umask (octal or `umask -S` form) and show the default modes.
pub fn umask(input: &str) -> Result<UmaskInfo, String> {
    let s = input.trim();
    let mask = if s.chars().all(|c| c.is_ascii_digit()) && !s.is_empty() {
        if s.chars().any(|c| c > '7') || s.len() > 4 {
            return Err("A umask is up to four octal digits, for example 022 or 0027.".into());
        }
        u32::from_str_radix(s, 8).map_err(|e| e.to_string())? & 0o777
    } else {
        // u=rwx,g=rx,o= lists what is allowed.
        let allowed = apply_symbolic(s, 0, true, 0).map_err(|e| format!("Not a umask: {e}"))?;
        !allowed & 0o777
    };
    let file = mask_apply(0o666, mask);
    let dir = mask_apply(0o777, mask);
    let mut notes = vec![
        "New files start from 666 and new directories from 777; the umask removes bits. Programs can ask for less (an SSH key is created 600 whatever the umask).".into(),
    ];
    match mask {
        0o022 => notes.push("022 is the usual default: others can read but not change.".into()),
        0o002 => {
            notes.push("002 suits shared group directories: the group can change files too.".into())
        }
        0o027 | 0o077 => notes.push("A strict umask: others get no access to new files.".into()),
        _ => {}
    }
    if mask & 0o002 == 0 {
        notes.push("Others keep write access to new files and directories.".into());
    }
    Ok(UmaskInfo {
        umask: format!("{mask:04o}"),
        symbolic: chmod_symbolic(!mask & 0o777).replace(['s', 't'], ""),
        file: info(file, Some('-'), false, ""),
        dir: info(dir, Some('d'), true, ""),
        notes,
    })
}

fn mask_apply(base: u32, mask: u32) -> u32 {
    base & !mask
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octal_and_ls() {
        assert_eq!(parse("755", 0, false).unwrap().0, 0o755);
        assert_eq!(parse("04755", 0, false).unwrap().0, 0o4755);
        assert_eq!(parse("rwxr-xr-x", 0, false).unwrap().0, 0o755);
        assert_eq!(parse("drwxrwsr-t", 0, false).unwrap(), (0o3775, Some('d')));
        assert_eq!(parse("-rwSr--r--", 0, false).unwrap().0, 0o4644);
        assert_eq!(parse("drwxr-xr-x+", 0, false).unwrap(), (0o755, Some('d')));
        assert_eq!(parse("-rw-r--r--@", 0, false).unwrap().0, 0o644);
        assert!(parse("789", 0, false).unwrap_err().contains("octal"));
        assert!(parse("123456", 0, false).is_err());
        assert!(parse("", 0, false).is_err());
    }

    #[test]
    fn symbolic_strings() {
        assert_eq!(symbolic(0o755), "rwxr-xr-x");
        assert_eq!(symbolic(0o4755), "rwsr-xr-x");
        assert_eq!(symbolic(0o2644), "rw-r-Sr--");
        assert_eq!(symbolic(0o1777), "rwxrwxrwt");
        assert_eq!(symbolic(0o1776), "rwxrwxrwT");
        assert_eq!(chmod_symbolic(0o2750), "u=rwx,g=rxs,o=");
    }

    #[test]
    fn chmod_ops() {
        assert_eq!(apply_symbolic("u+x", 0o644, false, 0o022).unwrap(), 0o744);
        assert_eq!(apply_symbolic("go-w", 0o666, false, 0o022).unwrap(), 0o644);
        assert_eq!(apply_symbolic("a=r", 0o777, false, 0o022).unwrap(), 0o444);
        assert_eq!(
            apply_symbolic("u=rwx,g=rx,o=", 0, false, 0o022).unwrap(),
            0o750
        );
        assert_eq!(apply_symbolic("g=u", 0o640, false, 0o022).unwrap(), 0o660);
        assert_eq!(apply_symbolic("a+X", 0o644, false, 0o022).unwrap(), 0o644);
        assert_eq!(apply_symbolic("a+X", 0o644, true, 0o022).unwrap(), 0o755);
        assert_eq!(apply_symbolic("a+X", 0o744, false, 0o022).unwrap(), 0o755);
        assert_eq!(
            apply_symbolic("u+s,g+s", 0o755, false, 0o022).unwrap(),
            0o6755
        );
        assert_eq!(apply_symbolic("+t", 0o777, true, 0o022).unwrap(), 0o1777);
        assert_eq!(apply_symbolic("u+x-w", 0o644, false, 0o022).unwrap(), 0o544);
        // No class: the umask protects bits (+w with umask 022 adds only u+w).
        assert_eq!(apply_symbolic("+w", 0o444, false, 0o022).unwrap(), 0o644);
        assert!(apply_symbolic("z+x", 0, false, 0).is_err());
        assert!(apply_symbolic("u+q", 0, false, 0).is_err());
        assert!(apply_symbolic("u", 0, false, 0).is_err());
    }

    #[test]
    fn meaning_and_warnings() {
        let i = info(0o777, None, true, "/srv/share");
        assert!(i.warnings.iter().any(|w| w.contains("sticky")));
        assert!(i.warnings.iter().any(|w| w.contains("777")));
        assert_eq!(i.ls, "drwxrwxrwx");
        assert!(
            i.commands
                .iter()
                .any(|c| c.text == "find /srv/share -type f -exec chmod 0666 {} +")
        );
        assert!(
            i.commands
                .iter()
                .any(|c| c.text == "chmod -R u=rwX,g=rwX,o=rwX /srv/share")
        );
        let t = info(0o1777, None, true, "");
        assert!(!t.warnings.iter().any(|w| w.contains("sticky bit")));
        let s = info(0o4644, None, false, "my file");
        assert!(s.warnings.iter().any(|w| w.contains("no effect")));
        assert_eq!(s.commands[0].text, "chmod 4644 'my file'");
        let d = info(0o744, None, true, "");
        assert!(
            d.warnings
                .iter()
                .any(|w| w.contains("Group (g): read without execute"))
        );
        let odd = info(0o477, None, false, "");
        assert!(odd.meaning.iter().any(|m| m.contains("fewer rights")));
    }

    #[test]
    fn umasks() {
        let u = umask("022").unwrap();
        assert_eq!(
            (u.file.octal.as_str(), u.dir.octal.as_str()),
            ("0644", "0755")
        );
        assert_eq!(u.symbolic, "u=rwx,g=rx,o=rx");
        let u = umask("0077").unwrap();
        assert_eq!(
            (u.file.octal.as_str(), u.dir.octal.as_str()),
            ("0600", "0700")
        );
        let u = umask("u=rwx,g=rx,o=").unwrap();
        assert_eq!(u.umask, "0027");
        assert!(umask("9").is_err());
    }
}
