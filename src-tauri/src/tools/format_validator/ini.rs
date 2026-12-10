//! INI and dotenv (`.env`) line checks. Neither has one formal spec, so the
//! rules follow the common ground of Python configparser, Windows INI files,
//! Docker Compose and shell `source`.

use std::collections::HashMap;

use super::core::Collector;

/// Validate an INI file.
pub fn validate_ini(text: &str, rep: &mut Collector) {
    let mut sections: HashMap<String, usize> = HashMap::new();
    let mut keys: HashMap<String, usize> = HashMap::new();
    let mut current = String::new();
    let mut key_count = 0usize;
    let mut global_keys = false;
    let mut last_was_key = false;
    rep.outline_label = "Sections".into();

    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            last_was_key = false;
            continue;
        }
        if line.starts_with('[') {
            last_was_key = false;
            // Allow a trailing comment after the closing bracket.
            let Some(close) = line.find(']') else {
                rep.error(n, 1, "section", "section header is missing its closing ]");
                continue;
            };
            let after = line[close + 1..].trim();
            if !after.is_empty() && !after.starts_with(';') && !after.starts_with('#') {
                rep.error(
                    n,
                    close + 2,
                    "section",
                    "unexpected text after the section header",
                );
            }
            let name = line[1..close].trim().to_string();
            if name.is_empty() {
                rep.error(n, 1, "section", "empty section name");
                continue;
            }
            if let Some(first) = sections.get(&name) {
                rep.warn(
                    n,
                    1,
                    "duplicate-section",
                    format!("section [{name}] repeats (first at line {first}); parsers merge or reject it"),
                );
            } else {
                sections.insert(name.clone(), n);
                rep.outline(name.clone());
            }
            current = name;
            keys.clear();
            continue;
        }
        if raw.starts_with([' ', '\t']) && last_was_key {
            // Indented continuation of the previous value (configparser).
            continue;
        }
        let Some(sep) = line.find(['=', ':']) else {
            rep.error(
                n,
                raw.len() - raw.trim_start().len() + 1,
                "syntax",
                "expected `key = value`, `[section]` or a comment",
            );
            last_was_key = false;
            continue;
        };
        let key = line[..sep].trim();
        if key.is_empty() {
            rep.error(n, 1, "syntax", "missing key name before the separator");
            continue;
        }
        key_count += 1;
        last_was_key = true;
        if current.is_empty() {
            global_keys = true;
        }
        let k = key.to_ascii_lowercase();
        if let Some(first) = keys.get(&k) {
            let scope = if current.is_empty() {
                "before any section".to_string()
            } else {
                format!("in [{current}]")
            };
            rep.warn(
                n,
                1,
                "duplicate-key",
                format!("key `{key}` repeats {scope} (first at line {first})"),
            );
        } else {
            keys.insert(k, n);
        }
    }
    if global_keys {
        rep.outline.insert(0, "(keys before any section)".into());
    }
    rep.stat("Sections", sections.len());
    rep.stat("Keys", key_count);
}

/// True for a portable environment variable name.
pub fn is_env_key(k: &str) -> bool {
    let mut chars = k.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Validate a dotenv file.
pub fn validate_env(text: &str, rep: &mut Collector) {
    let mut keys: HashMap<String, usize> = HashMap::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    rep.outline_label = "Variables".into();
    while i < lines.len() {
        let n = i + 1;
        let raw = lines[i];
        i += 1;
        let line = raw.trim_start();
        let indent = raw.len() - line.len();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let body = line.strip_prefix("export ").unwrap_or(line);
        let Some((k, v)) = body.split_once('=') else {
            rep.error(n, indent + 1, "syntax", "expected KEY=value");
            continue;
        };
        let key = k.trim_end();
        if !is_env_key(key.trim_start()) {
            rep.error(
                n,
                indent + 1,
                "key",
                format!("`{}` is not a valid variable name (letters, digits and _; not starting with a digit)", key.trim()),
            );
        }
        if key.len() != k.len() || v.starts_with([' ', '\t']) {
            rep.warn(
                n,
                indent + k.len() + 1,
                "spaces",
                "spaces around = break `source` in shells; write KEY=value",
            );
        }
        let v = v.trim_start();
        if let Some(q) = v.chars().next().filter(|c| *c == '"' || *c == '\'') {
            let rest = &v[1..];
            if rest.find(q).is_none() {
                // Double-quoted values may span lines in Compose and dotenv.
                let closes_at = if q == '"' {
                    lines[i..].iter().position(|l| l.contains('"'))
                } else {
                    None
                };
                if let Some(p) = closes_at {
                    i += p + 1;
                } else {
                    rep.error(n, raw.len() - v.len() + 1, "quote", "quote is never closed");
                }
            }
        } else {
            let value = v.split(" #").next().unwrap_or("").trim_end();
            if value.contains([' ', '\t']) {
                rep.warn(
                    n,
                    raw.len() - v.len() + 1,
                    "unquoted-space",
                    "unquoted value with spaces; shells split it, so quote it",
                );
            }
        }
        let name = key.trim().to_string();
        if let Some(first) = keys.get(&name) {
            rep.warn(
                n,
                indent + 1,
                "duplicate-key",
                format!("`{name}` is set again (first at line {first}); the last one wins"),
            );
        } else {
            keys.insert(name.clone(), n);
            rep.outline(name);
        }
    }
    rep.stat("Variables", keys.len());
}

#[cfg(test)]
mod tests {
    use super::super::core::{Format, Options, Validation, validate as run};

    fn ini(t: &str) -> Validation {
        run(t, Format::Ini, &Options::default()).unwrap()
    }

    fn env(t: &str) -> Validation {
        run(t, Format::Env, &Options::default()).unwrap()
    }

    #[test]
    fn valid_ini() {
        let v =
            ini("; c\nroot=1\n[main]\nhost = example.com\npath: /x\n  continued\n[b]\nhost=y\n");
        assert!(v.valid, "{:?}", v.issues);
        assert!(v.issues.is_empty());
        assert_eq!(v.outline, vec!["(keys before any section)", "main", "b"]);
    }

    #[test]
    fn ini_errors() {
        let v = ini("[main\nfoo\n[a]\nx=1\nX=2\n[a]\n");
        let r: Vec<_> = v.issues.iter().map(|i| (i.line, i.rule)).collect();
        assert_eq!(
            r,
            vec![
                (1, "section"),
                (2, "syntax"),
                (5, "duplicate-key"),
                (6, "duplicate-section")
            ]
        );
    }

    #[test]
    fn valid_env() {
        let v = env("# c\nexport A=1\nB=\"two words\"\nC='x'\nD=\"multi\nline\"\nE=x # note\n");
        assert!(v.valid, "{:?}", v.issues);
        assert!(v.issues.is_empty(), "{:?}", v.issues);
        assert_eq!(v.outline, vec!["A", "B", "C", "D", "E"]);
    }

    #[test]
    fn env_problems() {
        let v = env("1A=x\nB = y\nC=two words\nD='open\nB=z\nnovalue\n");
        let r: Vec<_> = v.issues.iter().map(|i| (i.line, i.rule)).collect();
        assert_eq!(
            r,
            vec![
                (1, "key"),
                (2, "spaces"),
                (3, "unquoted-space"),
                (4, "quote"),
                (5, "duplicate-key"),
                (6, "syntax")
            ]
        );
    }
}
