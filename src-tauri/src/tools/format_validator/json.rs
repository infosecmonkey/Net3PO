//! JSON and JSON with comments. A light scanner finds comments, trailing
//! commas, duplicate keys and nesting depth with positions; `serde_json`
//! does the strict parse.

use std::collections::HashMap;

use serde::Serialize;
use serde_json::Value;
use serde_json::ser::{PrettyFormatter, Serializer};

use super::core::{Collector, FvError, LineIndex};

/// What the scanner found. Offsets are byte offsets into the input.
#[derive(Debug, Default)]
struct Scan {
    /// `(start, end)` of each comment.
    comments: Vec<(usize, usize)>,
    /// Offset of each comma directly before a closing bracket.
    trailing_commas: Vec<usize>,
    /// `(offset, key, first offset)` of each repeated object key.
    duplicates: Vec<(usize, String, usize)>,
    /// Start of a block comment that never closes.
    unterminated_comment: Option<usize>,
    max_depth: usize,
    /// Offset of a string naming serde_json's private RawValue marker.
    reserved: Option<usize>,
}

/// Key serde_json treats specially; crafted input using it can bypass the
/// parser's depth limit (RUSTSEC-2026-0650), so such input is refused.
const RESERVED: &str = "$serde_json::private::";

enum Frame {
    Object(HashMap<String, usize>),
    Array,
}

#[derive(PartialEq)]
enum Last {
    None,
    Comma,
    /// A string token: its decoded text and start offset.
    Str,
    Other,
}

/// Single pass over the bytes. Tolerant of invalid input: it never fails,
/// it just reports what it could see.
fn scan(text: &str) -> Scan {
    let b = text.as_bytes();
    let mut out = Scan::default();
    let mut stack: Vec<Frame> = Vec::new();
    let mut last = Last::None;
    let mut last_comma = 0usize;
    let mut last_str: Option<(String, usize)> = None;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let start = i;
                i += 1;
                while i < b.len() && b[i] != b'"' && b[i] != b'\n' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                let end = (i + 1).min(b.len());
                let raw = text.get(start..end).unwrap_or("");
                let key = serde_json::from_str::<String>(raw).unwrap_or_else(|_| raw.to_string());
                if out.reserved.is_none() && key.starts_with(RESERVED) {
                    out.reserved = Some(start);
                }
                last_str = Some((key, start));
                last = Last::Str;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let start = i;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                out.comments.push((start, i));
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let start = i;
                i += 2;
                loop {
                    if i + 1 >= b.len() {
                        out.unterminated_comment = Some(start);
                        out.comments.push((start, b.len()));
                        i = b.len();
                        break;
                    }
                    if b[i] == b'*' && b[i + 1] == b'/' {
                        i += 2;
                        out.comments.push((start, i));
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            b'{' => {
                stack.push(Frame::Object(HashMap::new()));
                out.max_depth = out.max_depth.max(stack.len());
                last = Last::Other;
            }
            b'[' => {
                stack.push(Frame::Array);
                out.max_depth = out.max_depth.max(stack.len());
                last = Last::Other;
            }
            b'}' | b']' => {
                if last == Last::Comma {
                    out.trailing_commas.push(last_comma);
                }
                stack.pop();
                last = Last::Other;
            }
            b',' => {
                last = Last::Comma;
                last_comma = i;
            }
            b':' => {
                if last == Last::Str
                    && let (Some(Frame::Object(keys)), Some((key, at))) =
                        (stack.last_mut(), last_str.take())
                {
                    if let Some(&first) = keys.get(&key) {
                        out.duplicates.push((at, key, first));
                    } else {
                        keys.insert(key, at);
                    }
                }
                last = Last::Other;
            }
            c if c.is_ascii_whitespace() => {}
            _ => last = Last::Other,
        }
        i += 1;
    }
    out
}

/// True when the text has `//` or `/* */` comments outside strings.
pub fn has_comments(text: &str) -> bool {
    !scan(text).comments.is_empty()
}

/// Blank out comments and trailing commas, keeping offsets and newlines.
fn clean(text: &str, s: &Scan) -> String {
    let mut bytes = text.as_bytes().to_vec();
    let mut blank = |from: usize, to: usize| {
        for c in &mut bytes[from..to.min(text.len())] {
            if *c != b'\n' && *c != b'\r' {
                *c = b' ';
            }
        }
    };
    for &(a, z) in &s.comments {
        blank(a, z);
    }
    for &c in &s.trailing_commas {
        blank(c, c + 1);
    }
    // Only ASCII bytes became spaces and whole comments were blanked, so the
    // result is still UTF-8; fall back to lossy just in case.
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// serde_json's message without its trailing "at line X column Y".
fn message(e: &serde_json::Error) -> String {
    let s = e.to_string();
    match s.rfind(" at line ") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

/// Validate JSON (`comments = false`) or JSONC (`comments = true`).
pub fn validate(text: &str, comments: bool, rep: &mut Collector, idx: &LineIndex) {
    let s = scan(text);
    if let Some(at) = s.unterminated_comment {
        let (l, c) = idx.pos(at);
        rep.error(l, c, "syntax", "block comment is never closed");
    } else if !comments {
        for &(a, _) in &s.comments {
            let (l, c) = idx.pos(a);
            rep.error(
                l,
                c,
                "comment",
                "comments are not allowed in JSON (choose JSON with comments if this is a JSONC file)",
            );
        }
        for &at in &s.trailing_commas {
            let (l, c) = idx.pos(at);
            rep.error(
                l,
                c,
                "trailing-comma",
                "trailing comma is not allowed in JSON",
            );
        }
    }
    if let Some(at) = s.reserved {
        let (l, c) = idx.pos(at);
        rep.error(
            l,
            c,
            "reserved",
            "string uses serde_json's private RawValue marker; refusing to parse it",
        );
        return;
    }
    let cleaned = clean(text, &s);
    match serde_json::from_str::<Value>(&cleaned) {
        Err(e) => {
            // serde_json columns count bytes; convert to characters.
            let (l, c) = idx.pos(idx.offset_of(e.line(), e.column()));
            rep.error(l, c, "syntax", message(&e));
        }
        Ok(v) => {
            for (at, key, first) in &s.duplicates {
                let (l, c) = idx.pos(*at);
                let (fl, _) = idx.pos(*first);
                rep.warn(
                    l,
                    c,
                    "duplicate-key",
                    format!(
                        "duplicate key \"{key}\" (first at line {fl}); most parsers keep only the last value"
                    ),
                );
            }
            summarize(&v, &s, rep);
        }
    }
    if comments && !s.comments.is_empty() {
        rep.stat("Comments", s.comments.len());
    }
}

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn summarize(v: &Value, s: &Scan, rep: &mut Collector) {
    rep.stat("Root", kind(v));
    rep.stat("Max depth", s.max_depth);
    match v {
        Value::Object(m) => {
            rep.stat("Top-level keys", m.len());
            rep.outline_label = "Top-level keys".into();
            for (k, val) in m {
                rep.outline(format!("{k} ({})", kind(val)));
            }
        }
        Value::Array(a) => {
            rep.stat("Items", a.len());
        }
        _ => {}
    }
}

/// Parse strictly, or after blanking comments and trailing commas.
pub fn parse(text: &str, comments: bool) -> Result<Value, FvError> {
    let s = scan(text);
    if s.reserved.is_some() {
        return Err(FvError::Invalid(
            "input uses serde_json's private RawValue marker; refusing to parse it".into(),
        ));
    }
    let owned;
    let src = if comments {
        owned = clean(text, &s);
        owned.as_str()
    } else {
        text
    };
    serde_json::from_str(src).map_err(|e| {
        FvError::Invalid(format!(
            "not valid JSON: {} (line {}, column {})",
            message(&e),
            e.line(),
            e.column()
        ))
    })
}

/// Pretty JSON with the given indent unit.
pub fn to_pretty(v: &Value, unit: &str) -> String {
    let mut buf = Vec::new();
    let mut ser =
        Serializer::with_formatter(&mut buf, PrettyFormatter::with_indent(unit.as_bytes()));
    // Serializing a Value into a Vec cannot fail.
    if v.serialize(&mut ser).is_err() {
        return v.to_string();
    }
    String::from_utf8(buf).unwrap_or_else(|_| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::super::core::{Format, Options, validate as run};

    fn check(text: &str, f: Format) -> super::super::core::Validation {
        run(text, f, &Options::default()).unwrap()
    }

    #[test]
    fn valid_json_summary() {
        let v = check("{\"a\": 1, \"b\": [1, {\"c\": 2}]}", Format::Json);
        assert!(v.valid);
        assert_eq!(v.outline, vec!["a (number)", "b (array)"]);
        assert!(
            v.summary
                .iter()
                .any(|s| s.label == "Max depth" && s.value == "3")
        );
    }

    #[test]
    fn syntax_error_has_position() {
        let v = check("{\n  \"a\": 1\n  \"b\": 2\n}", Format::Json);
        assert!(!v.valid);
        assert_eq!((v.issues[0].line, v.issues[0].column), (3, 3));
        assert!(v.issues[0].message.contains("expected"));
    }

    #[test]
    fn column_counts_characters() {
        let v = check("{\"é\": x}", Format::Json);
        assert_eq!((v.issues[0].line, v.issues[0].column), (1, 7));
    }

    #[test]
    fn comments_and_trailing_commas() {
        let src = "{\n  // note\n  \"a\": [1, 2,],\n}";
        let v = check(src, Format::Json);
        let rules: Vec<_> = v.issues.iter().map(|i| i.rule).collect();
        assert_eq!(rules, vec!["comment", "trailing-comma", "trailing-comma"]);
        assert_eq!((v.issues[1].line, v.issues[1].column), (3, 13));
        let v = check(src, Format::Jsonc);
        assert!(v.valid, "{:?}", v.issues);
    }

    #[test]
    fn comment_markers_inside_strings_are_text() {
        let v = check("{\"url\": \"https://example.com/*x*/\"}", Format::Json);
        assert!(v.valid);
    }

    #[test]
    fn unterminated_block_comment() {
        let v = check("{\"a\": 1} /* open", Format::Jsonc);
        assert!(!v.valid);
        assert!(v.issues[0].message.contains("never closed"));
    }

    #[test]
    fn duplicate_keys_warn() {
        let v = check("{\"a\": 1, \"b\": {\"a\": 2}, \"a\": 3}", Format::Json);
        assert!(v.valid);
        assert_eq!(v.warnings, 1);
        assert!(v.issues[0].message.contains("\"a\""));
        assert_eq!(v.issues[0].column, 25);
    }

    #[test]
    fn raw_value_marker_is_refused() {
        let src = r#"{"$serde_json::private::Raw\u0056alue": "[[1]]"}"#;
        let v = check(src, Format::Json);
        assert_eq!(v.issues[0].rule, "reserved");
        assert!(super::parse(src, false).is_err());
    }

    #[test]
    fn deep_nesting_is_an_error_not_a_crash() {
        let deep = "[".repeat(100_000) + &"]".repeat(100_000);
        let v = check(&deep, Format::Json);
        assert!(!v.valid);
    }
}
