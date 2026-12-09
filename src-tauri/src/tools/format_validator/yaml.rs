//! YAML validation on top of the `saphyr-parser` event stream, which gives
//! spans for every node. On top of the parser's own syntax errors this adds
//! duplicate keys, values that change type between YAML 1.1 and 1.2 parsers,
//! tab and indentation checks, and a structure summary. Also converts YAML to
//! JSON values and emits YAML from JSON values.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;
use saphyr_parser::{Event, Parser, ScalarStyle, Span, Tag};
use serde_json::{Map, Number, Value};

use super::core::{Collector, FvError, MAX_DEPTH, Options, trailing_space_warnings};

/// Nodes produced while expanding aliases before giving up (alias bombs).
const MAX_NODES: usize = 2_000_000;

/// Plain values YAML 1.1 parsers (PyYAML, Ansible, older Go and Ruby
/// libraries) read as booleans, while YAML 1.2 keeps them as strings.
const BOOL_11: &[&str] = &[
    "y", "Y", "yes", "Yes", "YES", "n", "N", "no", "No", "NO", "on", "On", "ON", "off", "Off",
    "OFF",
];

static LEADING_ZERO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[-+]?0[0-9]+$").unwrap());
static EXPONENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[-+]?([0-9]+\.?[0-9]*|\.[0-9]+)[eE][-+]?[0-9]+$").unwrap());
static SEXAGESIMAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[-+]?[0-9]+(:[0-5]?[0-9])+(\.[0-9]*)?$").unwrap());
static TRAILING_ZERO_FLOAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[-+]?[0-9]+\.[0-9]*0$").unwrap());
static MISSING_SPACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_.-]*:[^\s:/]").unwrap());
static INT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[-+]?[0-9]+$").unwrap());
static FLOAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$").unwrap());

/// Why a plain scalar may not mean what it looks like, if it may not.
fn type_change(s: &str) -> Option<String> {
    if BOOL_11.contains(&s) {
        return Some(format!(
            "`{s}` is a boolean in YAML 1.1 (PyYAML, Ansible and others) but a string in YAML 1.2; quote it if you mean the text"
        ));
    }
    if LEADING_ZERO.is_match(s) {
        return Some(format!(
            "`{s}` is a number: the leading zero is dropped (YAML 1.1 reads it as octal); quote it to keep the text"
        ));
    }
    if EXPONENT.is_match(s) {
        return Some(format!(
            "`{s}` is a number in exponent notation; quote it if it is an ID or version"
        ));
    }
    if SEXAGESIMAL.is_match(s) {
        return Some(format!(
            "`{s}` is a base 60 number in YAML 1.1 (22:22 becomes 1342); quote it, for example port mappings"
        ));
    }
    if TRAILING_ZERO_FLOAT.is_match(s) {
        return Some(format!(
            "`{s}` is a float and loses its trailing zero; quote it if it is a version string"
        ));
    }
    None
}

#[derive(Clone, Copy, PartialEq)]
enum Pos {
    Root,
    Key,
    Value,
    Item,
}

enum Frame {
    Map {
        keys: HashMap<String, usize>,
        expect_key: bool,
        flow_start: Option<usize>,
    },
    Seq {
        flow_start: Option<usize>,
    },
}

fn position(stack: &[Frame]) -> Pos {
    match stack.last() {
        None => Pos::Root,
        Some(Frame::Seq { .. }) => Pos::Item,
        Some(Frame::Map { expect_key, .. }) => {
            if *expect_key {
                Pos::Key
            } else {
                Pos::Value
            }
        }
    }
}

/// A node finished: a map that was waiting for a key now waits for a value.
fn node_done(stack: &mut [Frame]) {
    if let Some(Frame::Map { expect_key, .. }) = stack.last_mut() {
        *expect_key = !*expect_key;
    }
}

/// Character at a 1-based line and 0-based char column.
fn char_at(lines: &[&str], line: usize, col: usize) -> Option<char> {
    lines.get(line.wrapping_sub(1))?.chars().nth(col)
}

fn mark_lines(skip: &mut [bool], from: usize, to: usize) {
    for l in from..=to.min(skip.len().saturating_sub(1)) {
        if let Some(s) = skip.get_mut(l) {
            *s = true;
        }
    }
}

/// Validate YAML text.
pub fn validate(text: &str, opts: &Options, rep: &mut Collector) {
    let lines: Vec<&str> = text.lines().collect();
    // Per 1-based line: inside a block scalar, flow collection or multi-line
    // scalar, where indentation and tabs follow other rules.
    let mut skip = vec![false; lines.len() + 2];
    let mut stack: Vec<Frame> = Vec::new();
    let mut docs = 0usize;
    let mut anchors = 0usize;
    let mut aliases = 0usize;
    let mut max_depth = 0usize;
    let mut syntax_error = false;
    let mut root_kinds: Vec<&'static str> = Vec::new();

    let mut parser = Parser::new_from_str(text);
    while let Some(next) = parser.next_event() {
        let (ev, span): (Event, Span) = match next {
            Ok(e) => e,
            Err(e) => {
                let m = e.marker();
                rep.error(m.line(), m.col() + 1, "syntax", e.info().to_string());
                syntax_error = true;
                break;
            }
        };
        let line = span.start.line();
        let col = span.start.col() + 1;
        match ev {
            Event::DocumentStart(_) => docs += 1,
            Event::Alias(_) => {
                aliases += 1;
                if stack.is_empty() {
                    root_kinds.push("alias");
                }
                node_done(&mut stack);
            }
            Event::Scalar(value, style, anchor, tag) => {
                if anchor > 0 {
                    anchors += 1;
                }
                let pos = position(&stack);
                if pos == Pos::Root {
                    root_kinds.push("scalar");
                }
                if span.end.line() > line {
                    let first = line + 1;
                    let last = if span.end.col() == 0 {
                        span.end.line() - 1
                    } else {
                        span.end.line()
                    };
                    mark_lines(&mut skip, first, last);
                }
                if pos == Pos::Key
                    && let Some(Frame::Map { keys, .. }) = stack.last_mut()
                {
                    if let Some(&first) = keys.get(value.as_ref()) {
                        rep.error(
                            line,
                            col,
                            "duplicate-key",
                            format!("duplicate key `{value}` (first at line {first})"),
                        );
                    } else {
                        keys.insert(value.to_string(), line);
                    }
                    if stack.len() == 1 {
                        let entry = if docs > 1 {
                            format!("doc {docs}: {value}")
                        } else {
                            value.to_string()
                        };
                        rep.outline(entry);
                    }
                }
                if style == ScalarStyle::Plain && tag.is_none() {
                    if opts.type_warnings
                        && let Some(why) = type_change(&value)
                    {
                        rep.warn(line, col, "type-change", why);
                    }
                    if pos != Pos::Key
                        && span.end.line() == line
                        && MISSING_SPACE.is_match(&value)
                        && !SEXAGESIMAL.is_match(&value)
                    {
                        rep.warn(
                            line,
                            col,
                            "missing-space",
                            format!(
                                "`{value}` is one string; add a space after ':' if it should be a key and value"
                            ),
                        );
                    }
                }
                node_done(&mut stack);
            }
            Event::SequenceStart(anchor, _) | Event::MappingStart(anchor, _) => {
                if anchor > 0 {
                    anchors += 1;
                }
                let is_map = matches!(ev, Event::MappingStart(..));
                let pos = position(&stack);
                if pos == Pos::Root {
                    root_kinds.push(if is_map { "mapping" } else { "sequence" });
                }
                let flow = matches!(
                    char_at(&lines, line, span.start.col()),
                    Some('[') | Some('{')
                )
                .then_some(line);
                stack.push(if is_map {
                    Frame::Map {
                        keys: HashMap::new(),
                        expect_key: true,
                        flow_start: flow,
                    }
                } else {
                    Frame::Seq { flow_start: flow }
                });
                max_depth = max_depth.max(stack.len());
                if stack.len() > MAX_DEPTH {
                    rep.error(
                        line,
                        col,
                        "depth",
                        format!("nesting is deeper than {MAX_DEPTH} levels"),
                    );
                    syntax_error = true;
                    break;
                }
            }
            Event::SequenceEnd | Event::MappingEnd => {
                if let Some(
                    Frame::Map {
                        flow_start: Some(start),
                        ..
                    }
                    | Frame::Seq {
                        flow_start: Some(start),
                    },
                ) = stack.pop()
                {
                    mark_lines(&mut skip, start + 1, span.end.line());
                }
                node_done(&mut stack);
            }
            Event::StreamStart | Event::StreamEnd | Event::DocumentEnd | Event::Nothing => {}
        }
    }

    line_checks(text, &lines, &skip, opts, rep);

    rep.stat("Documents", docs);
    if !root_kinds.is_empty() {
        let mut kinds = root_kinds.clone();
        kinds.dedup();
        rep.stat("Root", kinds.join(", "));
    }
    rep.stat("Max depth", max_depth);
    if anchors > 0 || aliases > 0 {
        rep.stat("Anchors / aliases", format!("{anchors} / {aliases}"));
    }
    if docs > 1 {
        rep.info(
            1,
            1,
            "multi-document",
            format!("stream holds {docs} documents separated by ---"),
        );
    }
    rep.outline_label = "Top-level keys".into();
    if syntax_error {
        rep.stat("Parsed up to", "first error");
    }
}

/// Line-based checks: tabs in indentation, indentation steps, trailing spaces.
fn line_checks(text: &str, lines: &[&str], skip: &[bool], opts: &Options, rep: &mut Collector) {
    let error_lines = rep.error_lines();
    // Counts of each indentation step, and where each step was seen.
    let mut steps: HashMap<usize, Vec<usize>> = HashMap::new();
    let mut prev_content: Option<usize> = None;
    for (i, raw) in lines.iter().enumerate() {
        let n = i + 1;
        if skip.get(n).copied().unwrap_or(false) {
            continue;
        }
        let trimmed = raw.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lead = &raw[..raw.len() - trimmed.len()];
        if let Some(tab) = lead.find('\t') {
            if !error_lines.contains(&n) {
                rep.error(
                    n,
                    lead[..tab].chars().count() + 1,
                    "tab-indent",
                    "tab character in indentation; YAML indentation must use spaces",
                );
            }
            prev_content = None;
            continue;
        }
        if trimmed.starts_with("---") || trimmed.starts_with("...") {
            prev_content = None;
            continue;
        }
        let indent = lead.len();
        // Content column: past any "- " sequence markers.
        let mut content = indent;
        let mut rest = trimmed;
        while let Some(r) = rest.strip_prefix("- ") {
            let r2 = r.trim_start_matches(' ');
            content += 2 + (r.len() - r2.len());
            rest = r2;
        }
        if let Some(p) = prev_content
            && indent > p
        {
            steps.entry(indent - p).or_default().push(n);
        }
        prev_content = Some(content);
    }
    if opts.indent_warnings && steps.len() > 1 {
        let (&main, _) = steps
            .iter()
            .max_by_key(|(step, at)| (at.len(), std::cmp::Reverse(**step)))
            .expect("steps is not empty");
        let mut odd: Vec<(usize, usize)> = steps
            .iter()
            .filter(|(s, _)| **s != main)
            .flat_map(|(s, at)| at.iter().map(move |&l| (l, *s)))
            .collect();
        odd.sort_unstable();
        for (l, s) in odd {
            rep.warn(
                l,
                1,
                "indent",
                format!(
                    "indented {s} spaces deeper than the line above; the file mostly uses {main}"
                ),
            );
        }
        rep.stat("Indent step", format!("{main} (mixed)"));
    } else if let Some((&main, _)) = steps.iter().next() {
        rep.stat("Indent step", main);
    }
    if opts.trailing_spaces {
        trailing_space_warnings(text, rep, skip);
    }
}

// ---------------------------------------------------------------------------
// YAML to JSON values

/// A JSON value and how many nodes it holds.
type Sized = (Value, usize);

enum Build {
    Seq(Vec<Value>, usize, usize),
    Map(Map<String, Value>, Option<String>, usize, usize),
}

fn key_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Resolve a scalar with the YAML 1.2 core schema.
fn resolve(value: &str, style: ScalarStyle, tag: Option<&Tag>) -> Value {
    let core_tag = tag
        .filter(|t| t.is_yaml_core_schema())
        .map(|t| t.suffix.as_str());
    if core_tag == Some("str") {
        return Value::String(value.to_string());
    }
    if style != ScalarStyle::Plain && core_tag.is_none() {
        return Value::String(value.to_string());
    }
    if tag.is_some() && core_tag.is_none() {
        // Custom tags (!Ref, !Sub, ...) keep their text.
        return Value::String(value.to_string());
    }
    match value {
        "" | "~" | "null" | "Null" | "NULL" => return Value::Null,
        "true" | "True" | "TRUE" => return Value::Bool(true),
        "false" | "False" | "FALSE" => return Value::Bool(false),
        _ => {}
    }
    if INT.is_match(value) {
        if let Ok(i) = value.parse::<i64>() {
            return Value::Number(i.into());
        }
        if let Ok(u) = value.trim_start_matches('+').parse::<u64>() {
            return Value::Number(u.into());
        }
    }
    if let Some(oct) = value.strip_prefix("0o")
        && let Ok(i) = i64::from_str_radix(oct, 8)
    {
        return Value::Number(i.into());
    }
    if let Some(hex) = value.strip_prefix("0x")
        && let Ok(i) = i64::from_str_radix(hex, 16)
    {
        return Value::Number(i.into());
    }
    if FLOAT.is_match(value)
        && let Ok(f) = value.parse::<f64>()
        && let Some(n) = Number::from_f64(f)
    {
        return Value::Number(n);
    }
    Value::String(value.to_string())
}

/// Insert into a map, applying `<<` merge keys (existing keys win).
fn map_insert(map: &mut Map<String, Value>, key: String, v: Value) {
    if key == "<<" {
        let sources = match v {
            Value::Object(m) => vec![m],
            Value::Array(items) => items
                .into_iter()
                .filter_map(|i| match i {
                    Value::Object(m) => Some(m),
                    _ => None,
                })
                .collect(),
            other => {
                map.insert(key, other);
                return;
            }
        };
        for src in sources {
            for (k, val) in src {
                map.entry(k).or_insert(val);
            }
        }
        return;
    }
    map.insert(key, v);
}

/// Parse YAML into one JSON value per document.
pub fn to_json(text: &str) -> Result<Vec<Value>, FvError> {
    let mut docs: Vec<Value> = Vec::new();
    let mut stack: Vec<Build> = Vec::new();
    let mut anchors: HashMap<usize, Sized> = HashMap::new();
    let mut produced = 0usize;
    let mut parser = Parser::new_from_str(text);

    while let Some(next) = parser.next_event() {
        let (ev, _span) = next.map_err(|e| {
            FvError::Invalid(format!(
                "not valid YAML: {} (line {}, column {})",
                e.info(),
                e.marker().line(),
                e.marker().col() + 1
            ))
        })?;
        let done: Option<(Sized, usize)> = match ev {
            Event::Scalar(value, style, anchor, tag) => {
                Some(((resolve(&value, style, tag.as_deref()), 1), anchor))
            }
            Event::Alias(id) => {
                let (v, n) = anchors
                    .get(&id)
                    .cloned()
                    .ok_or_else(|| FvError::Invalid("alias to an unknown anchor".into()))?;
                Some(((v, n), 0))
            }
            Event::SequenceStart(anchor, _) => {
                stack.push(Build::Seq(Vec::new(), anchor, 1));
                if stack.len() > MAX_DEPTH {
                    return Err(FvError::Invalid(format!(
                        "nesting is deeper than {MAX_DEPTH} levels"
                    )));
                }
                None
            }
            Event::MappingStart(anchor, _) => {
                stack.push(Build::Map(Map::new(), None, anchor, 1));
                if stack.len() > MAX_DEPTH {
                    return Err(FvError::Invalid(format!(
                        "nesting is deeper than {MAX_DEPTH} levels"
                    )));
                }
                None
            }
            Event::SequenceEnd => match stack.pop() {
                Some(Build::Seq(items, anchor, n)) => Some(((Value::Array(items), n), anchor)),
                _ => return Err(FvError::Invalid("unbalanced sequence".into())),
            },
            Event::MappingEnd => match stack.pop() {
                Some(Build::Map(map, _, anchor, n)) => Some(((Value::Object(map), n), anchor)),
                _ => return Err(FvError::Invalid("unbalanced mapping".into())),
            },
            _ => None,
        };
        let Some(((value, n), anchor)) = done else {
            continue;
        };
        produced += n;
        if produced > MAX_NODES {
            return Err(FvError::Invalid(format!(
                "aliases expand to more than {MAX_NODES} nodes; refusing to expand"
            )));
        }
        if anchor > 0 {
            anchors.insert(anchor, (value.clone(), n));
        }
        match stack.last_mut() {
            None => docs.push(value),
            Some(Build::Seq(items, _, count)) => {
                items.push(value);
                *count += n;
            }
            Some(Build::Map(map, pending, _, count)) => {
                *count += n;
                match pending.take() {
                    None => *pending = Some(key_string(&value)),
                    Some(k) => map_insert(map, k, value),
                }
            }
        }
    }
    Ok(docs)
}

// ---------------------------------------------------------------------------
// JSON values to YAML text

/// True when a string can be written without quotes and reads back as the
/// same string under both YAML 1.1 and 1.2.
fn plain_ok(s: &str) -> bool {
    let Some(first) = s.chars().next() else {
        return false;
    };
    if s != s.trim()
        || "-?:,[]{}#&*!|>'\"%@`".contains(first)
        || s.contains(": ")
        || s.contains(" #")
        || s.ends_with(':')
        || s.chars().any(|c| c.is_control())
    {
        return false;
    }
    if matches!(resolve(s, ScalarStyle::Plain, None), Value::String(_)) {
        // Also quote what YAML 1.1 parsers would read as another type.
        return type_change(s).is_none()
            && !matches!(s, ".inf" | "-.inf" | "+.inf" | ".nan" | ".NaN" | ".Inf");
    }
    false
}

fn scalar(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) if plain_ok(s) => s.clone(),
        // A JSON string literal is a valid YAML double-quoted scalar.
        Value::String(s) => Value::String(s.clone()).to_string(),
        Value::Array(a) if a.is_empty() => "[]".into(),
        Value::Object(m) if m.is_empty() => "{}".into(),
        _ => String::new(),
    }
}

fn is_block(v: &Value) -> bool {
    match v {
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        _ => false,
    }
}

fn emit(v: &Value, indent: usize, out: &mut Vec<String>) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            let pad = " ".repeat(indent);
            for (k, val) in m {
                let key = scalar(&Value::String(k.clone()));
                if is_block(val) {
                    out.push(format!("{key}:"));
                    let mut child = Vec::new();
                    emit(val, indent, &mut child);
                    // Sequences under a key are indented like mappings.
                    out.extend(child.into_iter().map(|l| format!("{pad}{l}")));
                } else {
                    out.push(format!("{key}: {}", scalar(val)));
                }
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for item in a {
                let mut child = Vec::new();
                emit(item, indent, &mut child);
                for (i, l) in child.into_iter().enumerate() {
                    out.push(if i == 0 {
                        format!("- {l}")
                    } else {
                        format!("  {l}")
                    });
                }
            }
        }
        other => out.push(scalar(other)),
    }
}

/// YAML text for one or more documents.
pub fn emit_docs(docs: &[Value], indent: usize) -> String {
    let mut s = String::new();
    for (i, d) in docs.iter().enumerate() {
        if docs.len() > 1 || i > 0 {
            s.push_str("---\n");
        }
        let mut lines = Vec::new();
        emit(d, indent, &mut lines);
        for l in lines {
            s.push_str(&l);
            s.push('\n');
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::super::core::{Format, Options, Validation, validate as run};
    use super::*;

    fn check(text: &str) -> Validation {
        run(text, Format::Yaml, &Options::default()).unwrap()
    }

    fn rules(v: &Validation) -> Vec<&'static str> {
        v.issues.iter().map(|i| i.rule).collect()
    }

    #[test]
    fn valid_document_summary() {
        let v = check("name: web\nports:\n  - \"80:80\"\nenv:\n  A: \"1\"\n");
        assert!(v.valid, "{:?}", v.issues);
        assert!(v.issues.is_empty(), "{:?}", v.issues);
        assert_eq!(v.outline, vec!["name", "ports", "env"]);
        assert!(
            v.summary
                .iter()
                .any(|s| s.label == "Documents" && s.value == "1")
        );
    }

    #[test]
    fn syntax_error_position() {
        let v = check("a: 1\nb: [1, 2\nc: 3\n");
        assert!(!v.valid);
        assert_eq!(v.issues[0].rule, "syntax");
        assert!(v.issues[0].line >= 2);
    }

    #[test]
    fn duplicate_keys_are_errors() {
        let v = check("a: 1\nb:\n  a: 2\na: 3\n");
        assert!(!v.valid);
        let d: Vec<_> = v
            .issues
            .iter()
            .filter(|i| i.rule == "duplicate-key")
            .collect();
        assert_eq!(d.len(), 1);
        assert_eq!((d[0].line, d[0].column), (4, 1));
        assert!(d[0].message.contains("line 1"));
    }

    #[test]
    fn tab_indentation() {
        let v = check("a:\n\tb: 1\n");
        assert!(!v.valid);
        assert!(rules(&v).contains(&"tab-indent") || rules(&v).contains(&"syntax"));
    }

    #[test]
    fn tabs_inside_block_scalars_are_content() {
        let v = check("a: |\n  x\n  \ty\nb: 2\n");
        assert!(v.valid, "{:?}", v.issues);
    }

    #[test]
    fn type_change_warnings() {
        let v = check(
            "country: NO\nmode: on\nzip: 08\nid: 1e3\nport: 22:22\nver: 1.10\nok: \"no\"\nb: true\n",
        );
        assert!(v.valid);
        let lines: Vec<usize> = v
            .issues
            .iter()
            .filter(|i| i.rule == "type-change")
            .map(|i| i.line)
            .collect();
        assert_eq!(lines, vec![1, 2, 3, 4, 5, 6]);
        let o = Options {
            type_warnings: false,
            ..Options::default()
        };
        let v = run("country: NO\n", Format::Yaml, &o).unwrap();
        assert!(v.issues.is_empty());
    }

    #[test]
    fn github_actions_on_key_warns() {
        let v = check("on:\n  push: {}\n");
        assert_eq!(rules(&v), vec!["type-change"]);
    }

    #[test]
    fn missing_space_after_colon() {
        let v = check("a:\n  - key:value\n  - http://example.com\n");
        assert_eq!(rules(&v), vec!["missing-space"]);
        assert_eq!(v.issues[0].line, 2);
    }

    #[test]
    fn inconsistent_indentation() {
        let v = check("a:\n  b:\n    c: 1\nd:\n    e: 1\nf:\n  g: 1\n");
        assert!(v.valid);
        let ind: Vec<_> = v.issues.iter().filter(|i| i.rule == "indent").collect();
        assert_eq!(ind.len(), 1);
        assert_eq!(ind[0].line, 5);
    }

    #[test]
    fn sequence_dash_indent_is_consistent() {
        let v = check("items:\n  - name: x\n    port: 1\n    sub:\n      - a\nother:\n- b\n");
        assert!(!rules(&v).contains(&"indent"), "{:?}", v.issues);
    }

    #[test]
    fn flow_collections_skip_indent_checks() {
        let v = check("a: [1,\n      2,\n  3]\nb:\n  c: 1\n");
        assert!(v.valid, "{:?}", v.issues);
        assert!(!rules(&v).contains(&"indent"));
    }

    #[test]
    fn multi_document_anchors_aliases() {
        let v = check("base: &b\n  x: 1\nuse: *b\n---\nother: 2\n");
        assert!(v.valid, "{:?}", v.issues);
        assert!(
            v.summary
                .iter()
                .any(|s| s.label == "Documents" && s.value == "2")
        );
        assert!(
            v.summary
                .iter()
                .any(|s| s.label == "Anchors / aliases" && s.value == "1 / 1")
        );
        assert_eq!(v.outline, vec!["base", "use", "doc 2: other"]);
        assert!(rules(&v).contains(&"multi-document"));
    }

    #[test]
    fn trailing_spaces_optional() {
        let o = Options {
            trailing_spaces: true,
            ..Options::default()
        };
        let v = run("a: 1 \n", Format::Yaml, &o).unwrap();
        assert_eq!(rules(&v), vec!["trailing-space"]);
    }

    #[test]
    fn to_json_resolves_types_and_merges() {
        let docs = to_json(
            "a: 1\nb: 1.5\nc: true\nd: null\ne: '1'\nf: no\ng: 0x1F\nbase: &b {x: 1, y: 2}\nm:\n  <<: *b\n  y: 3\n",
        )
        .unwrap();
        assert_eq!(
            docs[0],
            serde_json::json!({
                "a": 1, "b": 1.5, "c": true, "d": null, "e": "1", "f": "no", "g": 31,
                "base": {"x": 1, "y": 2}, "m": {"x": 1, "y": 3}
            })
        );
    }

    #[test]
    fn alias_bomb_is_refused() {
        let mut s = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for i in 1..9 {
            let p = i - 1;
            s.push_str(&format!(
                "a{i}: &a{i} [*a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}, *a{p}]\n"
            ));
        }
        let e = to_json(&s).unwrap_err();
        assert!(e.to_string().contains("refusing"));
    }

    #[test]
    fn deep_nesting_is_bounded() {
        let deep = "[".repeat(5000) + &"]".repeat(5000);
        assert!(to_json(&deep).is_err());
        let v = check(&deep);
        assert!(!v.valid);
    }

    #[test]
    fn emitter_quotes_ambiguous_strings() {
        let v = serde_json::json!({
            "s": "no", "n": "08", "e": "", "c": "a: b", "u": "http://example.com",
            "list": [{"k": 1, "j": [1]}, []], "empty": {}
        });
        let y = emit_docs(std::slice::from_ref(&v), 2);
        assert_eq!(
            y,
            "s: \"no\"\n\"n\": \"08\"\ne: \"\"\nc: \"a: b\"\nu: http://example.com\nlist:\n  - k: 1\n    j:\n      - 1\n  - []\nempty: {}\n"
        );
        assert_eq!(to_json(&y).unwrap()[0], v);
    }
}
