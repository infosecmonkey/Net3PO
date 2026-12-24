//! CSV and TSV per RFC 4180: quoting rules and a consistent column count.
//! A small state machine, so every problem has an exact position.

use std::collections::HashSet;

use serde_json::{Map, Value};

use super::core::{Collector, FvError, LineIndex, MAX_ISSUES};

/// Most columns written when converting JSON to CSV.
const MAX_COLUMNS: usize = 10_000;

/// Pick the CSV delimiter from the first line, outside quotes.
fn sniff(text: &str) -> u8 {
    let line = text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let mut counts = [(b',', 0usize), (b';', 0), (b'|', 0), (b'\t', 0)];
    let mut quoted = false;
    for b in line.bytes() {
        if b == b'"' {
            quoted = !quoted;
        } else if !quoted && let Some(c) = counts.iter_mut().find(|(d, _)| *d == b) {
            c.1 += 1;
        }
    }
    counts
        .iter()
        .max_by_key(|(d, n)| (*n, *d == b','))
        .map_or(b',', |(d, _)| *d)
}

fn delim_name(d: u8) -> &'static str {
    match d {
        b',' => "comma",
        b';' => "semicolon",
        b'|' => "pipe",
        b'\t' => "tab",
        _ => "other",
    }
}

#[derive(PartialEq)]
enum State {
    FieldStart,
    Unquoted,
    Quoted,
    /// Just saw a quote inside a quoted field: closing or escaped quote.
    AfterQuote,
}

/// Validate delimited text. `delim` is fixed for TSV and sniffed for CSV.
pub fn validate(text: &str, delim: Option<u8>, rep: &mut Collector, idx: &LineIndex) {
    let d = delim.unwrap_or_else(|| sniff(text));
    let b = text.as_bytes();
    let mut state = State::FieldStart;
    let mut field = Vec::<u8>::new();
    let mut row: Vec<String> = Vec::new();
    let mut row_start = 0usize;
    let mut quote_start = 0usize;
    let mut bare_quote_warned = false;
    let mut header: Option<Vec<String>> = None;
    let mut rows = 0usize;
    let mut mismatches = 0usize;
    let mut i = 0usize;

    let mut end_row = |row: &mut Vec<String>, row_start: usize, rep: &mut Collector| {
        let blank = row.len() == 1 && row[0].is_empty();
        if blank {
            let (l, _) = idx.pos(row_start);
            rep.warn(l, 1, "blank-line", "blank line");
        } else if let Some(h) = &header {
            rows += 1;
            if row.len() != h.len() {
                mismatches += 1;
                if mismatches <= MAX_ISSUES {
                    let (l, _) = idx.pos(row_start);
                    rep.error(
                        l,
                        1,
                        "columns",
                        format!("row has {} fields, the header has {}", row.len(), h.len()),
                    );
                }
            }
        } else {
            header = Some(std::mem::take(row));
        }
        row.clear();
    };

    while i < b.len() {
        let c = b[i];
        let newline = c == b'\n' || c == b'\r';
        match state {
            State::FieldStart | State::Unquoted if newline || c == d => {
                row.push(String::from_utf8_lossy(&field).into_owned());
                field.clear();
                state = State::FieldStart;
                bare_quote_warned = false;
                if newline {
                    if c == b'\r' && b.get(i + 1) == Some(&b'\n') {
                        i += 1;
                    }
                    end_row(&mut row, row_start, rep);
                    row_start = i + 1;
                }
            }
            State::FieldStart if c == b'"' => {
                state = State::Quoted;
                quote_start = i;
            }
            State::FieldStart | State::Unquoted => {
                if c == b'"' && !bare_quote_warned {
                    let (l, col) = idx.pos(i);
                    rep.warn(
                        l,
                        col,
                        "bare-quote",
                        "quote inside an unquoted field (a space before the opening quote?)",
                    );
                    bare_quote_warned = true;
                }
                field.push(c);
                state = State::Unquoted;
            }
            State::Quoted => {
                if c == b'"' {
                    state = State::AfterQuote;
                } else {
                    field.push(c);
                }
            }
            State::AfterQuote => {
                if c == b'"' {
                    field.push(b'"');
                    state = State::Quoted;
                } else if c == d || newline {
                    state = State::FieldStart;
                    continue; // handle the delimiter or newline as field end
                } else {
                    let (l, col) = idx.pos(i);
                    rep.error(
                        l,
                        col,
                        "after-quote",
                        "unexpected character after a closing quote (escape quotes inside a field as \"\")",
                    );
                    field.push(c);
                    state = State::Unquoted;
                    bare_quote_warned = true;
                }
            }
        }
        i += 1;
    }
    if state == State::Quoted {
        let (l, col) = idx.pos(quote_start);
        rep.error(l, col, "unterminated", "quoted field is never closed");
    }
    // Last row without a trailing newline (an unclosed quote already failed).
    if state != State::Quoted && !(field.is_empty() && row.is_empty() && state != State::AfterQuote)
    {
        row.push(String::from_utf8_lossy(&field).into_owned());
        end_row(&mut row, row_start, rep);
    }

    let header = header.unwrap_or_default();
    rep.stat("Delimiter", delim_name(d));
    rep.stat("Columns", header.len());
    rep.stat("Data rows", rows);
    if mismatches > MAX_ISSUES {
        rep.stat("Rows with wrong field count", mismatches);
    }
    let mut seen = HashSet::new();
    for name in &header {
        if !name.is_empty() && !seen.insert(name.as_str()) {
            rep.warn(
                1,
                1,
                "duplicate-column",
                format!("duplicate column name `{name}`"),
            );
        }
    }
    rep.outline_label = "Columns (first row)".into();
    for name in header {
        rep.outline(if name.is_empty() {
            "(empty)".into()
        } else {
            name
        });
    }
}

/// Parse delimited text into rows of fields for conversion. `delim` is fixed
/// for TSV and sniffed for CSV. Blank lines are skipped. Quoting errors stop
/// the conversion with their position.
pub fn parse_rows(text: &str, delim: Option<u8>) -> Result<Vec<Vec<String>>, FvError> {
    let d = delim.unwrap_or_else(|| sniff(text));
    let idx = LineIndex::new(text);
    let b = text.as_bytes();
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field: Vec<u8> = Vec::new();
    let mut quoted = false;
    let mut after_quote = false;
    let mut quote_start = 0usize;
    let end_row = |row: &mut Vec<String>, rows: &mut Vec<Vec<String>>| {
        if row.len() == 1 && row[0].is_empty() {
            row.clear();
        } else {
            rows.push(std::mem::take(row));
        }
    };
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if quoted {
            if c == b'"' {
                if b.get(i + 1) == Some(&b'"') {
                    field.push(b'"');
                    i += 1;
                } else {
                    quoted = false;
                    after_quote = true;
                }
            } else {
                field.push(c);
            }
        } else if c == d || c == b'\n' || c == b'\r' {
            row.push(String::from_utf8_lossy(&field).into_owned());
            field.clear();
            after_quote = false;
            if c != d {
                if c == b'\r' && b.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
                end_row(&mut row, &mut rows);
            }
        } else if after_quote {
            let (l, col) = idx.pos(i);
            return Err(FvError::Invalid(format!(
                "line {l}, column {col}: unexpected character after a closing quote (escape quotes inside a field as \"\")"
            )));
        } else if c == b'"' && field.is_empty() {
            quoted = true;
            quote_start = i;
        } else {
            field.push(c);
        }
        i += 1;
    }
    if quoted {
        let (l, col) = idx.pos(quote_start);
        return Err(FvError::Invalid(format!(
            "line {l}, column {col}: quoted field is never closed"
        )));
    }
    if !field.is_empty() || !row.is_empty() || after_quote {
        row.push(String::from_utf8_lossy(&field).into_owned());
        end_row(&mut row, &mut rows);
    }
    Ok(rows)
}

/// Turn parsed rows into JSON: an array of objects keyed by the header row,
/// or with `arrays` an array of arrays. Values stay strings. Returns notes on
/// renamed columns and rows of the wrong length.
pub fn rows_to_json(
    mut rows: Vec<Vec<String>>,
    arrays: bool,
) -> Result<(Value, Vec<String>), FvError> {
    if rows.is_empty() {
        return Err(FvError::Invalid("there are no rows to convert".into()));
    }
    let mut notes = vec!["All values are strings, as in the file.".to_string()];
    if arrays {
        let v = rows
            .into_iter()
            .map(|r| Value::Array(r.into_iter().map(Value::String).collect()))
            .collect();
        return Ok((Value::Array(v), notes));
    }
    let raw = rows.remove(0);
    let mut header: Vec<String> = Vec::with_capacity(raw.len());
    let mut renamed = 0usize;
    for (i, name) in raw.into_iter().enumerate() {
        let base = if name.trim().is_empty() {
            renamed += 1;
            format!("column {}", i + 1)
        } else {
            name
        };
        let mut key = base.clone();
        let mut n = 2;
        while header.contains(&key) {
            key = format!("{base}_{n}");
            n += 1;
        }
        if key != base {
            renamed += 1;
        }
        header.push(key);
    }
    let (mut short, mut long) = (0usize, 0usize);
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        if r.len() < header.len() {
            short += 1;
        } else if r.len() > header.len() {
            long += 1;
        }
        let mut m = Map::new();
        for (i, key) in header.iter().enumerate() {
            m.insert(
                key.clone(),
                r.get(i).cloned().map_or(Value::Null, Value::String),
            );
        }
        for (i, v) in r.into_iter().enumerate().skip(header.len()) {
            m.insert(format!("column {}", i + 1), Value::String(v));
        }
        out.push(Value::Object(m));
    }
    if renamed > 0 {
        notes.push(format!(
            "{renamed} empty or repeated column name{} got a new key (column N, or name_2).",
            if renamed == 1 { "" } else { "s" }
        ));
    }
    if short > 0 {
        notes.push(format!(
            "{short} row{} had fewer fields than the header; the missing values are null.",
            if short == 1 { "" } else { "s" }
        ));
    }
    if long > 0 {
        notes.push(format!(
            "{long} row{} had more fields than the header; the extra values use keys \"column N\".",
            if long == 1 { "" } else { "s" }
        ));
    }
    Ok((Value::Array(out), notes))
}

/// Text for one cell: strings as they are, null empty, nested values as
/// compact JSON.
fn cell_text(v: &Value, nested: &mut bool) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(_) | Value::Number(_) => v.to_string(),
        Value::Array(_) | Value::Object(_) => {
            *nested = true;
            v.to_string()
        }
    }
}

/// Turn JSON data into rows: an array of objects (header from the union of
/// keys, in first-seen order), an array of arrays, an array of plain values
/// or a single object.
pub fn json_to_rows(v: &Value) -> Result<(Vec<Vec<String>>, Vec<String>), FvError> {
    let mut notes = Vec::new();
    let mut nested = false;
    let single;
    let items: &[Value] = match v {
        Value::Array(a) => a,
        Value::Object(_) => {
            notes.push("A single object was written as one row.".to_string());
            single = [v.clone()];
            &single
        }
        _ => {
            return Err(FvError::Unsupported(
                "CSV needs an array of objects or arrays, not a single value".into(),
            ));
        }
    };
    if items.is_empty() {
        return Err(FvError::Invalid("the array is empty".into()));
    }
    let rows = if items.iter().all(Value::is_array) {
        items
            .iter()
            .map(|r| {
                r.as_array()
                    .map(|a| a.iter().map(|c| cell_text(c, &mut nested)).collect())
                    .unwrap_or_default()
            })
            .collect()
    } else if items.iter().all(Value::is_object) {
        let mut header: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for it in items {
            for k in it.as_object().into_iter().flat_map(|m| m.keys()) {
                if seen.insert(k.as_str()) {
                    header.push(k.clone());
                    if header.len() > MAX_COLUMNS {
                        return Err(FvError::Unsupported(format!(
                            "more than {MAX_COLUMNS} distinct keys; that is too many columns for CSV"
                        )));
                    }
                }
            }
        }
        let mut rows = Vec::with_capacity(items.len() + 1);
        rows.push(header.clone());
        let mut missing = false;
        for it in items {
            let m = it.as_object();
            rows.push(
                header
                    .iter()
                    .map(|k| match m.and_then(|m| m.get(k)) {
                        Some(c) => cell_text(c, &mut nested),
                        None => {
                            missing = true;
                            String::new()
                        }
                    })
                    .collect(),
            );
        }
        if missing {
            notes.push("Some objects lack some keys; those cells are empty.".to_string());
        }
        rows
    } else if items.iter().all(|i| !i.is_array() && !i.is_object()) {
        let mut rows = vec![vec!["value".to_string()]];
        rows.extend(items.iter().map(|c| vec![cell_text(c, &mut nested)]));
        rows
    } else {
        return Err(FvError::Unsupported(
            "the array mixes objects, arrays and plain values; CSV needs one kind".into(),
        ));
    };
    if nested {
        notes
            .push("Nested objects and arrays were written as JSON text in their cell.".to_string());
    }
    Ok((rows, notes))
}

/// Write rows as delimited text. Cells that a spreadsheet would run as a
/// formula (starting with =, +, -, @, tab or CR, and not a number) get a
/// leading apostrophe. Returns the text and how many cells were changed.
pub fn write_rows(rows: &[Vec<String>], d: u8) -> (String, usize) {
    let delim = d as char;
    let mut guarded = 0usize;
    let mut out = String::new();
    for r in rows {
        let line: Vec<String> = r
            .iter()
            .map(|c| {
                let risky = c.starts_with(['=', '+', '-', '@', '\t', '\r'])
                    && c.trim().parse::<f64>().is_err();
                let cell = if risky {
                    guarded += 1;
                    format!("'{c}")
                } else {
                    c.clone()
                };
                if cell.contains([delim, '"', '\n', '\r']) {
                    format!("\"{}\"", cell.replace('"', "\"\""))
                } else {
                    cell
                }
            })
            .collect();
        out.push_str(&line.join(&delim.to_string()));
        out.push('\n');
    }
    (out, guarded)
}

#[cfg(test)]
mod tests {
    use super::super::core::{Format, Options, Validation, validate as run};
    use super::{json_to_rows, parse_rows, rows_to_json, write_rows};
    use serde_json::Value;

    fn csv(t: &str) -> Validation {
        run(t, Format::Csv, &Options::default()).unwrap()
    }

    #[test]
    fn valid_csv_with_quotes_and_newlines() {
        let v = csv("name,note\r\n\"a\",\"multi\nline \"\"q\"\"\"\nb,c\n");
        assert!(v.valid, "{:?}", v.issues);
        assert_eq!(v.outline, vec!["name", "note"]);
        assert!(
            v.summary
                .iter()
                .any(|s| s.label == "Data rows" && s.value == "2")
        );
    }

    #[test]
    fn column_mismatch_position() {
        let v = csv("a,b,c\n1,2,3\n4,5\n");
        assert!(!v.valid);
        assert_eq!((v.issues[0].line, v.issues[0].rule), (3, "columns"));
    }

    #[test]
    fn unterminated_and_after_quote() {
        let v = csv("a,b\n\"x,y\n");
        assert_eq!(v.issues.last().unwrap().rule, "unterminated");
        let v = csv("a,b\n\"x\"y,z\n");
        assert_eq!(v.issues[0].rule, "after-quote");
        assert_eq!((v.issues[0].line, v.issues[0].column), (2, 4));
    }

    #[test]
    fn bare_quote_warns() {
        let v = csv("a,b\n1, \"2\"\n");
        assert!(v.valid);
        assert_eq!(v.issues[0].rule, "bare-quote");
    }

    #[test]
    fn sniffs_semicolons_and_tsv() {
        let v = csv("a;b\n1;2\n");
        assert!(v.summary.iter().any(|s| s.value == "semicolon"));
        let v = run("a\tb\n1\t2\t3\n", Format::Tsv, &Options::default()).unwrap();
        assert!(!v.valid);
    }

    #[test]
    fn blank_lines_and_duplicate_columns() {
        let v = csv("a,a\n\n1,2\n");
        let r: Vec<_> = v.issues.iter().map(|i| i.rule).collect();
        assert!(r.contains(&"blank-line") && r.contains(&"duplicate-column"));
    }

    #[test]
    fn csv_to_json_objects_and_arrays() {
        let rows = parse_rows(
            "name,ip\r\n\"fw, 1\",192.0.2.1\n\nsw,\"a \"\"b\"\"\"\n",
            None,
        )
        .unwrap();
        assert_eq!(
            rows,
            vec![
                vec!["name", "ip"],
                vec!["fw, 1", "192.0.2.1"],
                vec!["sw", "a \"b\""]
            ]
        );
        let (v, _) = rows_to_json(rows.clone(), false).unwrap();
        assert_eq!(v[0]["name"], "fw, 1");
        assert_eq!(v[1]["ip"], "a \"b\"");
        let (a, _) = rows_to_json(rows, true).unwrap();
        assert_eq!(a[0][1], "ip");
        assert_eq!(a.as_array().unwrap().len(), 3);
    }

    #[test]
    fn csv_header_problems_are_noted() {
        let rows = parse_rows("a,,a\n1,2,3,4\n5\n", None).unwrap();
        let (v, notes) = rows_to_json(rows, false).unwrap();
        let keys: Vec<_> = v[0].as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["a", "column 2", "a_2", "column 4"]);
        assert!(v[1]["column 2"].is_null());
        assert_eq!(notes.len(), 4);
    }

    #[test]
    fn csv_quote_errors() {
        assert!(
            parse_rows("a,b\n\"x\"y,1\n", None)
                .unwrap_err()
                .to_string()
                .contains("line 2")
        );
        assert!(
            parse_rows("a,b\n\"open,1\n", None)
                .unwrap_err()
                .to_string()
                .contains("never closed")
        );
        assert!(rows_to_json(vec![], false).is_err());
        assert_eq!(
            parse_rows("a\tb\n1\t2", Some(b'\t')).unwrap()[1],
            ["1", "2"]
        );
    }

    #[test]
    fn json_to_csv_union_nested_and_formulas() {
        let v: Value = serde_json::from_str(
            r#"[{"host":"fw1","port":443,"tags":["a"]},{"host":"=cmd()","note":"-x","port":-5}]"#,
        )
        .unwrap();
        let (rows, notes) = json_to_rows(&v).unwrap();
        assert_eq!(rows[0], ["host", "port", "tags", "note"]);
        assert_eq!(rows[1], ["fw1", "443", "[\"a\"]", ""]);
        let (text, guarded) = write_rows(&rows, b',');
        assert_eq!(guarded, 2);
        assert!(text.contains("'=cmd()"));
        assert!(text.contains(",-5,"));
        assert!(text.contains("\"[\"\"a\"\"]\""));
        assert_eq!(notes.len(), 2);
    }

    #[test]
    fn json_to_csv_shapes() {
        let arr: Value = serde_json::from_str("[[1,2],[3,null]]").unwrap();
        assert_eq!(json_to_rows(&arr).unwrap().0[1], ["3", ""]);
        let scalars: Value = serde_json::from_str("[1,\"x\"]").unwrap();
        assert_eq!(json_to_rows(&scalars).unwrap().0[0], ["value"]);
        let obj: Value = serde_json::from_str("{\"a\":1}").unwrap();
        assert_eq!(json_to_rows(&obj).unwrap().0, vec![vec!["a"], vec!["1"]]);
        assert!(json_to_rows(&serde_json::from_str("[1,{}]").unwrap()).is_err());
        assert!(json_to_rows(&serde_json::from_str("[]").unwrap()).is_err());
        assert!(json_to_rows(&Value::from(3)).is_err());
    }
}
