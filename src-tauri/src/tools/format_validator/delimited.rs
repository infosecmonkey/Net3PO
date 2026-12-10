//! CSV and TSV per RFC 4180: quoting rules and a consistent column count.
//! A small state machine, so every problem has an exact position.

use std::collections::HashSet;

use super::core::{Collector, LineIndex, MAX_ISSUES};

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

#[cfg(test)]
mod tests {
    use super::super::core::{Format, Options, Validation, validate as run};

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
}
