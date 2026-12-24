//! Shared types for the format validator: formats, issues, the result
//! collector, line/column mapping, format detection and the dispatch for
//! validation, pretty-printing, minifying and conversion. No Tauri types here.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use super::{delimited, ini, json, toml_fmt, xml, yaml};

/// Cap on the text the validator accepts, pasted or read from a file.
pub const MAX_INPUT_BYTES: usize = 20 * 1024 * 1024;

/// Issues kept per run. Past this the list says it was cut.
pub const MAX_ISSUES: usize = 500;

/// Deepest nesting accepted for YAML and XML, and for converted data.
pub const MAX_DEPTH: usize = 512;

/// Entries kept in the structure outline.
pub const MAX_OUTLINE: usize = 200;

/// Bytes of the input looked at when sniffing the format.
const SNIFF_BYTES: usize = 64 * 1024;

/// Errors returned to the UI.
#[derive(Debug, Error)]
pub enum FvError {
    #[error("input is too large ({size} bytes, limit {limit})")]
    TooLarge { size: usize, limit: usize },
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Unsupported(String),
}

/// Text formats the validator understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Format {
    Yaml,
    Json,
    /// JSON with `//` and `/* */` comments and trailing commas (VS Code style).
    Jsonc,
    Toml,
    Xml,
    Csv,
    Tsv,
    Ini,
    /// Dotenv files (`KEY=value`).
    Env,
}

impl Format {
    /// Display name for messages.
    pub fn label(self) -> &'static str {
        match self {
            Format::Yaml => "YAML",
            Format::Json => "JSON",
            Format::Jsonc => "JSON with comments",
            Format::Toml => "TOML",
            Format::Xml => "XML",
            Format::Csv => "CSV",
            Format::Tsv => "TSV",
            Format::Ini => "INI",
            Format::Env => ".env",
        }
    }
}

/// How serious an issue is. Only errors make a document invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// One finding, at a 1-based line and column (columns count characters).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Issue {
    pub severity: Severity,
    pub line: usize,
    pub column: usize,
    pub message: String,
    /// Short machine name of the check, such as `duplicate-key`.
    pub rule: &'static str,
}

/// A label and value shown in the summary.
#[derive(Debug, Clone, Serialize)]
pub struct SummaryItem {
    pub label: String,
    pub value: String,
}

/// Result of validating one text.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Validation {
    pub format: Format,
    /// True when there are no errors (warnings are allowed).
    pub valid: bool,
    pub errors: usize,
    pub warnings: usize,
    pub issues: Vec<Issue>,
    /// True when more than [`MAX_ISSUES`] issues were found.
    pub truncated: bool,
    pub summary: Vec<SummaryItem>,
    /// Top-level keys, sections, columns or child elements.
    pub outline: Vec<String>,
    /// What the outline lists, such as "Top-level keys".
    pub outline_label: String,
    pub lines: usize,
}

/// Optional checks.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
    /// YAML: warn on plain values that some parsers read as another type.
    pub type_warnings: bool,
    /// YAML: warn when indentation steps differ through the file.
    pub indent_warnings: bool,
    /// Warn on trailing spaces and tabs.
    pub trailing_spaces: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            type_warnings: true,
            indent_warnings: true,
            trailing_spaces: false,
        }
    }
}

/// Collects issues and summary data while a validator runs.
#[derive(Debug, Default)]
pub struct Collector {
    issues: Vec<Issue>,
    pub summary: Vec<SummaryItem>,
    pub outline: Vec<String>,
    pub outline_label: String,
    /// Count of issues dropped past the cap.
    dropped: usize,
}

impl Collector {
    /// Record an issue. Positions are 1-based; 0 is clamped to 1.
    pub fn push(
        &mut self,
        severity: Severity,
        line: usize,
        column: usize,
        rule: &'static str,
        message: impl Into<String>,
    ) {
        // Keep a little headroom past the cap so sorting still shows the
        // earliest lines; anything beyond is only counted.
        if self.issues.len() >= MAX_ISSUES * 4 {
            self.dropped += 1;
            return;
        }
        self.issues.push(Issue {
            severity,
            line: line.max(1),
            column: column.max(1),
            message: message.into(),
            rule,
        });
    }

    pub fn error(&mut self, line: usize, col: usize, rule: &'static str, msg: impl Into<String>) {
        self.push(Severity::Error, line, col, rule, msg);
    }

    pub fn warn(&mut self, line: usize, col: usize, rule: &'static str, msg: impl Into<String>) {
        self.push(Severity::Warning, line, col, rule, msg);
    }

    pub fn info(&mut self, line: usize, col: usize, rule: &'static str, msg: impl Into<String>) {
        self.push(Severity::Info, line, col, rule, msg);
    }

    /// Lines that already carry an error, to avoid repeating a finding.
    pub fn error_lines(&self) -> Vec<usize> {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .map(|i| i.line)
            .collect()
    }

    pub fn stat(&mut self, label: &str, value: impl ToString) {
        self.summary.push(SummaryItem {
            label: label.to_string(),
            value: value.to_string(),
        });
    }

    /// Add an outline entry unless the outline is full.
    pub fn outline(&mut self, entry: impl Into<String>) {
        if self.outline.len() < MAX_OUTLINE {
            self.outline.push(entry.into());
        }
    }

    fn finish(mut self, format: Format, lines: usize) -> Validation {
        self.issues.sort_by_key(|i| (i.line, i.column, i.severity));
        let errors = self
            .issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .count();
        let warnings = self
            .issues
            .iter()
            .filter(|i| i.severity == Severity::Warning)
            .count();
        let truncated = self.issues.len() > MAX_ISSUES || self.dropped > 0;
        self.issues.truncate(MAX_ISSUES);
        Validation {
            format,
            valid: errors == 0,
            errors,
            warnings,
            issues: self.issues,
            truncated,
            summary: self.summary,
            outline: self.outline,
            outline_label: self.outline_label,
            lines,
        }
    }
}

/// Maps byte offsets to 1-based line and character column.
pub struct LineIndex<'a> {
    text: &'a str,
    starts: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    pub fn new(text: &'a str) -> Self {
        let mut starts = vec![0];
        starts.extend(
            text.bytes()
                .enumerate()
                .filter(|&(_, b)| b == b'\n')
                .map(|(i, _)| i + 1),
        );
        LineIndex { text, starts }
    }

    /// Number of lines (a trailing newline does not start a new line).
    pub fn line_count(&self) -> usize {
        if self.text.is_empty() {
            0
        } else if self.text.ends_with('\n') {
            self.starts.len() - 1
        } else {
            self.starts.len()
        }
    }

    /// 1-based line and column for a byte offset (clamped to the text).
    pub fn pos(&self, offset: usize) -> (usize, usize) {
        let mut offset = offset.min(self.text.len());
        while !self.text.is_char_boundary(offset) {
            offset -= 1;
        }
        let line = self.starts.partition_point(|&s| s <= offset);
        let start = self.starts[line - 1];
        let col = self.text[start..offset].chars().count() + 1;
        (line, col)
    }

    /// Byte offset of a 1-based line and 1-based byte column.
    pub fn offset_of(&self, line: usize, byte_col: usize) -> usize {
        let start = self
            .starts
            .get(line.saturating_sub(1))
            .copied()
            .unwrap_or(self.text.len());
        (start + byte_col.saturating_sub(1)).min(self.text.len())
    }
}

fn check_size(text: &str) -> Result<(), FvError> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(FvError::TooLarge {
            size: text.len(),
            limit: MAX_INPUT_BYTES,
        });
    }
    Ok(())
}

/// Strip a leading byte order mark, which most parsers reject.
fn strip_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// Validate `text` as `format`.
pub fn validate(text: &str, format: Format, opts: &Options) -> Result<Validation, FvError> {
    check_size(text)?;
    let had_bom = text.starts_with('\u{feff}');
    // The BOM is one character wide; leaving it out keeps columns honest.
    let body = strip_bom(text);
    let idx = LineIndex::new(body);
    let mut rep = Collector::default();
    if had_bom {
        rep.info(1, 1, "bom", "file starts with a UTF-8 byte order mark");
    }
    if body.trim().is_empty() {
        rep.info(1, 1, "empty", "document is empty");
        return Ok(rep.finish(format, idx.line_count()));
    }
    match format {
        Format::Yaml => yaml::validate(body, opts, &mut rep),
        Format::Json => json::validate(body, false, &mut rep, &idx),
        Format::Jsonc => json::validate(body, true, &mut rep, &idx),
        Format::Toml => toml_fmt::validate(body, &mut rep, &idx),
        Format::Xml => xml::validate(body, &mut rep, &idx),
        Format::Csv => delimited::validate(body, None, &mut rep, &idx),
        Format::Tsv => delimited::validate(body, Some(b'\t'), &mut rep, &idx),
        Format::Ini => ini::validate_ini(body, &mut rep),
        Format::Env => ini::validate_env(body, &mut rep),
    }
    if opts.trailing_spaces && format != Format::Yaml {
        trailing_space_warnings(body, &mut rep, &[]);
    }
    Ok(rep.finish(format, idx.line_count()))
}

/// Warn on lines that end in spaces or tabs, except the listed 1-based lines.
pub fn trailing_space_warnings(text: &str, rep: &mut Collector, skip: &[bool]) {
    for (i, line) in text.lines().enumerate() {
        if skip.get(i + 1).copied().unwrap_or(false) {
            continue;
        }
        let trimmed = line.trim_end_matches([' ', '\t']);
        if trimmed.len() != line.len() && !trimmed.is_empty() {
            rep.warn(
                i + 1,
                trimmed.chars().count() + 1,
                "trailing-space",
                "trailing whitespace",
            );
        }
    }
}

/// Result of a pretty-print, minify or conversion.
#[derive(Debug, Clone, Serialize)]
pub struct Transformed {
    pub text: String,
    /// What was lost or changed, such as dropped comments.
    pub note: Option<String>,
}

/// Indent unit for output: 0 means a tab, otherwise that many spaces (1 to 8).
fn indent_unit(indent: u8) -> String {
    match indent {
        0 => "\t".into(),
        n => " ".repeat(usize::from(n.min(8))),
    }
}

/// Pretty-print `text` in its own format.
pub fn format_text(text: &str, format: Format, indent: u8) -> Result<Transformed, FvError> {
    check_size(text)?;
    let text = strip_bom(text);
    match format {
        Format::Json | Format::Jsonc => {
            let v = json::parse(text, format == Format::Jsonc)?;
            Ok(Transformed {
                text: json::to_pretty(&v, &indent_unit(indent)) + "\n",
                note: (format == Format::Jsonc && json::has_comments(text))
                    .then(|| "Comments were removed.".to_string()),
            })
        }
        Format::Yaml => {
            let docs = yaml::to_json(text)?;
            Ok(Transformed {
                text: yaml::emit_docs(&docs, yaml_indent(indent)),
                note: Some(
                    "Rebuilt from the parsed data: comments are dropped and anchors are expanded."
                        .into(),
                ),
            })
        }
        Format::Toml => Ok(Transformed {
            text: toml_fmt::pretty(text)?,
            note: Some("Rebuilt from the parsed data: comments are dropped.".into()),
        }),
        Format::Xml => Ok(Transformed {
            text: xml::reformat(text, Some(indent))?,
            note: Some("Whitespace around text content is trimmed.".into()),
        }),
        _ => Err(FvError::Unsupported(format!(
            "pretty-print is not available for {}",
            format.label()
        ))),
    }
}

fn yaml_indent(indent: u8) -> usize {
    // Tabs are not allowed in YAML indentation.
    match indent {
        0 => 2,
        n => usize::from(n.clamp(2, 8)),
    }
}

/// Collapse `text` to its smallest form (JSON and XML).
pub fn minify(text: &str, format: Format) -> Result<Transformed, FvError> {
    check_size(text)?;
    let text = strip_bom(text);
    match format {
        Format::Json | Format::Jsonc => {
            let v = json::parse(text, format == Format::Jsonc)?;
            Ok(Transformed {
                text: v.to_string(),
                note: None,
            })
        }
        Format::Xml => Ok(Transformed {
            text: xml::reformat(text, None)?,
            note: Some("Whitespace around text content is trimmed.".into()),
        }),
        _ => Err(FvError::Unsupported(format!(
            "minify is not available for {}",
            format.label()
        ))),
    }
}

/// Largest converted output. CSV to JSON repeats every key per row, so the
/// output can be several times the input.
pub const MAX_OUTPUT_BYTES: usize = 4 * MAX_INPUT_BYTES;

/// Parse a data format into JSON values (one per YAML document), with notes
/// on what the conversion changed.
fn to_data(text: &str, format: Format, arrays: bool) -> Result<(Vec<Value>, Vec<String>), FvError> {
    match format {
        Format::Yaml => Ok((yaml::to_json(text)?, vec!["Comments are dropped.".into()])),
        Format::Json | Format::Jsonc => {
            let notes = if json::has_comments(text) {
                vec!["Comments are dropped.".into()]
            } else {
                Vec::new()
            };
            Ok((vec![json::parse(text, format == Format::Jsonc)?], notes))
        }
        Format::Toml => Ok((vec![toml_fmt::to_json(text)?], vec!["Comments are dropped.".into()])),
        Format::Csv | Format::Tsv => {
            let delim = (format == Format::Tsv).then_some(b'\t');
            let (v, notes) = delimited::rows_to_json(delimited::parse_rows(text, delim)?, arrays)?;
            Ok((vec![v], notes))
        }
        Format::Xml => Ok((
            vec![xml::to_json(text)?],
            vec![
                "Attributes are @name, element text is #text when the element also has attributes or children, repeated elements are arrays (a single child is not), and all values are strings. Comments are dropped."
                    .into(),
            ],
        )),
        _ => Err(FvError::Unsupported(format!(
            "conversion from {} is not supported",
            format.label()
        ))),
    }
}

/// Convert between YAML, JSON and TOML, from CSV, TSV and XML, and to CSV
/// and TSV. `arrays` makes CSV and TSV rows arrays instead of objects keyed
/// by the header.
pub fn convert(
    text: &str,
    from: Format,
    to: Format,
    indent: u8,
    arrays: bool,
) -> Result<Transformed, FvError> {
    check_size(text)?;
    let text = strip_bom(text);
    let (docs, mut notes) = to_data(text, from, arrays)?;
    let out = match to {
        Format::Json => {
            let unit = indent_unit(indent);
            if docs.len() == 1 {
                json::to_pretty(&docs[0], &unit) + "\n"
            } else {
                notes.push(format!(
                    "{} YAML documents were wrapped in one JSON array.",
                    docs.len()
                ));
                json::to_pretty(&Value::Array(docs), &unit) + "\n"
            }
        }
        Format::Yaml => yaml::emit_docs(&docs, yaml_indent(indent)),
        Format::Toml => {
            if docs.len() != 1 {
                return Err(FvError::Unsupported(format!(
                    "TOML holds one document; this input has {}",
                    docs.len()
                )));
            }
            toml_fmt::from_json(&docs[0])?
        }
        Format::Csv | Format::Tsv => {
            let data = if docs.len() == 1 {
                docs.into_iter().next().unwrap_or(Value::Null)
            } else {
                notes.push(format!(
                    "{} YAML documents became one row each.",
                    docs.len()
                ));
                Value::Array(docs)
            };
            let (rows, more) = delimited::json_to_rows(&data)?;
            notes.extend(more);
            let (text, guarded) =
                delimited::write_rows(&rows, if to == Format::Tsv { b'\t' } else { b',' });
            if guarded > 0 {
                notes.push(format!(
                    "{guarded} cell{} starting with =, +, -, @ or a tab got a leading ' so a spreadsheet shows it as text instead of running it as a formula.",
                    if guarded == 1 { "" } else { "s" }
                ));
            }
            text
        }
        _ => {
            return Err(FvError::Unsupported(format!(
                "conversion to {} is not supported",
                to.label()
            )));
        }
    };
    if out.len() > MAX_OUTPUT_BYTES {
        return Err(FvError::TooLarge {
            size: out.len(),
            limit: MAX_OUTPUT_BYTES,
        });
    }
    Ok(Transformed {
        text: out,
        note: (!notes.is_empty()).then(|| notes.join(" ")),
    })
}

/// Guess the format from a file name, then from the content.
pub fn detect(text: &str, file_name: Option<&str>) -> Format {
    if let Some(f) = file_name.and_then(detect_by_name) {
        return f;
    }
    let mut end = text.len().min(SNIFF_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    detect_by_content(strip_bom(&text[..end]))
}

fn detect_by_name(name: &str) -> Option<Format> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let lower = base.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") || lower.ends_with(".env") {
        return Some(Format::Env);
    }
    if lower == "cargo.lock" || lower == "poetry.lock" || lower == "uv.lock" {
        return Some(Format::Toml);
    }
    let ext = lower.rsplit_once('.').map(|(_, e)| e)?;
    Some(match ext {
        "yaml" | "yml" => Format::Yaml,
        "json" | "geojson" | "har" | "webmanifest" => Format::Json,
        "jsonc" | "code-workspace" => Format::Jsonc,
        "toml" => Format::Toml,
        "xml" | "xsd" | "xsl" | "xslt" | "svg" | "plist" | "wsdl" | "rss" | "atom" | "xaml"
        | "csproj" | "vbproj" | "nuspec" | "resx" | "xhtml" => Format::Xml,
        "csv" => Format::Csv,
        "tsv" | "tab" => Format::Tsv,
        "ini" | "cfg" | "inf" | "conf" => Format::Ini,
        _ => return None,
    })
}

fn significant_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
}

fn is_section_header(line: &str) -> bool {
    line.len() > 2
        && line.starts_with('[')
        && line.ends_with(']')
        && !line[1..line.len() - 1].contains(['"', ',', '{', '['])
}

fn is_env_line(line: &str) -> bool {
    let l = line.strip_prefix("export ").unwrap_or(line);
    match l.split_once('=') {
        Some((k, _)) => ini::is_env_key(k),
        None => false,
    }
}

fn detect_by_content(text: &str) -> Format {
    let t = text.trim_start();
    if t.starts_with('<') {
        return Format::Xml;
    }
    if t.starts_with("//") || t.starts_with("/*") {
        return Format::Jsonc;
    }
    let first = t.lines().next().unwrap_or("").trim();
    if t.starts_with('{') || (t.starts_with('[') && !is_section_header(first)) {
        return if json::has_comments(t) {
            Format::Jsonc
        } else {
            Format::Json
        };
    }
    if first == "---" || first.starts_with("%YAML") {
        return Format::Yaml;
    }
    let lines: Vec<&str> = significant_lines(t).take(200).collect();
    if lines.is_empty() {
        return Format::Yaml;
    }
    let has_sections = lines.iter().any(|l| is_section_header(l));
    let has_equals = lines.iter().any(|l| l.contains('='));
    if has_sections || has_equals {
        if toml::from_str::<toml::Table>(t).is_ok() && has_equals {
            return Format::Toml;
        }
        if !has_sections && lines.iter().all(|l| is_env_line(l)) {
            return Format::Env;
        }
        let ini_like = lines
            .iter()
            .all(|l| is_section_header(l) || l.contains('=') || l.contains(':'));
        if has_sections && ini_like {
            return Format::Ini;
        }
    }
    let sample: Vec<&str> = t.lines().filter(|l| !l.trim().is_empty()).take(5).collect();
    if sample.len() >= 2 {
        let consistent = |c: char| {
            let n = sample[0].matches(c).count();
            n > 0 && sample.iter().all(|l| l.matches(c).count() == n)
        };
        if consistent('\t') {
            return Format::Tsv;
        }
        if consistent(',') && !sample.iter().any(|l| l.contains(": ")) {
            return Format::Csv;
        }
    }
    Format::Yaml
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_index_maps_offsets() {
        let idx = LineIndex::new("ab\ncdé\nx");
        assert_eq!(idx.pos(0), (1, 1));
        assert_eq!(idx.pos(3), (2, 1));
        assert_eq!(idx.pos(7), (2, 4)); // after the two-byte é
        assert_eq!(idx.pos(8), (3, 1));
        assert_eq!(idx.pos(99), (3, 2));
        assert_eq!(idx.line_count(), 3);
        assert_eq!(LineIndex::new("a\n").line_count(), 1);
    }

    #[test]
    fn detects_by_name() {
        assert_eq!(detect("", Some("/x/compose.yml")), Format::Yaml);
        assert_eq!(detect("", Some("C:\\a\\settings.jsonc")), Format::Jsonc);
        assert_eq!(detect("", Some("Cargo.lock")), Format::Toml);
        assert_eq!(detect("", Some(".env.local")), Format::Env);
        assert_eq!(detect("", Some("data.TSV")), Format::Tsv);
    }

    #[test]
    fn detects_by_content() {
        assert_eq!(detect("{\"a\": 1}", None), Format::Json);
        assert_eq!(detect("// c\n{\"a\": 1}", None), Format::Jsonc);
        assert_eq!(detect("{\n // c\n\"a\": 1}", None), Format::Jsonc);
        assert_eq!(detect("[1, 2]", None), Format::Json);
        assert_eq!(detect("<?xml version=\"1.0\"?><a/>", None), Format::Xml);
        assert_eq!(detect("---\na: 1\n", None), Format::Yaml);
        assert_eq!(detect("name: web\nport: 80\n", None), Format::Yaml);
        assert_eq!(
            detect("[server]\nhost = \"example.com\"\n", None),
            Format::Toml
        );
        assert_eq!(detect("[server]\nhost = example.com\n", None), Format::Ini);
        assert_eq!(detect("DB_HOST=db\nDB_PORT=5432\n", None), Format::Env);
        assert_eq!(detect("a,b,c\n1,2,3\n", None), Format::Csv);
        assert_eq!(detect("a\tb\n1\t2\n", None), Format::Tsv);
    }

    #[test]
    fn rejects_oversized_input() {
        let big = "a".repeat(MAX_INPUT_BYTES + 1);
        assert!(matches!(
            validate(&big, Format::Yaml, &Options::default()),
            Err(FvError::TooLarge { .. })
        ));
    }

    #[test]
    fn empty_input_is_valid_with_info() {
        let v = validate("  \n", Format::Json, &Options::default()).unwrap();
        assert!(v.valid);
        assert_eq!(v.issues[0].rule, "empty");
    }

    #[test]
    fn bom_is_reported_not_fatal() {
        let v = validate("\u{feff}{\"a\":1}", Format::Json, &Options::default()).unwrap();
        assert!(v.valid);
        assert!(v.issues.iter().any(|i| i.rule == "bom"));
    }

    #[test]
    fn trailing_spaces_optional() {
        let mut o = Options::default();
        let v = validate("a=1  \n", Format::Ini, &o).unwrap();
        assert!(v.issues.is_empty());
        o.trailing_spaces = true;
        let v = validate("a=1  \n", Format::Ini, &o).unwrap();
        assert_eq!(v.issues[0].rule, "trailing-space");
        assert_eq!(v.issues[0].column, 4);
    }

    #[test]
    fn converts_yaml_json_toml() {
        let out = convert("a: 1\nb: [x, z]\n", Format::Yaml, Format::Json, 2, false).unwrap();
        assert_eq!(
            out.text,
            "{\n  \"a\": 1,\n  \"b\": [\n    \"x\",\n    \"z\"\n  ]\n}\n"
        );
        let back = convert(&out.text, Format::Json, Format::Yaml, 2, false).unwrap();
        assert_eq!(back.text, "a: 1\nb:\n  - x\n  - z\n");
        let t = convert("a: 1\ns:\n  k: v\n", Format::Yaml, Format::Toml, 2, false).unwrap();
        assert!(t.text.contains("a = 1"));
        assert!(t.text.contains("[s]"));
        let j = convert(
            "x = 2\n[t]\ny = \"z\"\n",
            Format::Toml,
            Format::Json,
            0,
            false,
        )
        .unwrap();
        assert_eq!(
            j.text,
            "{\n\t\"x\": 2,\n\t\"t\": {\n\t\t\"y\": \"z\"\n\t}\n}\n"
        );
    }

    #[test]
    fn multi_doc_yaml_to_json_is_an_array() {
        let out = convert("a: 1\n---\nb: 2\n", Format::Yaml, Format::Json, 2, false).unwrap();
        let v: Value = serde_json::from_str(&out.text).unwrap();
        assert_eq!(v, serde_json::json!([{"a": 1}, {"b": 2}]));
        assert!(out.note.unwrap().contains("2 YAML documents"));
        assert!(convert("a: 1\n---\nb: 2\n", Format::Yaml, Format::Toml, 2, false).is_err());
    }

    #[test]
    fn toml_rejects_null() {
        let e = convert("{\"a\": null}", Format::Json, Format::Toml, 2, false).unwrap_err();
        assert!(e.to_string().contains("null"));
    }

    #[test]
    fn format_and_minify_json() {
        let f = format_text("{\"a\":[1,2]}", Format::Json, 4).unwrap();
        assert_eq!(f.text, "{\n    \"a\": [\n        1,\n        2\n    ]\n}\n");
        let m = minify("{ \"a\" : [ 1 , 2 ] }", Format::Json).unwrap();
        assert_eq!(m.text, "{\"a\":[1,2]}");
        let c = format_text("{\n// x\n\"a\": 1,\n}", Format::Jsonc, 2).unwrap();
        assert_eq!(c.text, "{\n  \"a\": 1\n}\n");
        assert!(c.note.is_some());
        assert!(format_text("a,b", Format::Csv, 2).is_err());
    }

    #[test]
    fn converts_csv_xml_and_to_csv() {
        let j = convert("host,port\nfw1,443\n", Format::Csv, Format::Json, 2, false).unwrap();
        assert!(j.text.contains("\"host\": \"fw1\""));
        assert!(j.note.unwrap().contains("strings"));
        let a = convert("host\tport\nfw1\t443\n", Format::Tsv, Format::Json, 0, true).unwrap();
        assert!(a.text.contains("\"port\""));
        let y = convert("host,port\nfw1,443\n", Format::Csv, Format::Yaml, 2, false).unwrap();
        assert!(y.text.contains("host: fw1"));
        let c = convert(
            "[{\"a\":1,\"b\":\"x,y\"}]",
            Format::Json,
            Format::Csv,
            2,
            false,
        )
        .unwrap();
        assert_eq!(c.text, "a,b\n1,\"x,y\"\n");
        assert!(c.note.is_none());
        let t = convert("- a: 1\n- a: 2\n", Format::Yaml, Format::Tsv, 2, false).unwrap();
        assert_eq!(t.text, "a\n1\n2\n");
        let x = convert(
            "<r><i>1</i><i>2</i></r>",
            Format::Xml,
            Format::Json,
            2,
            false,
        )
        .unwrap();
        assert!(x.text.contains("\"i\": ["));
        assert!(convert("a,b\n1,2\n", Format::Csv, Format::Toml, 2, false).is_err());
        assert!(convert("a,b\n\"1,2\n", Format::Csv, Format::Json, 2, false).is_err());
    }

    #[test]
    fn invalid_source_does_not_convert() {
        assert!(convert("a: [1, 2", Format::Yaml, Format::Json, 2, false).is_err());
        assert!(format_text("{\"a\":", Format::Json, 2).is_err());
    }
}
