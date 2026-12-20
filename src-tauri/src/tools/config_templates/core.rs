//! Config Templates: render a Jinja template once per row of variables (CSV,
//! YAML or JSON), with common variables shared by every row and network
//! filters for addresses and masks. Rendering uses minijinja with a fuel
//! limit, so a runaway loop stops instead of hanging the app.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use minijinja::value::Value;
use minijinja::{Environment, Error, ErrorKind, UndefinedBehavior};
use serde::{Deserialize, Serialize};
use thiserror::Error as ThisError;

use crate::tools::event_log::csv::parse_rows;
use crate::tools::format_validator::yaml;

/// Largest template.
pub const MAX_TEMPLATE: usize = 512 * 1024;
/// Largest rows input (CSV, YAML or JSON).
pub const MAX_ROWS_TEXT: usize = 10 * 1024 * 1024;
/// Largest common-variables input.
pub const MAX_COMMON_TEXT: usize = 1024 * 1024;
/// Most rows rendered.
pub const MAX_ROWS: usize = 5000;
/// Largest output for one row.
pub const MAX_ROW_OUTPUT: usize = 2 * 1024 * 1024;
/// Largest output for all rows together.
pub const MAX_TOTAL_OUTPUT: usize = 64 * 1024 * 1024;
/// Template instructions allowed per row.
const FUEL: u64 = 20_000_000;
/// Deepest nesting accepted in YAML or JSON variables.
const MAX_DEPTH: usize = 64;
/// Longest file name produced.
const MAX_FILE_NAME: usize = 120;

/// Names the template can use that are not variables.
const BUILTIN_NAMES: &[&str] = &[
    "range",
    "dict",
    "debug",
    "namespace",
    "row",
    "_index",
    "loop",
    "self",
];

#[derive(Debug, ThisError, PartialEq, Eq)]
pub enum TemplateError {
    #[error("The {0} is larger than {1} KB.")]
    TooLarge(&'static str, usize),
    #[error("Rows: {0}")]
    Rows(String),
    #[error("Common variables: {0}")]
    Common(String),
}

/// Format of the rows input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RowsFormat {
    #[default]
    Csv,
    Yaml,
    Json,
}

/// What the user asked to render.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct RenderRequest {
    pub template: String,
    pub rows: String,
    pub rows_format: RowsFormat,
    /// YAML or JSON object shared by every row.
    pub common: String,
    /// Fail a row when the template uses a variable it does not have.
    pub strict: bool,
    /// Template for each row's file name, such as `{{ hostname }}.conf`.
    pub name_pattern: String,
    /// Remove the first newline after a block tag.
    pub trim_blocks: bool,
    /// Strip spaces before a block tag at the start of a line.
    pub lstrip_blocks: bool,
}

/// An error with the template line it points at, when known.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Problem {
    pub message: String,
    pub line: Option<usize>,
}

/// One rendered row.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RowOut {
    /// 1-based row number.
    pub index: usize,
    pub file_name: String,
    pub output: String,
    pub error: Option<Problem>,
}

/// Result of a render.
#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RenderResult {
    /// Syntax error in the template; nothing rendered.
    pub template_error: Option<Problem>,
    pub rows: Vec<RowOut>,
    /// Variables the template reads.
    /// Variables the template reads, in order of first use.
    pub used: Vec<String>,
    /// Keys set in the common variables.
    pub common_keys: Vec<String>,
    /// Variables in the data (row columns and common keys).
    pub available: Vec<String>,
    /// Used by the template but not in the data.
    pub missing: Vec<String>,
    /// In the data but not used by the template.
    pub unused: Vec<String>,
    /// Columns that are not valid variable names (read them with `row["..."]`).
    pub odd_names: Vec<String>,
    pub notes: Vec<String>,
    pub failed: usize,
}

fn too_large(what: &'static str, limit: usize) -> TemplateError {
    TemplateError::TooLarge(what, limit / 1024)
}

/// Convert a JSON value into a template value.
fn to_value(v: &serde_json::Value, depth: usize) -> Value {
    if depth > MAX_DEPTH {
        return Value::from(());
    }
    match v {
        serde_json::Value::Null => Value::from(()),
        serde_json::Value::Bool(b) => Value::from(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::from(i)
            } else if let Some(u) = n.as_u64() {
                Value::from(u)
            } else {
                Value::from(n.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::String(s) => Value::from(s.as_str()),
        serde_json::Value::Array(a) => {
            Value::from(a.iter().map(|x| to_value(x, depth + 1)).collect::<Vec<_>>())
        }
        serde_json::Value::Object(o) => Value::from(
            o.iter()
                .map(|(k, x)| (k.clone(), to_value(x, depth + 1)))
                .collect::<BTreeMap<String, Value>>(),
        ),
    }
}

/// Parse YAML or JSON (JSON is tried first when it looks like JSON).
fn parse_structured(text: &str) -> Result<serde_json::Value, String> {
    let t = text.trim_start();
    if (t.starts_with('{') || t.starts_with('['))
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(text)
    {
        return Ok(v);
    }
    let docs = yaml::to_json(text).map_err(|e| e.to_string())?;
    match docs.len() {
        0 => Ok(serde_json::Value::Null),
        1 => Ok(docs.into_iter().next().unwrap_or(serde_json::Value::Null)),
        _ => Err("use one YAML document, not several".into()),
    }
}

/// A row: its values by name, in input order for CSV.
type Row = BTreeMap<String, Value>;

/// Parse the rows input. Returns rows, column names in order, and notes.
/// Rows, column names in order, and notes.
type Data = (Vec<Row>, Vec<String>, Vec<String>);

fn parse_data(req: &RenderRequest) -> Result<Data, TemplateError> {
    let mut notes = Vec::new();
    if req.rows.trim().is_empty() {
        return Ok((Vec::new(), Vec::new(), notes));
    }
    match req.rows_format {
        RowsFormat::Csv => {
            let all = parse_rows(&req.rows, MAX_ROWS + 1);
            let mut it = all.into_iter();
            let header: Vec<String> = it
                .next()
                .unwrap_or_default()
                .iter()
                .map(|h| h.trim().to_string())
                .collect();
            if header.iter().all(|h| h.is_empty()) {
                return Err(TemplateError::Rows(
                    "the first line must name the columns".into(),
                ));
            }
            let mut rows = Vec::new();
            for (n, rec) in it.enumerate() {
                if rec.iter().all(|c| c.trim().is_empty()) {
                    continue;
                }
                if rows.len() >= MAX_ROWS {
                    notes.push(format!("Only the first {MAX_ROWS} rows are rendered."));
                    break;
                }
                if rec.len() > header.len()
                    && rec[header.len()..].iter().any(|c| !c.trim().is_empty())
                {
                    notes.push(format!("Row {} has more cells than there are columns; the extra cells are ignored.", n + 1));
                }
                let mut row = Row::new();
                for (h, c) in header.iter().zip(rec.iter()) {
                    // Empty cells are left out, so `default()` and strict mode see them as missing.
                    if !h.is_empty() && !c.trim().is_empty() {
                        row.insert(h.clone(), Value::from(c.trim()));
                    }
                }
                rows.push(row);
            }
            let cols: Vec<String> = header.into_iter().filter(|h| !h.is_empty()).collect();
            Ok((rows, cols, notes))
        }
        RowsFormat::Yaml | RowsFormat::Json => {
            let v = if req.rows_format == RowsFormat::Json {
                serde_json::from_str::<serde_json::Value>(&req.rows)
                    .map_err(|e| TemplateError::Rows(e.to_string()))?
            } else {
                parse_structured(&req.rows).map_err(TemplateError::Rows)?
            };
            let items = match v {
                serde_json::Value::Array(a) => a,
                serde_json::Value::Object(_) => vec![v],
                _ => {
                    return Err(TemplateError::Rows(
                        "expected a list of objects, one per config".into(),
                    ));
                }
            };
            let mut cols: Vec<String> = Vec::new();
            let mut rows = Vec::new();
            for (i, item) in items.iter().enumerate() {
                if rows.len() >= MAX_ROWS {
                    notes.push(format!("Only the first {MAX_ROWS} rows are rendered."));
                    break;
                }
                let serde_json::Value::Object(o) = item else {
                    return Err(TemplateError::Rows(format!(
                        "item {} is not an object",
                        i + 1
                    )));
                };
                let mut row = Row::new();
                for (k, x) in o {
                    if !cols.contains(k) {
                        cols.push(k.clone());
                    }
                    row.insert(k.clone(), to_value(x, 1));
                }
                rows.push(row);
            }
            Ok((rows, cols, notes))
        }
    }
}

fn parse_common(text: &str) -> Result<Row, TemplateError> {
    if text.trim().is_empty() {
        return Ok(Row::new());
    }
    match parse_structured(text).map_err(TemplateError::Common)? {
        serde_json::Value::Object(o) => {
            Ok(o.iter().map(|(k, v)| (k.clone(), to_value(v, 1))).collect())
        }
        serde_json::Value::Null => Ok(Row::new()),
        _ => Err(TemplateError::Common("expected key: value pairs".into())),
    }
}

/// Byte offset of the first use of `name` as a whole word, or the end.
fn first_use(text: &str, name: &str) -> usize {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(i) = text[from..].find(name) {
        let at = from + i;
        let end = at + name.len();
        let before = text[..at].chars().next_back();
        let after = text[end..].chars().next();
        if !before.is_some_and(word) && !after.is_some_and(word) {
            return at;
        }
        from = end;
    }
    text.len()
}

fn is_identifier(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_')
}

fn problem(e: &Error) -> Problem {
    let mut message = match e.kind() {
        ErrorKind::OutOfFuel => {
            "The template ran too long (an endless or very large loop?).".to_string()
        }
        ErrorKind::UndefinedError => match e.detail() {
            Some(d) => format!("Undefined value: {d}"),
            None => "A variable or attribute it uses is not defined for this row.".to_string(),
        },
        _ => e
            .detail()
            .map(str::to_string)
            .unwrap_or_else(|| e.kind().to_string()),
    };
    if message.is_empty() {
        message = e.to_string();
    }
    Problem {
        message,
        line: e.line(),
    }
}

/// File name from the rendered pattern: no folders, no reserved characters.
fn safe_file_name(raw: &str, index: usize) -> String {
    let mut s: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_control() || "/\\:*?\"<>|".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    s = s
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .to_string();
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "LPT1", "LPT2", "LPT3",
    ];
    if s.is_empty() || reserved.contains(&stem.as_str()) {
        s = format!("config-{index}.txt");
    }
    if s.chars().count() > MAX_FILE_NAME {
        s = s.chars().take(MAX_FILE_NAME).collect();
    }
    s
}

fn default_name(row: &Row, index: usize) -> String {
    for key in ["hostname", "host", "name", "device", "switch", "site"] {
        if let Some(v) = row.get(key).and_then(|v| v.as_str())
            && !v.trim().is_empty()
        {
            return format!("{}.txt", v.trim());
        }
    }
    format!("config-{index}.txt")
}

/// Build the environment with settings and the network filters.
fn environment(req: &RenderRequest) -> Environment<'static> {
    let mut env = Environment::new();
    env.set_undefined_behavior(if req.strict {
        UndefinedBehavior::Strict
    } else {
        UndefinedBehavior::Lenient
    });
    env.set_fuel(Some(FUEL));
    env.set_recursion_limit(64);
    env.set_auto_escape_callback(|_| minijinja::AutoEscape::None);
    if let Ok(syntax) = minijinja::syntax::SyntaxConfig::builder()
        .trim_blocks(req.trim_blocks)
        .lstrip_blocks(req.lstrip_blocks)
        .keep_trailing_newline(true)
        .build()
    {
        env.set_syntax(syntax);
    }
    super::net::register(&mut env);
    env
}

/// Render the template for every row.
pub fn render(req: &RenderRequest) -> Result<RenderResult, TemplateError> {
    if req.template.len() > MAX_TEMPLATE {
        return Err(too_large("template", MAX_TEMPLATE));
    }
    if req.rows.len() > MAX_ROWS_TEXT {
        return Err(too_large("rows input", MAX_ROWS_TEXT));
    }
    if req.common.len() > MAX_COMMON_TEXT {
        return Err(too_large("common variables input", MAX_COMMON_TEXT));
    }
    if req.name_pattern.len() > 1024 {
        return Err(too_large("file name pattern", 1024));
    }
    let (rows, cols, mut notes) = parse_data(req)?;
    let common = parse_common(&req.common)?;
    let env = environment(req);

    let mut out = RenderResult::default();
    let tmpl = match env.template_from_named_str("template", &req.template) {
        Ok(t) => t,
        Err(e) => {
            out.template_error = Some(problem(&e));
            return Ok(out);
        }
    };
    let name_tmpl = if req.name_pattern.trim().is_empty() {
        None
    } else {
        match env.template_from_named_str("name", &req.name_pattern) {
            Ok(t) => Some(t),
            Err(e) => {
                notes.push(format!("File name pattern: {}", problem(&e).message));
                None
            }
        }
    };

    let used: BTreeSet<String> = tmpl
        .undeclared_variables(false)
        .into_iter()
        .filter(|v| !BUILTIN_NAMES.contains(&v.as_str()))
        .collect();
    let mut available: Vec<String> = cols.clone();
    for k in common.keys() {
        if !available.contains(k) {
            available.push(k.clone());
        }
    }
    out.missing = used
        .iter()
        .filter(|u| !available.contains(u))
        .cloned()
        .collect();
    out.unused = available
        .iter()
        .filter(|a| !used.contains(*a) && is_identifier(a))
        .cloned()
        .collect();
    out.odd_names = cols.iter().filter(|c| !is_identifier(c)).cloned().collect();
    let mut ordered: Vec<String> = used.into_iter().collect();
    ordered.sort_by_key(|v| first_use(&req.template, v));
    out.used = ordered;
    out.common_keys = common.keys().cloned().collect();
    out.available = available;

    // No rows: render once with the common variables, as a preview.
    let rows = if rows.is_empty() {
        vec![Row::new()]
    } else {
        rows
    };
    let mut total = 0usize;
    let mut names: Vec<String> = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        let index = i + 1;
        let mut ctx: BTreeMap<String, Value> = common.clone();
        for (k, v) in row {
            ctx.insert(k.clone(), v.clone());
        }
        ctx.insert("row".into(), Value::from(row.clone()));
        ctx.insert("_index".into(), Value::from(index));
        let ctx = Value::from(ctx);

        let mut file_name = match &name_tmpl {
            Some(t) => match t.render(&ctx) {
                Ok(s) => safe_file_name(&s, index),
                Err(_) => format!("config-{index}.txt"),
            },
            None => safe_file_name(&default_name(row, index), index),
        };
        if names.contains(&file_name) {
            let (stem, ext) = match file_name.rsplit_once('.') {
                Some((s, e)) => (s.to_string(), format!(".{e}")),
                None => (file_name.clone(), String::new()),
            };
            let mut n = 2;
            while names.contains(&format!("{stem}-{n}{ext}")) {
                n += 1;
            }
            file_name = format!("{stem}-{n}{ext}");
        }
        names.push(file_name.clone());

        let (output, error) = match tmpl.render(&ctx) {
            Ok(s) if s.len() > MAX_ROW_OUTPUT => (
                String::new(),
                Some(Problem {
                    message: format!("Output is larger than {} KB.", MAX_ROW_OUTPUT / 1024),
                    line: None,
                }),
            ),
            Ok(s) if total + s.len() > MAX_TOTAL_OUTPUT => (
                String::new(),
                Some(Problem {
                    message: "The total output is too large; render fewer rows.".into(),
                    line: None,
                }),
            ),
            Ok(s) => {
                total += s.len();
                (s, None)
            }
            Err(e) => (String::new(), Some(problem(&e))),
        };
        if error.is_some() {
            out.failed += 1;
        }
        out.rows.push(RowOut {
            index,
            file_name,
            output,
            error,
        });
    }
    out.notes = notes;
    Ok(out)
}

/// Parse an address with an optional prefix ("10.1.1.1/24", "10.1.1.1
/// 255.255.255.0" or a bare address). Returns the address and prefix length.
pub fn parse_net(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    if let Some((a, p)) = s.split_once('/') {
        let ip: IpAddr = a.trim().parse().ok()?;
        let p = p.trim();
        let prefix = match p.parse::<u8>() {
            Ok(n) => n,
            Err(_) => mask_len(p.parse::<Ipv4Addr>().ok()?)?,
        };
        return (prefix <= bits(ip)).then_some((ip, prefix));
    }
    if let Some((a, m)) = s.split_once(char::is_whitespace) {
        let ip: IpAddr = a.trim().parse().ok()?;
        let IpAddr::V4(_) = ip else { return None };
        let prefix = mask_len(m.trim().parse::<Ipv4Addr>().ok()?)?;
        return Some((ip, prefix));
    }
    let ip: IpAddr = s.parse().ok()?;
    Some((ip, bits(ip)))
}

/// Prefix length of a contiguous IPv4 netmask.
fn mask_len(m: Ipv4Addr) -> Option<u8> {
    let v = u32::from(m);
    let ones = v.leading_ones();
    (v.checked_shl(ones).unwrap_or(0) == 0).then_some(ones as u8)
}

pub fn bits(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

pub fn to_int(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => u32::from(a) as u128,
        IpAddr::V6(a) => u128::from(a),
    }
}

pub fn from_int(v: u128, v4: bool) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from(v as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(v))
    }
}

/// Netmask as an integer for a prefix length.
pub fn mask_int(prefix: u8, total: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        let all: u128 = if total == 32 {
            u32::MAX as u128
        } else {
            u128::MAX
        };
        all & (all << (total - prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(template: &str, rows: &str) -> RenderRequest {
        RenderRequest {
            template: template.into(),
            rows: rows.into(),
            strict: true,
            ..Default::default()
        }
    }

    #[test]
    fn renders_one_config_per_csv_row() {
        let r = render(&req(
            "hostname {{ hostname }}\ninterface vlan{{ vlan }}\n ip address {{ ip | address }} {{ ip | netmask }}\n",
            "hostname,vlan,ip\nsw1,10,192.0.2.1/24\nsw2,20,\"198.51.100.1/25\"\n",
        ))
        .unwrap();
        assert!(r.template_error.is_none());
        assert_eq!(r.rows.len(), 2);
        assert_eq!(
            r.rows[0].output,
            "hostname sw1\ninterface vlan10\n ip address 192.0.2.1 255.255.255.0\n"
        );
        assert_eq!(
            r.rows[1].output,
            "hostname sw2\ninterface vlan20\n ip address 198.51.100.1 255.255.255.128\n"
        );
        assert_eq!(r.rows[0].file_name, "sw1.txt");
        assert_eq!(r.used, vec!["hostname", "vlan", "ip"]);
        assert_eq!(first_use("x hostnames hostname", "hostname"), 12);
        assert!(r.missing.is_empty() && r.unused.is_empty());
    }

    #[test]
    fn strict_mode_fails_the_row() {
        let r = render(&req(
            "ntp {{ ntp }}\nhost {{ hostname }}",
            "hostname,ntp\nsw1,\nsw2,192.0.2.10\n",
        ))
        .unwrap();
        assert_eq!(r.failed, 1);
        let e = r.rows[0].error.as_ref().unwrap();
        assert_eq!(e.line, Some(1));
        assert!(r.rows[1].error.is_none());
        let mut lenient = req("ntp [{{ ntp }}]", "hostname,ntp\nsw1,\n");
        lenient.strict = false;
        assert_eq!(render(&lenient).unwrap().rows[0].output, "ntp []");
    }

    #[test]
    fn common_variables_and_yaml_rows() {
        let mut r = req(
            "{% for v in vlans %}vlan {{ v.id }}\n name {{ v.name }}\n{% endfor %}logging host {{ syslog }}",
            "- hostname: sw1\n  vlans:\n    - {id: 10, name: users}\n    - {id: 20, name: voice}\n",
        );
        r.rows_format = RowsFormat::Yaml;
        r.common = "syslog: 192.0.2.50\n".into();
        r.trim_blocks = true;
        let out = render(&r).unwrap();
        assert_eq!(
            out.rows[0].output,
            "vlan 10\n name users\nvlan 20\n name voice\nlogging host 192.0.2.50"
        );
        r.rows = "[{\"hostname\": \"sw1\", \"vlans\": []}]".into();
        r.rows_format = RowsFormat::Json;
        assert_eq!(
            render(&r).unwrap().rows[0].output,
            "logging host 192.0.2.50"
        );
        // Row values win over common ones.
        let mut r2 = req("{{ site }}", "site\nbranch-2\n");
        r2.common = "{\"site\": \"hq\"}".into();
        assert_eq!(render(&r2).unwrap().rows[0].output, "branch-2");
    }

    #[test]
    fn reports_missing_unused_and_odd_columns() {
        let r = render(&req(
            "{{ a }} {{ row['mgmt ip'] }} {{ zz | default('x') }}",
            "a,b,mgmt ip\n1,2,192.0.2.9\n",
        ))
        .unwrap();
        assert_eq!(r.missing, vec!["zz"]);
        assert_eq!(r.unused, vec!["b"]);
        assert_eq!(r.odd_names, vec!["mgmt ip"]);
        assert_eq!(r.rows[0].output, "1 192.0.2.9 x");
    }

    #[test]
    fn syntax_errors_and_runaway_loops() {
        let r = render(&req("{% for x in y %}\n{{ x }", "y\n1\n")).unwrap();
        let e = r.template_error.unwrap();
        assert!(e.line.is_some());
        let r = render(&req(
            "{% for i in range(100000) %}{% for j in range(100000) %}{% endfor %}{% endfor %}",
            "",
        ))
        .unwrap();
        assert!(
            r.rows[0]
                .error
                .as_ref()
                .unwrap()
                .message
                .contains("ran too long")
        );
    }

    #[test]
    fn file_names() {
        let mut r = req("x", "hostname\n../../etc/passwd\nsw1\nsw1\n");
        r.name_pattern = String::new();
        let out = render(&r).unwrap();
        let names: Vec<&str> = out.rows.iter().map(|r| r.file_name.as_str()).collect();
        assert_eq!(names, vec!["_.._etc_passwd.txt", "sw1.txt", "sw1-2.txt"]);
        r.name_pattern = "{{ hostname | upper }}.conf".into();
        r.rows = "hostname\ncon\nab\n".into();
        let out = render(&r).unwrap();
        assert_eq!(out.rows[0].file_name, "config-1.txt");
        assert_eq!(out.rows[1].file_name, "AB.conf");
        assert_eq!(safe_file_name("  ", 3), "config-3.txt");
    }

    #[test]
    fn limits() {
        let r = RenderRequest {
            template: "x".repeat(MAX_TEMPLATE + 1),
            ..Default::default()
        };
        assert!(matches!(render(&r), Err(TemplateError::TooLarge(..))));
        let r = req("x", "a,b\n\"unterminated");
        assert!(render(&r).is_ok());
        let mut r = req("x", "[1, 2]");
        r.rows_format = RowsFormat::Json;
        assert!(matches!(render(&r), Err(TemplateError::Rows(_))));
        let mut r = req("x", "");
        r.common = "- a\n- b".into();
        assert!(matches!(render(&r), Err(TemplateError::Common(_))));
    }

    #[test]
    fn shipped_examples_render() {
        let mut r = req(
            r#"hostname {{ hostname }}
!
{% for p in ports | split(";") %}
interface {{ p }}
 description {{ description | default("user port") }}
 switchport mode access
 switchport access vlan {{ data_vlan }}
 switchport voice vlan {{ voice_vlan }}
 spanning-tree portfast
!
{% endfor %}
interface Vlan{{ mgmt_vlan }}
 ip address {{ mgmt_ip | address }} {{ mgmt_ip | netmask }}
!
ip default-gateway {{ mgmt_ip | nthhost(1) }}
ntp server {{ ntp }}
logging host {{ syslog }}
"#,
            r#"hostname,ports,data_vlan,voice_vlan,mgmt_vlan,mgmt_ip
sw-floor1,Gi1/0/1;Gi1/0/2;Gi1/0/3,10,20,99,192.0.2.11/24
sw-floor2,Gi1/0/1;Gi1/0/2,10,20,99,192.0.2.12/24
"#,
        );
        r.rows_format = RowsFormat::Csv;
        r.common = r#"ntp: 192.0.2.123
syslog: 192.0.2.50
"#
        .into();
        r.trim_blocks = true;
        r.lstrip_blocks = true;
        let out = render(&r).unwrap();
        assert!(out.template_error.is_none());
        assert_eq!(
            out.failed,
            0,
            "{:?}",
            out.rows.iter().map(|x| &x.error).collect::<Vec<_>>()
        );
        let ex0 = out.rows[0].output.clone();
        let mut r = req(
            r#"ip access-list extended {{ name }}
{% for n in permit | split(";") %}
 permit ip {{ n | network }} {{ n | wildcard }} any
{% endfor %}
 deny ip any any log
"#,
            r#"name,permit
MGMT-IN,192.0.2.0/24;198.51.100.0/25
"#,
        );
        r.rows_format = RowsFormat::Csv;
        r.common = r#""#.into();
        r.trim_blocks = true;
        r.lstrip_blocks = true;
        let out = render(&r).unwrap();
        assert!(out.template_error.is_none());
        assert_eq!(
            out.failed,
            0,
            "{:?}",
            out.rows.iter().map(|x| &x.error).collect::<Vec<_>>()
        );
        let ex1 = out.rows[0].output.clone();
        let mut r = req(
            r#"config system interface
{% for i in interfaces %}
    edit "{{ i.port }}"
        set alias "{{ i.alias }}"
        set ip {{ i.ip | address }} {{ i.ip | netmask }}
        set allowaccess ping https ssh
    next
{% endfor %}
end
config firewall address
{% for n in networks %}
    edit "{{ n.name }}"
        set subnet {{ n.subnet | network }} {{ n.subnet | netmask }}
    next
{% endfor %}
end
"#,
            r#"- hostname: fgt-branch1
  interfaces:
    - {port: port2, alias: LAN, ip: 192.0.2.1/24}
    - {port: port3, alias: VOICE, ip: 198.51.100.1/25}
  networks:
    - {name: LAN-net, subnet: 192.0.2.0/24}
    - {name: VOICE-net, subnet: 198.51.100.0/25}
"#,
        );
        r.rows_format = RowsFormat::Yaml;
        r.common = r#""#.into();
        r.trim_blocks = true;
        r.lstrip_blocks = true;
        let out = render(&r).unwrap();
        assert!(out.template_error.is_none());
        assert_eq!(
            out.failed,
            0,
            "{:?}",
            out.rows.iter().map(|x| &x.error).collect::<Vec<_>>()
        );
        let ex2 = out.rows[0].output.clone();
        assert!(ex0.contains("interface Gi1/0/3\n description user port\n switchport mode access"));
        assert!(ex0.contains(" ip address 192.0.2.11 255.255.255.0\n!\nip default-gateway 192.0.2.1\nntp server 192.0.2.123\n"));
        assert!(ex1.contains(" permit ip 198.51.100.0 0.0.0.127 any\n deny ip any any log"));
        assert!(ex2.contains("    edit \"port3\"\n        set alias \"VOICE\"\n        set ip 198.51.100.1 255.255.255.128\n"));
        assert!(ex2.contains("        set subnet 192.0.2.0 255.255.255.0\n    next\n"));
    }

    #[test]
    fn parses_networks() {
        assert_eq!(
            parse_net("10.1.1.5/24"),
            Some(("10.1.1.5".parse().unwrap(), 24))
        );
        assert_eq!(
            parse_net("10.1.1.5 255.255.255.0"),
            Some(("10.1.1.5".parse().unwrap(), 24))
        );
        assert_eq!(
            parse_net("10.1.1.5/255.255.0.0"),
            Some(("10.1.1.5".parse().unwrap(), 16))
        );
        assert_eq!(
            parse_net("2001:db8::1/64"),
            Some(("2001:db8::1".parse().unwrap(), 64))
        );
        assert_eq!(
            parse_net("192.0.2.1"),
            Some(("192.0.2.1".parse().unwrap(), 32))
        );
        assert_eq!(parse_net("10.1.1.5/33"), None);
        assert_eq!(parse_net("10.1.1.5 255.0.255.0"), None);
        assert_eq!(mask_int(24, 32), 0xffff_ff00);
        assert_eq!(mask_int(0, 128), 0);
    }
}
