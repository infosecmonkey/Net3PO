//! List Tools: split, clean, sort, dedupe, count and compare lists of text.
//! Pure logic, no Tauri types.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Largest input accepted, per list.
pub const MAX_TEXT: usize = 10 * 1024 * 1024;
/// Most items accepted, per list.
pub const MAX_ITEMS: usize = 1_000_000;
/// Longest prefix, suffix or custom delimiter.
const MAX_AFFIX: usize = 1_000;

/// Errors for bad input.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ListError {
    #[error("The list is larger than 10 MB.")]
    TooLarge,
    #[error("The list has more than 1,000,000 items.")]
    TooManyItems,
    #[error("The prefix, suffix or custom delimiter is longer than 1000 characters.")]
    AffixTooLong,
    #[error("Enter a custom delimiter.")]
    EmptyDelimiter,
}

/// Where to split the input, or what to join the output with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Delim {
    #[default]
    Newline,
    Comma,
    /// Comma and a space. Output only; splits like `Comma`.
    CommaSpace,
    Semicolon,
    Tab,
    /// Any run of spaces, tabs or line breaks.
    Space,
    Pipe,
    Custom,
}

/// How to order the items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SortKind {
    /// Keep the input order.
    #[default]
    None,
    /// A to Z, ignoring case first.
    Alpha,
    /// Text with numbers in number order: port2 before port10.
    Natural,
    Numeric,
    Length,
    /// IPv4 before IPv6, by address, then prefix length.
    Ip,
    Reverse,
    Shuffle,
}

/// Letter case to apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CaseKind {
    #[default]
    Keep,
    Upper,
    Lower,
    Title,
}

/// Quotes to wrap each item in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Quote {
    #[default]
    None,
    Single,
    Double,
}

/// What to do to one list.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProcessRequest {
    pub text: String,
    pub split: Delim,
    pub split_custom: String,
    pub trim: bool,
    pub drop_blank: bool,
    pub case: CaseKind,
    pub dedupe: bool,
    /// Duplicates and counts ignore letter case.
    pub ignore_case: bool,
    pub sort: SortKind,
    /// Reverse the sort order (not for `Reverse` or `Shuffle`).
    pub descending: bool,
    /// Count occurrences instead of listing items.
    pub count: bool,
    pub prefix: String,
    pub suffix: String,
    pub quote: Quote,
    pub join: Delim,
    pub join_custom: String,
    /// Shuffle seed, for repeatable output. Random when absent.
    pub seed: Option<u64>,
}

/// One row of an occurrence count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CountRow {
    pub item: String,
    pub count: usize,
}

/// The processed list.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessResult {
    pub output: String,
    pub items_in: usize,
    pub items_out: usize,
    pub blanks_removed: usize,
    pub duplicates_removed: usize,
    /// Occurrence counts, most frequent first, when `count` was asked for.
    pub counts: Vec<CountRow>,
    pub notes: Vec<String>,
}

/// Two lists to compare.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CompareRequest {
    pub a: String,
    pub b: String,
    pub split: Delim,
    pub split_custom: String,
    pub trim: bool,
    pub ignore_case: bool,
}

/// The result of a comparison. Each item appears once, in the order it was
/// first seen (list A first for `both`).
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompareResult {
    pub only_a: Vec<String>,
    pub only_b: Vec<String>,
    pub both: Vec<String>,
    /// Distinct items in each list.
    pub unique_a: usize,
    pub unique_b: usize,
}

/// Turn `\n`, `\t` and `\\` in a custom delimiter into the characters.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some(o) => {
                out.push('\\');
                out.push(o);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Split `text` into items. Delimiters other than newline and space also
/// split on line breaks, so a pasted column of comma lists still works.
pub fn split(text: &str, delim: Delim, custom: &str) -> Result<Vec<String>, ListError> {
    if text.len() > MAX_TEXT {
        return Err(ListError::TooLarge);
    }
    if custom.chars().count() > MAX_AFFIX {
        return Err(ListError::AffixTooLong);
    }
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let text = text.strip_suffix('\n').unwrap_or(text);
    let mut items: Vec<String> = Vec::new();
    let mut push = |s: &str| -> Result<(), ListError> {
        if items.len() >= MAX_ITEMS {
            return Err(ListError::TooManyItems);
        }
        items.push(s.strip_suffix('\r').unwrap_or(s).to_string());
        Ok(())
    };
    match delim {
        Delim::Space => {
            for s in text.split_whitespace() {
                push(s)?;
            }
        }
        Delim::Newline => {
            for s in text.split('\n') {
                push(s)?;
            }
        }
        other => {
            let sep = match other {
                Delim::Comma | Delim::CommaSpace => ",".to_string(),
                Delim::Semicolon => ";".to_string(),
                Delim::Tab => "\t".to_string(),
                Delim::Pipe => "|".to_string(),
                _ => {
                    let c = unescape(custom);
                    if c.is_empty() {
                        return Err(ListError::EmptyDelimiter);
                    }
                    c
                }
            };
            for line in text.split('\n') {
                let line = line.strip_suffix('\r').unwrap_or(line);
                for s in line.split(sep.as_str()) {
                    push(s)?;
                }
            }
        }
    }
    Ok(items)
}

fn joiner(delim: Delim, custom: &str) -> String {
    match delim {
        Delim::Newline => "\n".into(),
        Delim::Comma => ",".into(),
        Delim::CommaSpace => ", ".into(),
        Delim::Semicolon => ";".into(),
        Delim::Tab => "\t".into(),
        Delim::Space => " ".into(),
        Delim::Pipe => "|".into(),
        Delim::Custom => unescape(custom),
    }
}

fn title_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut start = true;
    for c in s.chars() {
        if c.is_whitespace() {
            start = true;
            out.push(c);
        } else if start {
            out.extend(c.to_uppercase());
            start = false;
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

fn apply_case(s: &str, case: CaseKind) -> String {
    match case {
        CaseKind::Keep => s.to_string(),
        CaseKind::Upper => s.to_uppercase(),
        CaseKind::Lower => s.to_lowercase(),
        CaseKind::Title => title_case(s),
    }
}

fn key(s: &str, ignore_case: bool) -> String {
    if ignore_case {
        s.to_lowercase()
    } else {
        s.to_string()
    }
}

/// Compare with digit runs in number order and the rest ignoring case.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    while i < ab.len() && j < bb.len() {
        if ab[i].is_ascii_digit() && bb[j].is_ascii_digit() {
            let si = i;
            while i < ab.len() && ab[i].is_ascii_digit() {
                i += 1;
            }
            let sj = j;
            while j < bb.len() && bb[j].is_ascii_digit() {
                j += 1;
            }
            let (ra, rb) = (&a[si..i], &b[sj..j]);
            let (ta, tb) = (ra.trim_start_matches('0'), rb.trim_start_matches('0'));
            let o = ta
                .len()
                .cmp(&tb.len())
                .then_with(|| ta.cmp(tb))
                .then_with(|| ra.len().cmp(&rb.len()));
            if o != Ordering::Equal {
                return o;
            }
        } else {
            // Compare one character, ignoring case.
            let ca = a[i..].chars().next().unwrap_or_default();
            let cb = b[j..].chars().next().unwrap_or_default();
            let o = ca.to_lowercase().cmp(cb.to_lowercase());
            if o != Ordering::Equal {
                return o;
            }
            i += ca.len_utf8();
            j += cb.len_utf8();
        }
    }
    (ab.len() - i).cmp(&(bb.len() - j)).then_with(|| a.cmp(b))
}

/// Read a number: decimal (with `_` or `,` grouping), exponent, or `0x` hex.
pub fn parse_number(s: &str) -> Option<f64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let (neg, body) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        let v = u64::from_str_radix(h, 16).ok()? as f64;
        return Some(if neg { -v } else { v });
    }
    let clean: String = t.chars().filter(|c| *c != '_' && *c != ',').collect();
    let v: f64 = clean.parse().ok()?;
    if v.is_finite() { Some(v) } else { None }
}

/// Sort key for an address or prefix: family (IPv4 first), address, prefix length.
pub fn ip_key(s: &str) -> Option<(u8, u128, u8)> {
    let t = s.trim();
    let (addr, len) = match t.split_once('/') {
        Some((a, l)) => (a, Some(l.parse::<u8>().ok()?)),
        None => (t, None),
    };
    match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(v) => {
            let l = len.unwrap_or(32);
            (l <= 32).then_some((0, u32::from(v) as u128, l))
        }
        IpAddr::V6(v) => {
            let l = len.unwrap_or(128);
            (l <= 128).then_some((1, u128::from(v), l))
        }
    }
}

/// Small seeded generator (SplitMix64) for shuffles.
pub struct SplitMix(u64);

impl SplitMix {
    pub fn new(seed: Option<u64>) -> Self {
        let s = seed.unwrap_or_else(|| {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            t ^ (std::process::id() as u64).rotate_left(32)
        });
        Self(s)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `0..n` (n > 0).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// Sort items whose key parses; the rest go last in input order. Returns the
/// number left unparsed.
fn sort_parsed<K: PartialOrd>(
    items: &mut Vec<String>,
    desc: bool,
    f: impl Fn(&str) -> Option<K>,
) -> usize {
    let mut good: Vec<(K, String)> = Vec::new();
    let mut bad: Vec<String> = Vec::new();
    for s in items.drain(..) {
        match f(&s) {
            Some(k) => good.push((k, s)),
            None => bad.push(s),
        }
    }
    good.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(Ordering::Equal));
    if desc {
        good.reverse();
    }
    let n = bad.len();
    items.extend(good.into_iter().map(|(_, s)| s));
    items.extend(bad);
    n
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// Run the chosen steps on one list: split, trim, drop blanks, case, remove
/// duplicates, count or sort, then prefix, suffix and quotes, and join.
pub fn process(req: &ProcessRequest) -> Result<ProcessResult, ListError> {
    if [&req.prefix, &req.suffix, &req.join_custom]
        .iter()
        .any(|s| s.chars().count() > MAX_AFFIX)
    {
        return Err(ListError::AffixTooLong);
    }
    if req.join == Delim::Custom && req.join_custom.is_empty() {
        return Err(ListError::EmptyDelimiter);
    }
    let mut items = split(&req.text, req.split, &req.split_custom)?;
    let mut res = ProcessResult {
        items_in: items.len(),
        ..Default::default()
    };

    if req.trim {
        for s in items.iter_mut() {
            let t = s.trim();
            if t.len() != s.len() {
                *s = t.to_string();
            }
        }
    }
    if req.drop_blank {
        let before = items.len();
        items.retain(|s| !s.trim().is_empty());
        res.blanks_removed = before - items.len();
    }
    if req.case != CaseKind::Keep {
        for s in items.iter_mut() {
            *s = apply_case(s, req.case);
        }
    }

    if req.count {
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut rows: Vec<CountRow> = Vec::new();
        for s in items {
            let k = key(&s, req.ignore_case);
            match index.get(&k) {
                Some(&i) => rows[i].count += 1,
                None => {
                    index.insert(k, rows.len());
                    rows.push(CountRow { item: s, count: 1 });
                }
            }
        }
        // Stable: ties keep first-seen order.
        rows.sort_by_key(|r| std::cmp::Reverse(r.count));
        let lines: Vec<String> = rows
            .iter()
            .map(|r| format!("{}\t{}", r.count, r.item))
            .collect();
        res.items_out = rows.len();
        res.output = lines.join("\n");
        res.counts = rows;
        if req.sort != SortKind::None {
            res.notes.push(
                "Counts are listed most frequent first; the sort order does not apply.".into(),
            );
        }
        return Ok(res);
    }

    if req.dedupe {
        let before = items.len();
        let mut seen: HashSet<String> = HashSet::new();
        items.retain(|s| seen.insert(key(s, req.ignore_case)));
        res.duplicates_removed = before - items.len();
    }

    let desc = req.descending;
    match req.sort {
        SortKind::None => {}
        SortKind::Alpha => {
            items.sort_by(|a, b| {
                a.to_lowercase()
                    .cmp(&b.to_lowercase())
                    .then_with(|| a.cmp(b))
            });
            if desc {
                items.reverse();
            }
        }
        SortKind::Natural => {
            items.sort_by(|a, b| natural_cmp(a, b));
            if desc {
                items.reverse();
            }
        }
        SortKind::Length => {
            items.sort_by_key(|s| s.chars().count());
            if desc {
                // Longest first, ties still in input order.
                items.sort_by_key(|s| std::cmp::Reverse(s.chars().count()));
            }
        }
        SortKind::Numeric => {
            let n = sort_parsed(&mut items, desc, parse_number);
            if n > 0 {
                res.notes.push(format!(
                    "Not a number, listed last in input order: {}.",
                    plural(n, "item", "items")
                ));
            }
        }
        SortKind::Ip => {
            let n = sort_parsed(&mut items, desc, ip_key);
            if n > 0 {
                res.notes.push(format!(
                    "Not an IP address or prefix, listed last in input order: {}.",
                    plural(n, "item", "items")
                ));
            }
        }
        SortKind::Reverse => items.reverse(),
        SortKind::Shuffle => {
            let mut rng = SplitMix::new(req.seed);
            for i in (1..items.len()).rev() {
                let j = rng.below(i + 1);
                items.swap(i, j);
            }
        }
    }

    let q = match req.quote {
        Quote::None => "",
        Quote::Single => "'",
        Quote::Double => "\"",
    };
    let decorate = !req.prefix.is_empty() || !req.suffix.is_empty() || !q.is_empty();
    if decorate {
        for s in items.iter_mut() {
            *s = format!("{}{q}{s}{q}{}", req.prefix, req.suffix);
        }
    }
    res.items_out = items.len();
    res.output = items.join(&joiner(req.join, &req.join_custom));
    Ok(res)
}

/// Compare two lists: items only in A, only in B, and in both.
pub fn compare(req: &CompareRequest) -> Result<CompareResult, ListError> {
    let prep = |text: &str| -> Result<Vec<String>, ListError> {
        let mut items = split(text, req.split, &req.split_custom)?;
        if req.trim {
            for s in items.iter_mut() {
                *s = s.trim().to_string();
            }
        }
        items.retain(|s| !s.trim().is_empty());
        let mut seen: HashSet<String> = HashSet::new();
        items.retain(|s| seen.insert(key(s, req.ignore_case)));
        Ok(items)
    };
    let a = prep(&req.a)?;
    let b = prep(&req.b)?;
    let ka: HashSet<String> = a.iter().map(|s| key(s, req.ignore_case)).collect();
    let kb: HashSet<String> = b.iter().map(|s| key(s, req.ignore_case)).collect();
    let mut res = CompareResult {
        unique_a: a.len(),
        unique_b: b.len(),
        ..Default::default()
    };
    for s in a {
        if kb.contains(&key(&s, req.ignore_case)) {
            res.both.push(s);
        } else {
            res.only_a.push(s);
        }
    }
    res.only_b = b
        .into_iter()
        .filter(|s| !ka.contains(&key(s, req.ignore_case)))
        .collect();
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str, f: impl FnOnce(&mut ProcessRequest)) -> ProcessResult {
        let mut r = ProcessRequest {
            text: text.into(),
            ..Default::default()
        };
        f(&mut r);
        process(&r).unwrap()
    }

    #[test]
    fn splits_on_each_delimiter() {
        assert_eq!(split("a\r\nb\n", Delim::Newline, "").unwrap(), ["a", "b"]);
        assert_eq!(split("a,b\nc", Delim::Comma, "").unwrap(), ["a", "b", "c"]);
        assert_eq!(
            split("a  b\tc\nd", Delim::Space, "").unwrap(),
            ["a", "b", "c", "d"]
        );
        assert_eq!(split("a::b", Delim::Custom, "::").unwrap(), ["a", "b"]);
        assert_eq!(split("a\tb", Delim::Custom, "\\t").unwrap(), ["a", "b"]);
        assert_eq!(split("", Delim::Newline, "").unwrap(), Vec::<String>::new());
        assert_eq!(
            split("a", Delim::Custom, ""),
            Err(ListError::EmptyDelimiter)
        );
    }

    #[test]
    fn rejects_oversized_input() {
        let big = "a".repeat(MAX_TEXT + 1);
        assert_eq!(split(&big, Delim::Newline, ""), Err(ListError::TooLarge));
        let many = "\n".repeat(MAX_ITEMS + 1);
        assert_eq!(
            split(&many, Delim::Newline, ""),
            Err(ListError::TooManyItems)
        );
    }

    #[test]
    fn trims_drops_blanks_and_dedupes() {
        let r = run(" a \n\nA\nb\na", |r| {
            r.trim = true;
            r.drop_blank = true;
            r.dedupe = true;
            r.ignore_case = true;
        });
        assert_eq!(r.output, "a\nb");
        assert_eq!(
            (
                r.items_in,
                r.items_out,
                r.blanks_removed,
                r.duplicates_removed
            ),
            (5, 2, 1, 2)
        );
        let r = run("a\nA\na", |r| r.dedupe = true);
        assert_eq!(r.output, "a\nA");
    }

    #[test]
    fn natural_sort_puts_port2_before_port10() {
        let r = run("port10\nport2\nPort1\nport02", |r| {
            r.sort = SortKind::Natural
        });
        assert_eq!(r.output, "Port1\nport2\nport02\nport10");
        assert_eq!(natural_cmp("eth1/10", "eth1/9"), Ordering::Greater);
        assert_eq!(natural_cmp("a", "a1"), Ordering::Less);
    }

    #[test]
    fn alpha_sort_ignores_case_and_reverses() {
        let r = run("b\nA\nc", |r| r.sort = SortKind::Alpha);
        assert_eq!(r.output, "A\nb\nc");
        let r = run("b\nA\nc", |r| {
            r.sort = SortKind::Alpha;
            r.descending = true;
        });
        assert_eq!(r.output, "c\nb\nA");
    }

    #[test]
    fn numeric_sort_lists_non_numbers_last() {
        let r = run("10\n9\nx\n-1.5\n1,000\n0x10\ny", |r| {
            r.sort = SortKind::Numeric
        });
        assert_eq!(r.output, "-1.5\n9\n10\n0x10\n1,000\nx\ny");
        assert_eq!(r.notes.len(), 1);
        assert!(r.notes[0].ends_with("2 items."));
    }

    #[test]
    fn ip_sort_orders_family_address_and_prefix() {
        let r = run(
            "2001:db8::1\n10.0.0.10\n10.0.0.0/24\n10.0.0.0/8\n10.0.0.9\n192.0.2.1\nhost\n10.0.0.0",
            |r| r.sort = SortKind::Ip,
        );
        assert_eq!(
            r.output,
            "10.0.0.0/8\n10.0.0.0/24\n10.0.0.0\n10.0.0.9\n10.0.0.10\n192.0.2.1\n2001:db8::1\nhost"
        );
        assert_eq!(ip_key("10.0.0.0/33"), None);
        assert_eq!(ip_key("2001:db8::/129"), None);
    }

    #[test]
    fn length_sort_is_stable() {
        let r = run("ccc\na\nbb\nd", |r| r.sort = SortKind::Length);
        assert_eq!(r.output, "a\nd\nbb\nccc");
        let r = run("ccc\na\nbb\nd", |r| {
            r.sort = SortKind::Length;
            r.descending = true;
        });
        assert_eq!(r.output, "ccc\nbb\na\nd");
    }

    #[test]
    fn shuffle_is_repeatable_with_a_seed_and_keeps_items() {
        let text = (1..=50)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let a = run(&text, |r| {
            r.sort = SortKind::Shuffle;
            r.seed = Some(7);
        });
        let b = run(&text, |r| {
            r.sort = SortKind::Shuffle;
            r.seed = Some(7);
        });
        assert_eq!(a.output, b.output);
        assert_ne!(a.output, text);
        let mut got: Vec<&str> = a.output.lines().collect();
        got.sort_by(|x, y| natural_cmp(x, y));
        assert_eq!(got.join("\n"), text);
    }

    #[test]
    fn reverse_case_affixes_quotes_and_join() {
        let r = run("one two\nthree", |r| {
            r.sort = SortKind::Reverse;
            r.case = CaseKind::Title;
        });
        assert_eq!(r.output, "Three\nOne Two");
        let r = run("a\nb", |r| {
            r.quote = Quote::Double;
            r.prefix = "set member ".into();
            r.join = Delim::Space;
        });
        assert_eq!(r.output, "set member \"a\" set member \"b\"");
        let r = run("a\nb", |r| {
            r.quote = Quote::Single;
            r.join = Delim::CommaSpace;
        });
        assert_eq!(r.output, "'a', 'b'");
        let r = run("a\nb", |r| {
            r.join = Delim::Custom;
            r.join_custom = " OR ".into();
        });
        assert_eq!(r.output, "a OR b");
    }

    #[test]
    fn counts_most_frequent_first() {
        let r = run("b\na\nB\nc\na\na", |r| {
            r.count = true;
            r.ignore_case = true;
        });
        assert_eq!(r.output, "3\ta\n2\tb\n1\tc");
        assert_eq!(
            r.counts[1],
            CountRow {
                item: "b".into(),
                count: 2
            }
        );
    }

    #[test]
    fn compares_two_lists() {
        let r = compare(&CompareRequest {
            a: "web1\nWEB2\ndb1\ndb1\n".into(),
            b: " web2 \nmail1\nweb1".into(),
            trim: true,
            ignore_case: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(r.only_a, ["db1"]);
        assert_eq!(r.only_b, ["mail1"]);
        assert_eq!(r.both, ["web1", "WEB2"]);
        assert_eq!((r.unique_a, r.unique_b), (3, 3));
    }

    #[test]
    fn rejects_long_affix() {
        let mut r = ProcessRequest {
            text: "a".into(),
            prefix: "x".repeat(1001),
            ..Default::default()
        };
        assert_eq!(process(&r).unwrap_err(), ListError::AffixTooLong);
        r.prefix.clear();
        r.join = Delim::Custom;
        assert_eq!(process(&r).unwrap_err(), ListError::EmptyDelimiter);
    }
}
