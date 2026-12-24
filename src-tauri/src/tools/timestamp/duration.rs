//! Durations: read `93784`, `1d 2h 3m 4s`, `2 hours 30 minutes`, `1.5h`,
//! `26:03:04.250`, `1-02:03:04` (ps), `1.02:03:04` (.NET TimeSpan) or ISO 8601
//! `P1DT2H3M4S`, and write the same length in every one of those forms.
//! Lengths are exact nanoseconds; months and years are refused because their
//! length depends on the date (the Between tab handles those).

use serde::Serialize;

const NS: i128 = 1_000_000_000;
const MINUTE: i128 = 60 * NS;
const HOUR: i128 = 60 * MINUTE;
const DAY: i128 = 24 * HOUR;
const WEEK: i128 = 7 * DAY;
/// Longest single duration accepted.
const MAX_INPUT: usize = 200;
/// Largest duration accepted, about 31,700 years.
const MAX_NS: i128 = 1_000_000_000_000 * NS;
/// Lines and bytes accepted by [`sum`].
const MAX_LINES: usize = 5_000;
const MAX_SUM_BYTES: usize = 256 * 1024;

/// One length in every supported notation.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DurationOut {
    /// How the input was read, e.g. "Units (1d 2h 3m)".
    pub label: String,
    pub negative: bool,
    pub seconds: String,
    pub millis: String,
    /// `1d 2h 3m 4s`.
    pub short: String,
    /// `1 day 2 hours 3 minutes 4 seconds`.
    pub words: String,
    /// `26:03:04`, hours not wrapped.
    pub clock: String,
    /// `1d 02:03:04`.
    pub clock_days: String,
    /// `1-02:03:04`, as `ps -o etime` and Slurm write it.
    pub ps: String,
    /// `1.02:03:04`, .NET TimeSpan and PowerShell.
    pub dotnet: String,
    /// `P1DT2H3M4S`.
    pub iso: String,
    pub minutes: String,
    pub hours: String,
    pub days: String,
    pub weeks: String,
    pub notes: Vec<String>,
}

/// A line of [`sum`] input that could not be read.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SumError {
    pub line: usize,
    pub text: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SumOut {
    pub count: usize,
    pub total: Option<DurationOut>,
    pub average: Option<DurationOut>,
    pub errors: Vec<SumError>,
}

/// Parse and describe one duration.
pub fn convert(input: &str) -> Result<DurationOut, String> {
    let (ns, label, notes) = parse(input)?;
    Ok(describe(ns, label, notes))
}

/// Add up one duration per line (blank lines and `#` comments skipped).
pub fn sum(text: &str) -> Result<SumOut, String> {
    if text.len() > MAX_SUM_BYTES {
        return Err("input longer than 256 KB".into());
    }
    let mut total: i128 = 0;
    let mut count = 0usize;
    let mut errors = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i >= MAX_LINES {
            return Err(format!("more than {MAX_LINES} lines"));
        }
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        match parse(t) {
            Ok((ns, _, _)) => {
                total += ns;
                count += 1;
            }
            Err(e) => errors.push(SumError {
                line: i + 1,
                text: t.chars().take(80).collect(),
                message: e,
            }),
        }
    }
    let (total_out, average) = if count == 0 {
        (None, None)
    } else {
        (
            Some(describe(total, "Total".into(), Vec::new())),
            Some(describe(
                total / count as i128,
                "Average".into(),
                Vec::new(),
            )),
        )
    };
    Ok(SumOut {
        count,
        total: total_out,
        average,
        errors,
    })
}

/// Read a duration into nanoseconds, with how it was read and any notes.
pub fn parse(input: &str) -> Result<(i128, String, Vec<String>), String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("enter a duration".into());
    }
    if s.len() > MAX_INPUT {
        return Err("input longer than 200 characters".into());
    }
    let (neg, body) = match s.strip_prefix('-') {
        Some(rest) => (true, rest.trim_start()),
        None => (false, s.strip_prefix('+').unwrap_or(s).trim_start()),
    };
    let mut notes = Vec::new();
    let (ns, label) = if body.starts_with(['P', 'p']) {
        (iso(body)?, "ISO 8601 duration")
    } else if body.contains(':') {
        clock(body, &mut notes)?
    } else if is_number(body) {
        (decimal(body, NS).ok_or("number out of range")?, "Seconds")
    } else {
        (units(body)?, "Units")
    };
    if ns > MAX_NS {
        return Err("longer than 1,000,000,000,000 seconds".into());
    }
    Ok((if neg { -ns } else { ns }, label.into(), notes))
}

fn is_number(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_digit() || c == '.')
        && s.chars().filter(|&c| c == '.').count() <= 1
        && s.chars().any(|c| c.is_ascii_digit())
}

/// `digits[.digits]` times `unit` nanoseconds, rounded to the nanosecond.
fn decimal(s: &str, unit: i128) -> Option<i128> {
    if !is_number(s) {
        return None;
    }
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if int.len() > 15 || frac.len() > 18 {
        return None;
    }
    let i: i128 = if int.is_empty() { 0 } else { int.parse().ok()? };
    let mut v = i.checked_mul(unit)?;
    if !frac.is_empty() {
        let f: i128 = frac.parse().ok()?;
        let scale = 10i128.pow(frac.len() as u32);
        v = v.checked_add((f * unit + scale / 2) / scale)?;
    }
    (v <= MAX_NS).then_some(v)
}

fn unit_ns(u: &str) -> Result<i128, String> {
    Ok(match u {
        "ns" | "nsec" | "nanosecond" | "nanoseconds" => 1,
        "us" | "µs" | "usec" | "microsecond" | "microseconds" => 1_000,
        "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => 1_000_000,
        "s" | "sec" | "secs" | "second" | "seconds" => NS,
        "m" | "min" | "mins" | "minute" | "minutes" => MINUTE,
        "h" | "hr" | "hrs" | "hour" | "hours" => HOUR,
        "d" | "day" | "days" => DAY,
        "w" | "wk" | "wks" | "week" | "weeks" => WEEK,
        "mo" | "mon" | "month" | "months" | "y" | "yr" | "yrs" | "year" | "years" => {
            return Err(
                "months and years have no fixed length; use the Between tab with two dates".into(),
            );
        }
        _ => return Err(format!("unknown unit: {u}")),
    })
}

/// `1d 2h 3m 4s`, `2 hours, 30 minutes`, `1.5h`, `90min`, `1h and 5m`.
fn units(s: &str) -> Result<i128, String> {
    let lower = s.to_lowercase();
    let chars: Vec<char> = lower.chars().collect();
    let mut i = 0;
    let mut total: i128 = 0;
    let mut any = false;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || c == ',' {
            i += 1;
            continue;
        }
        if c.is_alphabetic() {
            let start = i;
            while i < chars.len() && chars[i].is_alphabetic() {
                i += 1;
            }
            let w: String = chars[start..i].iter().collect();
            if w == "and" {
                continue;
            }
            return Err(format!("expected a number before \"{w}\""));
        }
        let start = i;
        while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
            i += 1;
        }
        if start == i {
            return Err(format!("unexpected \"{c}\""));
        }
        let num: String = chars[start..i].iter().collect();
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        let ustart = i;
        while i < chars.len() && (chars[i].is_alphabetic() || chars[i] == 'µ') {
            i += 1;
        }
        let unit: String = chars[ustart..i].iter().collect();
        if unit.is_empty() {
            return Err(format!("{num} needs a unit, such as s, m, h or d"));
        }
        let v = decimal(&num, unit_ns(&unit)?).ok_or("number out of range")?;
        total = total.checked_add(v).ok_or("number out of range")?;
        if total > MAX_NS {
            return Err("longer than 1,000,000,000,000 seconds".into());
        }
        any = true;
    }
    if !any {
        return Err("not a recognized duration".into());
    }
    Ok(total)
}

/// `HH:MM:SS[.f]`, `MM:SS`, with an optional day part: `1-02:03:04`,
/// `1.02:03:04`, `1d 02:03:04` or `1 day 02:03:04`.
fn clock(s: &str, notes: &mut Vec<String>) -> Result<(i128, &'static str), String> {
    let mut days: i128 = 0;
    let mut rest = s;
    let mut label = "Clock (HH:MM:SS)";
    if let Some((d, r)) = s.split_once('-') {
        days = d.trim().parse().map_err(|_| "day part is not a number")?;
        rest = r;
        label = "Days and clock (D-HH:MM:SS, ps)";
    } else if let Some((first, r)) = s.split_once(char::is_whitespace) {
        let f = first.to_lowercase();
        let num = f
            .strip_suffix("days")
            .or_else(|| f.strip_suffix("day"))
            .or_else(|| f.strip_suffix('d'))
            .unwrap_or(&f);
        let mut r = r.trim_start();
        if num == f {
            // `1 day 02:03:04`: the unit is the next word.
            let (word, after) = r.split_once(char::is_whitespace).unwrap_or((r, ""));
            if !matches!(word.to_lowercase().as_str(), "d" | "day" | "days") {
                return Err("not a recognized duration".into());
            }
            r = after.trim_start();
        }
        days = num.parse().map_err(|_| "day part is not a number")?;
        rest = r;
        label = "Days and clock";
    } else if let Some((d, r)) = s.split_once('.')
        && r.contains(':')
    {
        days = d.parse().map_err(|_| "day part is not a number")?;
        rest = r;
        label = "Days and clock (d.HH:MM:SS, .NET)";
    }
    if days > 100_000_000 {
        return Err("too many days".into());
    }
    let parts: Vec<&str> = rest.trim().split(':').collect();
    let (h, m, sec) = match parts.as_slice() {
        [m, s] => {
            if label == "Clock (HH:MM:SS)" {
                label = "Clock (MM:SS)";
                notes.push(
                    "Two parts are read as minutes:seconds, as ps and media players write them; write 02:30:00 for hours."
                        .into(),
                );
            }
            ("0", *m, *s)
        }
        [h, m, s] => (*h, *m, *s),
        _ => return Err("expected HH:MM:SS or MM:SS".into()),
    };
    let int = |p: &str, what: &str| -> Result<i128, String> {
        if p.is_empty() || p.len() > 12 || !p.chars().all(|c| c.is_ascii_digit()) {
            return Err(format!("{what} is not a number"));
        }
        p.parse().map_err(|_| format!("{what} is not a number"))
    };
    let hours = int(h, "hours")?;
    let mins = int(m, "minutes")?;
    let secs = decimal(sec, NS).ok_or("seconds is not a number")?;
    let leading_hours = parts.len() == 3;
    if (leading_hours && mins >= 60) || secs >= 60 * NS {
        return Err("minutes and seconds must be below 60".into());
    }
    if leading_hours && days > 0 && hours >= 24 {
        return Err("hours must be below 24 when days are given".into());
    }
    let ns = days * DAY + hours * HOUR + mins * MINUTE + secs;
    Ok((ns, label))
}

/// ISO 8601 `PnW` or `PnDTnHnMnS`; years and months refused.
fn iso(s: &str) -> Result<i128, String> {
    let up = s.to_ascii_uppercase();
    let body = &up[1..];
    if body.is_empty() {
        return Err("ISO duration has no parts".into());
    }
    let (date, time) = match body.split_once('T') {
        Some((d, t)) => {
            if t.is_empty() {
                return Err("nothing after T".into());
            }
            (d, Some(t))
        }
        None => (body, None),
    };
    let mut total: i128 = 0;
    let mut walk = |part: &str, in_time: bool| -> Result<(), String> {
        let mut num = String::new();
        for c in part.chars() {
            if c.is_ascii_digit() || c == '.' || c == ',' {
                num.push(if c == ',' { '.' } else { c });
                continue;
            }
            if num.is_empty() {
                return Err(format!("number missing before {c}"));
            }
            let unit = match (c, in_time) {
                ('W', false) => WEEK,
                ('D', false) => DAY,
                ('H', true) => HOUR,
                ('M', true) => MINUTE,
                ('S', true) => NS,
                ('Y', false) | ('M', false) => {
                    return Err(
                        "years and months have no fixed length; use the Between tab with two dates"
                            .into(),
                    );
                }
                _ => return Err(format!("unexpected {c} in ISO duration")),
            };
            total = total
                .checked_add(decimal(&num, unit).ok_or("number out of range")?)
                .ok_or("number out of range")?;
            num.clear();
        }
        if num.is_empty() {
            Ok(())
        } else {
            Err("number without a unit at the end".into())
        }
    };
    walk(date, false)?;
    if let Some(t) = time {
        walk(t, true)?;
    }
    Ok(total)
}

/// Fraction digits of `ns` below one unit of `unit_ns`, trimmed: ".25".
fn frac(rem: i128, digits: u32) -> String {
    if rem == 0 {
        return String::new();
    }
    let s = format!("{:0width$}", rem, width = digits as usize);
    format!(".{}", s.trim_end_matches('0'))
}

fn plural(n: i128, one: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {one}s")
    }
}

/// `x` with up to `places` decimals, trailing zeros removed.
fn dec(x: f64, places: usize) -> String {
    let s = format!("{x:.places$}");
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        s
    }
}

/// Describe `ns` in every notation.
pub fn describe(ns: i128, label: String, notes: Vec<String>) -> DurationOut {
    let negative = ns < 0;
    let a = ns.abs();
    let sign = if negative { "-" } else { "" };
    let total_s = a / NS;
    let sub = a % NS;
    let (d, h, m, s) = (
        total_s / 86_400,
        total_s % 86_400 / 3_600,
        total_s % 3_600 / 60,
        total_s % 60,
    );
    let fs = frac(sub, 9);

    let mut short = Vec::new();
    let mut words = Vec::new();
    for (n, u, w) in [(d, "d", "day"), (h, "h", "hour"), (m, "m", "minute")] {
        if n > 0 {
            short.push(format!("{n}{u}"));
            words.push(plural(n, w));
        }
    }
    if s > 0 || sub > 0 || short.is_empty() {
        if total_s == 0 && sub > 0 {
            // Below a second: the largest unit that keeps a whole number.
            let (v, u, w) = if sub % 1_000_000 == 0 {
                (sub / 1_000_000, "ms", "millisecond")
            } else if sub % 1_000 == 0 {
                (sub / 1_000, "µs", "microsecond")
            } else {
                (sub, "ns", "nanosecond")
            };
            short.push(format!("{v}{u}"));
            words.push(plural(v, w));
        } else {
            short.push(format!("{s}{fs}s"));
            words.push(if sub == 0 {
                plural(s, "second")
            } else {
                format!("{s}{fs} seconds")
            });
        }
    }

    let hms = format!("{:02}:{:02}{fs}", m, s);
    let clock = format!("{sign}{:02}:{hms}", total_s / 3_600);
    let day_clock = format!("{h:02}:{hms}");
    let clock_days = if d > 0 {
        format!("{sign}{d}d {day_clock}")
    } else {
        clock.clone()
    };
    let ticks = sub / 100;
    let dotnet_frac = if ticks > 0 {
        format!(".{ticks:07}")
    } else {
        String::new()
    };
    let dotnet = if d > 0 {
        format!("{sign}{d}.{h:02}:{m:02}:{s:02}{dotnet_frac}")
    } else {
        format!("{sign}{h:02}:{m:02}:{s:02}{dotnet_frac}")
    };
    let ps = if d > 0 {
        format!("{sign}{d}-{day_clock}")
    } else if h > 0 {
        format!("{sign}{day_clock}")
    } else {
        format!("{sign}{hms}")
    };
    let mut iso = format!("{sign}P");
    if d > 0 {
        iso.push_str(&format!("{d}D"));
    }
    if h > 0 || m > 0 || s > 0 || sub > 0 || d == 0 {
        iso.push('T');
        if h > 0 {
            iso.push_str(&format!("{h}H"));
        }
        if m > 0 {
            iso.push_str(&format!("{m}M"));
        }
        if s > 0 || sub > 0 || (h == 0 && m == 0) {
            iso.push_str(&format!("{s}{fs}S"));
        }
    }
    let f = a as f64 / NS as f64;
    DurationOut {
        label,
        negative,
        seconds: format!("{sign}{total_s}{fs}"),
        millis: format!("{sign}{}{}", a / 1_000_000, frac(a % 1_000_000, 6)),
        short: format!("{sign}{}", short.join(" ")),
        words: format!("{sign}{}", words.join(" ")),
        clock,
        clock_days,
        ps,
        dotnet,
        iso,
        minutes: format!("{sign}{}", dec(f / 60.0, 6)),
        hours: format!("{sign}{}", dec(f / 3_600.0, 6)),
        days: format!("{sign}{}", dec(f / 86_400.0, 6)),
        weeks: format!("{sign}{}", dec(f / 604_800.0, 6)),
        notes,
    }
}

/// `13 weeks 2 days 4 hours`: an exact length with weeks as the top unit.
pub fn weeks_words(ns: i128) -> String {
    let a = ns.abs();
    let w = a / WEEK;
    let rest = describe(a % WEEK, String::new(), Vec::new());
    match (w, a % WEEK == 0) {
        (0, _) => rest.words,
        (_, true) => plural(w, "week"),
        _ => format!("{} {}", plural(w, "week"), rest.words),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(s: &str) -> i128 {
        parse(s).unwrap().0
    }

    #[test]
    fn reads_every_notation() {
        let want = 93_784 * NS;
        for s in [
            "93784",
            "1d 2h 3m 4s",
            "1 day, 2 hours, 3 minutes and 4 seconds",
            "26:03:04",
            "1-02:03:04",
            "1.02:03:04",
            "1d 02:03:04",
            "1 day 02:03:04",
            "P1DT2H3M4S",
            "p1dt2h3m4s",
            "26h 184s",
        ] {
            assert_eq!(secs(s), want, "{s}");
        }
    }

    #[test]
    fn fractions_and_small_units() {
        assert_eq!(secs("1.5h"), 90 * MINUTE);
        assert_eq!(secs("0.25d"), 6 * HOUR);
        assert_eq!(secs("1500ms"), 1_500_000_000);
        assert_eq!(secs("250 µs"), 250_000);
        assert_eq!(secs("00:00:01.250"), 1_250_000_000);
        assert_eq!(secs("PT0,5S"), NS / 2);
        assert_eq!(secs("P2W"), 14 * DAY);
        assert_eq!(secs("-90m"), -90 * MINUTE);
        assert_eq!(secs("2.5"), 2_500_000_000);
    }

    #[test]
    fn mm_ss_is_noted() {
        let (ns, label, notes) = parse("05:30").unwrap();
        assert_eq!(ns, 330 * NS);
        assert_eq!(label, "Clock (MM:SS)");
        assert_eq!(notes.len(), 1);
    }

    #[test]
    fn rejects_bad_input() {
        for s in [
            "",
            "abc",
            "5 fortnights",
            "3 months",
            "P1Y",
            "P1M",
            "1:75:00",
            "10:61",
            "PT",
            "P5",
            "1h 5",
            &"9".repeat(300),
            "99999999999999h",
        ] {
            assert!(parse(s).is_err(), "{s} should fail");
        }
        assert!(parse("3 months").unwrap_err().contains("Between"));
    }

    #[test]
    fn writes_every_notation() {
        let d = convert("93784.25").unwrap();
        assert_eq!(d.short, "1d 2h 3m 4.25s");
        assert_eq!(d.words, "1 day 2 hours 3 minutes 4.25 seconds");
        assert_eq!(d.clock, "26:03:04.25");
        assert_eq!(d.clock_days, "1d 02:03:04.25");
        assert_eq!(d.ps, "1-02:03:04.25");
        assert_eq!(d.dotnet, "1.02:03:04.2500000");
        assert_eq!(d.iso, "P1DT2H3M4.25S");
        assert_eq!(d.millis, "93784250");
        assert_eq!(d.seconds, "93784.25");
        assert_eq!(d.hours, "26.051181");
        let z = convert("0s").unwrap();
        assert_eq!(
            (z.short.as_str(), z.iso.as_str(), z.clock.as_str()),
            ("0s", "PT0S", "00:00:00")
        );
        assert_eq!(convert("500ms").unwrap().short, "500ms");
        assert_eq!(convert("1d").unwrap().iso, "P1D");
        assert_eq!(convert("-5m").unwrap().clock, "-00:05:00");
        assert_eq!(convert("90s").unwrap().ps, "01:30");
    }

    #[test]
    fn sums_lines() {
        let out = sum("1h\n30m\n\n# lunch\n00:30:00\nnope\n").unwrap();
        assert_eq!(out.count, 3);
        assert_eq!(out.total.unwrap().short, "2h");
        assert_eq!(out.average.unwrap().short, "40m");
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].line, 6);
        assert!(sum("").unwrap().total.is_none());
        assert!(sum(&"1s\n".repeat(6000)).is_err());
    }

    #[test]
    fn weeks() {
        assert_eq!(weeks_words(93 * DAY + 4 * HOUR), "13 weeks 2 days 4 hours");
        assert_eq!(weeks_words(14 * DAY), "2 weeks");
        assert_eq!(weeks_words(3 * HOUR), "3 hours");
    }
}
