//! Five-field cron (Vixie cron and cronie, as in crontab(5)): parse into a
//! [`Schedule`], and write a schedule back as cron fields.

use super::sched::{self, Schedule};

/// Longest expression accepted.
pub const MAX_EXPR: usize = 512;

/// A parsed cron schedule, or @reboot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spec {
    Reboot,
    At(Schedule),
}

const MONTH_NAMES: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const DOW_NAMES: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

/// The @ shorthands and what they mean.
pub fn macro_fields(m: &str) -> Option<&'static str> {
    Some(match m.to_ascii_lowercase().as_str() {
        "@yearly" | "@annually" => "0 0 1 1 *",
        "@monthly" => "0 0 1 * *",
        "@weekly" => "0 0 * * 0",
        "@daily" | "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        _ => return None,
    })
}

fn name_value(tok: &str, names: &[&str], offset: u32) -> Option<u32> {
    let t = tok.to_ascii_lowercase();
    names
        .iter()
        .position(|n| *n == t)
        .map(|i| i as u32 + offset)
}

fn number(tok: &str, field: &str, names: Option<(&[&str], u32)>) -> Result<u32, String> {
    if let Ok(v) = tok.parse::<u32>() {
        return Ok(v);
    }
    if let Some((names, off)) = names
        && let Some(v) = name_value(tok, names, off)
    {
        return Ok(v);
    }
    Err(format!(
        "{field}: \"{tok}\" is not a number{}",
        if names.is_some() { " or a name" } else { "" }
    ))
}

/// Quartz-only tokens: `?`, `#`, `L`, `LW`, `15W`, `5L`, `L-3`.
fn is_quartz(text: &str) -> bool {
    text.contains(['?', '#'])
        || text.split(',').any(|p| {
            let u = p.to_ascii_uppercase();
            let digits = |s: &str| s.chars().all(|c| c.is_ascii_digit());
            u == "L"
                || u == "LW"
                || u.starts_with("L-")
                || (u.len() > 1
                    && (u.ends_with('W') || u.ends_with('L'))
                    && digits(&u[..u.len() - 1]))
        })
}

/// One field: `*`, `5`, `1-5`, `*/15`, `1-30/2`, lists of those, and names.
fn field(
    text: &str,
    field_name: &str,
    min: u32,
    max: u32,
    names: Option<(&[&str], u32)>,
    warnings: &mut Vec<String>,
) -> Result<u64, String> {
    if text.is_empty() {
        return Err(format!("{field_name} is empty"));
    }
    if is_quartz(text) {
        return Err(format!(
            "{field_name}: \"{text}\" uses Quartz syntax (?, L, W or #), which crontab does not support"
        ));
    }
    let mut bits = 0u64;
    for part in text.split(',') {
        if part.is_empty() {
            return Err(format!("{field_name}: empty list item in \"{text}\""));
        }
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                let n: u32 = s
                    .parse()
                    .map_err(|_| format!("{field_name}: step \"{s}\" is not a number"))?;
                if n == 0 {
                    return Err(format!("{field_name}: a step of 0 never matches"));
                }
                (r, n)
            }
            None => (part, 1),
        };
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once('-') {
            let a = number(a, field_name, names)?;
            let b = number(b, field_name, names)?;
            if a > b {
                return Err(format!("{field_name}: range {range} runs backwards"));
            }
            (a, b)
        } else {
            let a = number(range, field_name, names)?;
            if step > 1 {
                warnings.push(format!("{field_name}: \"{part}\" means {a} through {max} every {step}; some crons reject it, write {a}-{max}/{step} to be safe"));
                (a, max)
            } else {
                (a, a)
            }
        };
        if lo < min || hi > max {
            return Err(format!("{field_name}: {range} is outside {min} to {max}"));
        }
        let mut v = lo;
        while v <= hi {
            bits |= 1u64 << v;
            v += step;
        }
    }
    Ok(bits)
}

/// Parse five cron fields (or an @ shorthand). Warnings are notes that do
/// not stop the schedule from working.
pub fn parse(expr: &str) -> Result<(Spec, Vec<String>), String> {
    let expr = expr.trim();
    if expr.len() > MAX_EXPR {
        return Err("The expression is too long.".into());
    }
    if expr.is_empty() {
        return Err("Type a cron expression, for example 30 2 * * 1-5.".into());
    }
    let mut warnings = Vec::new();
    if expr.starts_with('@') {
        let word = expr.split_whitespace().next().unwrap_or("");
        if word.eq_ignore_ascii_case("@reboot") {
            return Ok((Spec::Reboot, warnings));
        }
        let f = macro_fields(word).ok_or_else(|| format!("{word} is not a cron shorthand (@yearly, @monthly, @weekly, @daily, @hourly, @reboot)"))?;
        return parse(f);
    }
    let parts: Vec<&str> = expr.split_whitespace().collect();
    match parts.len() {
        5 => {}
        6 | 7 => {
            return Err(format!(
                "{} fields: this looks like Quartz or Spring cron (seconds first{}). crontab uses five: minute hour day-of-month month day-of-week.",
                parts.len(),
                if parts.len() == 7 { ", year last" } else { "" }
            ));
        }
        n => {
            return Err(format!(
                "{n} fields; cron needs five: minute hour day-of-month month day-of-week."
            ));
        }
    }
    let minutes = field(parts[0], "Minute", 0, 59, None, &mut warnings)?;
    let hours = field(parts[1], "Hour", 0, 23, None, &mut warnings)? as u32;
    let days = field(parts[2], "Day of month", 1, 31, None, &mut warnings)? as u32;
    let months = field(
        parts[3],
        "Month",
        1,
        12,
        Some((&MONTH_NAMES, 1)),
        &mut warnings,
    )? as u16;
    let mut dow = field(
        parts[4],
        "Day of week",
        0,
        7,
        Some((&DOW_NAMES, 0)),
        &mut warnings,
    )?;
    if dow & (1 << 7) != 0 {
        dow = (dow & !(1 << 7)) | 1;
    }
    let dom_star = parts[2].starts_with('*');
    let dow_star = parts[4].starts_with('*');
    if !dom_star && !dow_star {
        warnings.push("Both day-of-month and day-of-week are set, so cron runs on days matching either one (OR), not both.".into());
    } else if (parts[2].starts_with("*/") && !dow_star) || (parts[4].starts_with("*/") && !dom_star)
    {
        warnings.push("A day field starting with * counts as unrestricted for cron's OR rule, so the two day fields are combined with AND here.".into());
    }
    let s = Schedule {
        seconds: 1,
        minutes,
        hours,
        days,
        days_from_end: 0,
        months,
        weekdays: dow as u8,
        years: None,
        dom_star,
        dow_star,
        day_or: true,
    };
    if !sched::ever_runs(&s) {
        warnings.push("This schedule never runs: no month has that day.".into());
    }
    Ok((Spec::At(s), warnings))
}

/// Write a set as a cron field: `*`, `*/n`, ranges and lists.
pub fn field_text(bits: u64, min: u32, max: u32) -> String {
    let vals = sched::values(bits);
    if vals.len() as u32 == max - min + 1 {
        return "*".into();
    }
    // Steps only where they read well (not */6 for January and July).
    if let Some(n) = sched::step_of(&vals, min, max).filter(|_| vals.len() >= 3 && max - min >= 23)
    {
        return format!("*/{n}");
    }
    sched::runs(&vals)
        .into_iter()
        .map(|(a, b, _)| {
            if a == b {
                a.to_string()
            } else {
                format!("{a}-{b}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// A schedule as five cron fields, or why it cannot be one.
pub fn format(s: &Schedule) -> Result<String, String> {
    if s.seconds != 1 {
        return Err(
            "cron has no seconds field; this schedule runs at seconds other than :00.".into(),
        );
    }
    if s.years.is_some() {
        return Err("cron has no year field.".into());
    }
    if s.days_from_end != 0 {
        return Err("crontab cannot count days from the end of the month (no L). Run daily on 28-31 and test the date in the command.".into());
    }
    let dom = if s.dom_star {
        "*".to_string()
    } else {
        field_text(s.days as u64, 1, 31)
    };
    let dow = if s.dow_star {
        "*".to_string()
    } else {
        field_text(s.weekdays as u64, 0, 6)
    };
    if !s.day_or && dom != "*" && dow != "*" {
        return Err("This needs a day of the month AND a weekday; cron would treat the two as OR. Put the weekday test in the command instead.".into());
    }
    Ok(format!(
        "{} {} {} {} {}",
        field_text(s.minutes, 0, 59),
        field_text(s.hours as u64, 0, 23),
        dom,
        field_text(s.months as u64, 1, 12),
        dow
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sched(e: &str) -> Schedule {
        match parse(e).unwrap().0 {
            Spec::At(s) => s,
            Spec::Reboot => panic!("reboot"),
        }
    }

    #[test]
    fn parses_fields() {
        let s = sched("*/15 9-17 * * mon-fri");
        assert_eq!(sched::values(s.minutes), [0, 15, 30, 45]);
        assert_eq!(sched::values(s.hours as u64), (9..=17).collect::<Vec<_>>());
        assert_eq!(s.weekdays, 0b0011_1110);
        assert!(s.dom_star && !s.dow_star);
        let s = sched("0 0 1,15 jan,JUL 7");
        assert_eq!(s.weekdays, 1);
        assert_eq!(s.months, 1 << 1 | 1 << 7);
        assert_eq!(sched("@daily"), sched("0 0 * * *"));
        assert_eq!(parse("@reboot").unwrap().0, Spec::Reboot);
    }

    #[test]
    fn rejects_bad_input() {
        for (e, want) in [
            ("60 * * * *", "outside 0 to 59"),
            ("* * * *", "4 fields"),
            ("0 0 12 * * ?", "Quartz"),
            ("0 0 L * *", "Quartz"),
            ("5-1 * * * *", "backwards"),
            ("*/0 * * * *", "step of 0"),
            ("x * * * *", "not a number"),
            ("@often", "not a cron shorthand"),
            ("1,,2 * * * *", "empty list item"),
        ] {
            let err = parse(e).unwrap_err();
            assert!(err.contains(want), "{e}: {err}");
        }
    }

    #[test]
    fn warnings() {
        let (_, w) = parse("0 0 1 * 1").unwrap();
        assert!(w[0].contains("OR"));
        let (_, w) = parse("0 0 30 2 *").unwrap();
        assert!(w.iter().any(|x| x.contains("never runs")));
        let (_, w) = parse("5/10 * * * *").unwrap();
        assert!(w[0].contains("5-59/10"));
    }

    #[test]
    fn round_trip() {
        for e in [
            "*/15 9-17 * * 1-5",
            "30 2 * * *",
            "0 0 1,15 1,7 *",
            "0 */6 * * 0,6",
            "0 0 1 * 1",
        ] {
            assert_eq!(format(&sched(e)).unwrap(), e);
        }
        assert_eq!(format(&sched("0 0 * * 1,2,3,4,5")).unwrap(), "0 0 * * 1-5");
    }
}
