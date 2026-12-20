//! systemd calendar events (`OnCalendar=`, systemd.time(7)): parse into a
//! [`Schedule`] and write schedules back in systemd's normalized form.

use super::sched::{self, ALL_DAYS, ALL_MONTHS, ALL_WEEKDAYS, Schedule};

const WD_SHORT: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const WD_LONG: [&str; 7] = [
    "sunday",
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
];

/// A parsed calendar event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub schedule: Schedule,
    /// Time zone named at the end of the expression, if any.
    pub zone: Option<String>,
}

/// systemd's shorthands, expanded.
pub fn shorthand(word: &str) -> Option<&'static str> {
    Some(match word.to_ascii_lowercase().as_str() {
        "minutely" => "*-*-* *:*:00",
        "hourly" => "*-*-* *:00:00",
        "daily" => "*-*-* 00:00:00",
        "monthly" => "*-*-01 00:00:00",
        "weekly" => "Mon *-*-* 00:00:00",
        "yearly" | "annually" => "*-01-01 00:00:00",
        "quarterly" => "*-01,04,07,10-01 00:00:00",
        "semiannually" => "*-01,07-01 00:00:00",
        _ => return None,
    })
}

fn weekday_of(tok: &str) -> Result<u32, String> {
    let t = tok.to_ascii_lowercase();
    WD_LONG
        .iter()
        .position(|n| *n == t || (t.len() == 3 && n.starts_with(&t)))
        .map(|i| i as u32)
        .ok_or_else(|| format!("\"{tok}\" is not a weekday (Mon, Tue, ... or Monday, ...)"))
}

fn weekdays(text: &str) -> Result<u8, String> {
    let mut bits = 0u8;
    for part in text.split(',') {
        let (a, b) = match part.split_once("..").or_else(|| part.split_once('-')) {
            Some((a, b)) => (weekday_of(a)?, weekday_of(b)?),
            None => {
                let v = weekday_of(part)?;
                (v, v)
            }
        };
        // Ranges wrap like systemd's do not; keep them forward only.
        if a > b {
            // Mon..Sun: Sunday is 0 here but last in systemd's week.
            if b == 0 {
                for v in a..=6 {
                    bits |= 1 << v;
                }
                bits |= 1;
                continue;
            }
            return Err(format!("weekday range {part} runs backwards"));
        }
        for v in a..=b {
            bits |= 1 << v;
        }
    }
    Ok(bits)
}

/// One component: `*`, `5`, `1..5`, `0/15`, `*/15`, `1..20/3`, and lists.
fn component(text: &str, name: &str, min: u32, max: u32) -> Result<u64, String> {
    let mut bits = 0u64;
    if text.is_empty() {
        return Err(format!("{name} is empty"));
    }
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => {
                let n: u32 = s
                    .parse()
                    .map_err(|_| format!("{name}: step \"{s}\" is not a number"))?;
                if n == 0 {
                    return Err(format!("{name}: a step of 0 never matches"));
                }
                (r, n)
            }
            None => (part, 1),
        };
        let num = |s: &str| -> Result<u32, String> {
            if s.contains('.') && !s.contains("..") {
                return Err(format!(
                    "{name}: fractions (\"{s}\") are not supported here"
                ));
            }
            s.parse::<u32>()
                .map_err(|_| format!("{name}: \"{s}\" is not a number"))
        };
        let (lo, hi) = if range == "*" {
            (min, max)
        } else if let Some((a, b)) = range.split_once("..") {
            (num(a)?, num(b)?)
        } else {
            let a = num(range)?;
            (a, if step > 1 { max } else { a })
        };
        if lo > hi {
            return Err(format!("{name}: range {range} runs backwards"));
        }
        if lo < min || hi > max {
            return Err(format!("{name}: {range} is outside {min} to {max}"));
        }
        let mut v = lo;
        while v <= hi {
            bits |= 1u64 << v;
            v += step;
        }
    }
    Ok(bits)
}

fn years(text: &str) -> Result<Option<Vec<i16>>, String> {
    if text == "*" {
        return Ok(None);
    }
    // Years are 1970..=2199; store them as a list.
    let mut out = Vec::new();
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (
                r,
                s.parse::<i16>()
                    .map_err(|_| format!("Year: step \"{s}\" is not a number"))?
                    .max(1),
            ),
            None => (part, 1),
        };
        let num = |s: &str| {
            s.parse::<i16>()
                .map_err(|_| format!("Year: \"{s}\" is not a number"))
        };
        let (lo, hi) = match range.split_once("..") {
            Some((a, b)) => (num(a)?, num(b)?),
            None if range == "*" => (1970, 2199),
            None => {
                let a = num(range)?;
                (a, if step > 1 { 2199 } else { a })
            }
        };
        if !(1970..=2199).contains(&lo) || !(1970..=2199).contains(&hi) || lo > hi {
            return Err(format!("Year: {range} is outside 1970 to 2199"));
        }
        let mut y = lo;
        while y <= hi {
            out.push(y);
            y += step;
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(Some(out))
}

fn date(text: &str, s: &mut Schedule) -> Result<(), String> {
    let (ym, day, from_end) = match text.split_once('~') {
        Some((a, b)) => (a, b, true),
        None => match text.rsplit_once('-') {
            Some((a, b)) => (a, b, false),
            None => {
                return Err(format!(
                    "\"{text}\" is not a date (YYYY-MM-DD, *-*-*, *-*-01)"
                ));
            }
        },
    };
    let (y, m) = match ym.split_once('-') {
        Some((y, m)) => (y, m),
        None => ("*", ym),
    };
    s.years = years(y)?;
    s.months = component(m, "Month", 1, 12)? as u16;
    if from_end {
        s.days = 0;
        s.days_from_end = component(day, "Days from end", 1, 31)? as u32;
        s.dom_star = true;
    } else {
        s.days = component(day, "Day", 1, 31)? as u32;
        s.dom_star = day == "*";
    }
    Ok(())
}

fn time(text: &str, s: &mut Schedule) -> Result<(), String> {
    let parts: Vec<&str> = text.split(':').collect();
    let (h, m, sec) = match parts.as_slice() {
        [h, m] => (*h, *m, "00"),
        [h, m, sec] => (*h, *m, *sec),
        _ => return Err(format!("\"{text}\" is not a time (HH:MM or HH:MM:SS)")),
    };
    s.hours = component(h, "Hour", 0, 23)? as u32;
    s.minutes = component(m, "Minute", 0, 59)?;
    s.seconds = component(sec, "Second", 0, 59)?;
    Ok(())
}

/// Parse one calendar event.
pub fn parse(expr: &str) -> Result<Event, String> {
    let expr = expr.trim();
    if expr.is_empty() {
        return Err("Type a calendar event, for example Mon..Fri *-*-* 02:30:00.".into());
    }
    if expr.len() > super::cron::MAX_EXPR {
        return Err("The expression is too long.".into());
    }
    let mut toks: Vec<&str> = expr.split_whitespace().collect();
    let mut zone = None;
    if let Some(last) = toks.last()
        && toks.len() > 1
        && (last.contains('/')
            && !last.contains(':')
            && last.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            || last.eq_ignore_ascii_case("UTC"))
    {
        zone = Some(last.to_string());
        toks.pop();
    }
    if toks.len() == 1
        && let Some(full) = shorthand(toks[0])
    {
        let mut e = parse(full)?;
        e.zone = zone;
        return Ok(e);
    }
    let mut s = Schedule {
        seconds: 1,
        minutes: 1,
        hours: 1,
        days: ALL_DAYS,
        months: ALL_MONTHS,
        weekdays: ALL_WEEKDAYS,
        dom_star: true,
        dow_star: true,
        day_or: false,
        ..Default::default()
    };
    let mut i = 0;
    if let Some(t) = toks.first()
        && t.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
    {
        s.weekdays = weekdays(t)?;
        s.dow_star = s.weekdays == ALL_WEEKDAYS;
        i = 1;
    }
    let mut seen_date = false;
    let mut seen_time = false;
    for t in &toks[i..] {
        if t.contains(':') && !seen_time {
            time(t, &mut s)?;
            seen_time = true;
        } else if (t.contains('-') || t.contains('~')) && !seen_date && !seen_time {
            date(t, &mut s)?;
            seen_date = true;
        } else {
            return Err(format!(
                "\"{t}\" is not understood here; the form is [weekdays] [date] [time] [zone]"
            ));
        }
    }
    if !seen_date && !seen_time && i == 0 {
        return Err("Nothing to schedule.".into());
    }
    if !seen_time {
        // systemd: a date with no time means midnight.
        s.hours = 1;
        s.minutes = 1;
        s.seconds = 1;
    }
    if !sched::ever_runs(&s) {
        return Err("This event never elapses: no date matches it.".into());
    }
    Ok(Event { schedule: s, zone })
}

fn two(v: u32) -> String {
    format!("{v:02}")
}

/// One component in systemd's form: `*`, `00/15`, `09..17`, `01,15`.
fn comp_text(bits: u64, min: u32, max: u32, width: bool) -> String {
    let vals = sched::values(bits);
    let f = |v: u32| if width { two(v) } else { v.to_string() };
    if vals.len() as u32 == max - min + 1 {
        return "*".into();
    }
    if let Some(n) = sched::step_of(&vals, min, max).filter(|_| vals.len() >= 3 && max - min >= 23)
    {
        return format!("{}/{n}", f(min));
    }
    sched::runs(&vals)
        .into_iter()
        .map(|(a, b, _)| {
            if a == b {
                f(a)
            } else {
                format!("{}..{}", f(a), f(b))
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn weekday_text(bits: u8) -> String {
    // systemd weeks run Monday to Sunday.
    let order = [1u32, 2, 3, 4, 5, 6, 0];
    let on: Vec<u32> = order
        .iter()
        .copied()
        .filter(|v| bits & (1 << v) != 0)
        .collect();
    let pos: Vec<u32> = on.iter().map(|v| (v + 6) % 7).collect(); // Mon=0 .. Sun=6
    sched::runs(&pos)
        .into_iter()
        .map(|(a, b, _)| {
            let n = |p: u32| WD_SHORT[((p + 1) % 7) as usize];
            if a == b {
                n(a).to_string()
            } else {
                format!("{}..{}", n(a), n(b))
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// Write one schedule as a calendar event (no OR between day fields).
fn format_one(s: &Schedule, with_weekdays: bool, with_days: bool) -> String {
    let mut out = String::new();
    if with_weekdays && !s.dow_star && s.weekdays != ALL_WEEKDAYS {
        out.push_str(&weekday_text(s.weekdays));
        out.push(' ');
    }
    let year = match &s.years {
        None => "*".to_string(),
        Some(ys) => {
            let v: Vec<u32> = ys.iter().map(|&y| y as u32).collect();
            sched::runs(&v)
                .into_iter()
                .map(|(a, b, _)| {
                    if a == b {
                        a.to_string()
                    } else {
                        format!("{a}..{b}")
                    }
                })
                .collect::<Vec<_>>()
                .join(",")
        }
    };
    let month = comp_text(s.months as u64, 1, 12, true);
    let day = if s.days_from_end != 0 && with_days {
        format!("~{}", comp_text(s.days_from_end as u64, 1, 31, true))
    } else if s.dom_star || !with_days {
        "*".into()
    } else {
        comp_text(s.days as u64, 1, 31, true)
    };
    let sep = if day.starts_with('~') { "" } else { "-" };
    out.push_str(&format!("{year}-{month}{sep}{day} "));
    out.push_str(&format!(
        "{}:{}:{}",
        comp_text(s.hours as u64, 0, 23, true),
        comp_text(s.minutes, 0, 59, true),
        comp_text(s.seconds, 0, 59, true)
    ));
    out
}

/// A schedule as one or more `OnCalendar=` values. Cron's OR between the
/// two day fields becomes two events, which a timer runs as a union.
pub fn format(s: &Schedule) -> Vec<String> {
    let dom = !s.dom_star || s.days_from_end != 0;
    let dow = !s.dow_star && s.weekdays != ALL_WEEKDAYS;
    if s.day_or && dom && dow {
        vec![format_one(s, false, true), format_one(s, true, false)]
    } else {
        vec![format_one(s, true, true)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::cron_builder::cron::{self, Spec};
    use crate::tools::cron_builder::sched::ALL_HOURS;

    fn sch(e: &str) -> Schedule {
        parse(e).unwrap().schedule
    }

    #[test]
    fn parses_events() {
        let s = sch("Mon..Fri *-*-* 02:30:00");
        assert_eq!(s.weekdays, 0b0011_1110);
        assert_eq!(sched::values(s.hours as u64), [2]);
        assert_eq!(sched::values(s.minutes), [30]);
        assert_eq!(s.seconds, 1);
        let s = sch("*:0/15");
        assert_eq!(sched::values(s.minutes), [0, 15, 30, 45]);
        assert_eq!(s.hours, ALL_HOURS);
        let s = sch("*-*~01 23:00");
        assert_eq!(s.days_from_end, 1 << 1);
        let s = sch("2027-06-01");
        assert_eq!(s.years, Some(vec![2027]));
        assert_eq!((s.hours, s.minutes), (1, 1));
        assert_eq!(sch("weekly"), sch("Mon *-*-* 00:00:00"));
        let e = parse("daily Europe/Berlin").unwrap();
        assert_eq!(e.zone.as_deref(), Some("Europe/Berlin"));
        assert_eq!(sch("Sat,Sun 10:00").weekdays, 0b0100_0001);
        assert_eq!(sch("Fri..Sun 10:00").weekdays, 0b0110_0001);
    }

    #[test]
    fn rejects() {
        for (e, want) in [
            ("Funday 10:00", "not a weekday"),
            ("*-13-01", "outside 1 to 12"),
            ("25:00", "outside 0 to 23"),
            ("*-02-30 00:00", "never elapses"),
            ("10:00 extra", "not understood"),
            ("*:*:1.5", "fractions"),
        ] {
            let err = parse(e).unwrap_err();
            assert!(err.contains(want), "{e}: {err}");
        }
    }

    #[test]
    fn formats_like_systemd() {
        assert_eq!(
            format(&sch("Mon..Fri *-*-* 2:30")),
            ["Mon..Fri *-*-* 02:30:00"]
        );
        assert_eq!(format(&sch("hourly")), ["*-*-* *:00:00"]);
        assert_eq!(format(&sch("*:0/15")), ["*-*-* *:00/15:00"]);
        assert_eq!(format(&sch("quarterly")), ["*-01,04,07,10-01 00:00:00"]);
        assert_eq!(format(&sch("*-*~01 23:00")), ["*-*~01 23:00:00"]);
        assert_eq!(format(&sch("Sat,Sun 10:00")), ["Sat,Sun *-*-* 10:00:00"]);
    }

    #[test]
    fn from_cron() {
        let c = |e: &str| match cron::parse(e).unwrap().0 {
            Spec::At(s) => format(&s),
            Spec::Reboot => vec![],
        };
        assert_eq!(c("30 2 * * 1-5"), ["Mon..Fri *-*-* 02:30:00"]);
        assert_eq!(c("*/15 * * * *"), ["*-*-* *:00/15:00"]);
        assert_eq!(c("0 0 1 * 1"), ["*-*-01 00:00:00", "Mon *-*-* 00:00:00"]);
        assert_eq!(c("0 9 * * 0"), ["Sun *-*-* 09:00:00"]);
        // And back: systemd to cron.
        assert_eq!(
            cron::format(&sch("Mon..Fri *-*-* 02:30:00")).unwrap(),
            "30 2 * * 1-5"
        );
        assert!(
            cron::format(&sch("*:*:30"))
                .unwrap_err()
                .contains("seconds")
        );
        assert!(
            cron::format(&sch("*-*~01 23:00"))
                .unwrap_err()
                .contains("end of the month")
        );
        assert!(
            cron::format(&sch("Mon *-*-01 00:00"))
                .unwrap_err()
                .contains("AND")
        );
    }
}
