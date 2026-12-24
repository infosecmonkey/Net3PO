//! Time between two instants: exact elapsed time in several units, the
//! calendar breakdown in a chosen zone, weeks, Monday to Friday days, and
//! the DST or offset changes that fall in between.

use jiff::tz::TimeZone;
use jiff::{Timestamp, Unit, Zoned};
use serde::Serialize;

use super::core::{self, Conversion};
use super::duration;

/// Offset changes listed before the rest are only counted.
const MAX_TRANSITIONS: usize = 20;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct End {
    /// How the input was read, e.g. "Unix seconds".
    pub label: String,
    /// In the chosen zone.
    pub zoned: String,
    pub iso_utc: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Between {
    pub from: End,
    pub to: End,
    /// The end is before the start; every figure is the absolute distance.
    pub negative: bool,
    /// Exact elapsed time in every notation.
    pub elapsed: duration::DurationOut,
    /// `1 year 2 months 3 days 4 hours`, calendar units in the chosen zone.
    pub calendar: String,
    pub years: i64,
    pub months: i64,
    pub days: i64,
    pub hours: i64,
    pub minutes: i64,
    pub seconds: i64,
    /// `13 weeks 2 days 4 hours`.
    pub weeks: String,
    /// Monday to Friday dates from the start date up to the end date
    /// (start counted, end not), when asked for.
    pub business_days: Option<i64>,
    /// Offset changes in the chosen zone between the two instants.
    pub transitions: Vec<String>,
    pub more_transitions: usize,
    pub notes: Vec<String>,
}

/// Read one end with the converter: the first plausible reading, else the first.
fn read(input: &str, which: &str, zone: &str, now: Timestamp) -> Result<(Timestamp, End), String> {
    let c: Conversion = core::convert(input, zone, now);
    if let Some(e) = c.error {
        return Err(format!("{which}: {e}"));
    }
    let likely: Vec<_> = c.readings.iter().filter(|r| r.plausible).collect();
    let r = likely
        .first()
        .copied()
        .or(c.readings.first())
        .ok_or(format!("{which}: not a recognized timestamp"))?;
    let mut notes = r.notes.clone();
    if likely.len() > 1 {
        notes.push(format!(
            "Also readable as {}; using {}.",
            likely[1..]
                .iter()
                .map(|x| x.label.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            r.label
        ));
    }
    Ok((
        r.instant(),
        End {
            label: r.label.clone(),
            zoned: r.formats.zoned.clone(),
            iso_utc: r.formats.iso_utc.clone(),
            notes,
        },
    ))
}

/// Count Monday to Friday dates in `[a, b)`.
fn weekdays(a: &Zoned, b: &Zoned) -> i64 {
    let (da, db) = (a.date(), b.date());
    let Ok(span) = db.since((Unit::Day, da)) else {
        return 0;
    };
    let n = i64::from(span.get_days()).max(0);
    let mut count = n / 7 * 5;
    // Monday is 0.
    let mut wd = i64::from(da.weekday().to_monday_zero_offset());
    for _ in 0..n % 7 {
        if wd < 5 {
            count += 1;
        }
        wd = (wd + 1) % 7;
    }
    count
}

fn offset_text(secs: i32) -> String {
    let sign = if secs < 0 { '-' } else { '+' };
    let a = secs.unsigned_abs();
    format!("UTC{sign}{:02}:{:02}", a / 3600, a % 3600 / 60)
}

fn amount_text(secs: i32) -> String {
    let a = secs.unsigned_abs();
    let (h, m) = (a / 3600, a % 3600 / 60);
    match (h, m) {
        (0, m) => format!("{m} minutes"),
        (1, 0) => "1 hour".into(),
        (h, 0) => format!("{h} hours"),
        (h, m) => format!("{h} h {m} min"),
    }
}

/// Distance from `from` to `to`, both read like the converter's input.
pub fn between(
    from: &str,
    to: &str,
    zone: &str,
    business: bool,
    now: Timestamp,
) -> Result<Between, String> {
    let tz = TimeZone::get(zone).map_err(|_| format!("unknown time zone: {zone}"))?;
    let (ta, from_end) = read(from, "From", zone, now)?;
    let (tb, to_end) = read(to, "To", zone, now)?;
    let negative = tb < ta;
    let (lo, hi) = if negative { (tb, ta) } else { (ta, tb) };
    let ns = hi.as_nanosecond() - lo.as_nanosecond();
    let (za, zb) = (lo.to_zoned(tz.clone()), hi.to_zoned(tz.clone()));
    let span = zb
        .since((Unit::Year, &za))
        .map_err(|e| format!("cannot compute the calendar difference: {e}"))?;
    let parts = [
        (i64::from(span.get_years()), "year"),
        (i64::from(span.get_months()), "month"),
        (i64::from(span.get_days()), "day"),
        (i64::from(span.get_hours()), "hour"),
        (span.get_minutes(), "minute"),
        (span.get_seconds(), "second"),
    ];
    let words: Vec<String> = parts
        .iter()
        .filter(|(n, _)| *n != 0)
        .map(|(n, w)| format!("{n} {w}{}", if *n == 1 { "" } else { "s" }))
        .collect();
    let calendar = if words.is_empty() {
        if ns == 0 {
            "0 seconds".into()
        } else {
            "under 1 second".into()
        }
    } else {
        words.join(" ")
    };

    let mut transitions = Vec::new();
    let mut more = 0usize;
    let mut net_change: i64 = 0;
    for t in tz.following(lo) {
        let at = t.timestamp();
        if at > hi {
            break;
        }
        let before = (at - jiff::SignedDuration::from_secs(1))
            .to_zoned(tz.clone())
            .offset()
            .seconds();
        let after = t.offset().seconds();
        let change = after - before;
        if change == 0 {
            continue;
        }
        net_change += i64::from(change);
        if transitions.len() >= MAX_TRANSITIONS {
            more += 1;
            continue;
        }
        let local = at.to_zoned(tz.clone());
        transitions.push(format!(
            "{}: clocks {} {} ({} to {})",
            local.strftime("%Y-%m-%d %H:%M %Z"),
            if change > 0 { "go forward" } else { "go back" },
            amount_text(change),
            offset_text(before),
            offset_text(after),
        ));
    }
    let mut notes = Vec::new();
    if net_change != 0 {
        let wall = ns / 1_000_000_000 + i128::from(net_change);
        notes.push(format!(
            "The clocks in {zone} moved {} in between, so the wall-clock difference is {} while the elapsed time is {}.",
            if net_change > 0 { "forward" } else { "back" },
            duration::describe(wall * 1_000_000_000, String::new(), Vec::new()).words,
            duration::describe(ns, String::new(), Vec::new()).words,
        ));
    }
    if negative {
        notes.push("To is before From; the figures are the distance back in time.".into());
    }
    let mut elapsed = duration::describe(ns, "Elapsed".into(), Vec::new());
    if negative {
        elapsed = duration::describe(-ns, "Elapsed".into(), Vec::new());
    }
    Ok(Between {
        from: from_end,
        to: to_end,
        negative,
        elapsed,
        calendar,
        years: parts[0].0,
        months: parts[1].0,
        days: parts[2].0,
        hours: parts[3].0,
        minutes: parts[4].0,
        seconds: parts[5].0,
        weeks: duration::weeks_words(ns),
        business_days: business.then(|| weekdays(&za, &zb)),
        transitions,
        more_transitions: more,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Timestamp {
        "2026-12-23T12:00:00Z".parse().unwrap()
    }

    #[test]
    fn plain_difference() {
        let b = between(
            "2026-01-01T00:00:00Z",
            "2026-03-15T06:30:00Z",
            "UTC",
            true,
            now(),
        )
        .unwrap();
        assert!(!b.negative);
        assert_eq!(b.calendar, "2 months 14 days 6 hours 30 minutes");
        assert_eq!((b.months, b.days, b.hours, b.minutes), (2, 14, 6, 30));
        assert_eq!(b.weeks, "10 weeks 3 days 6 hours 30 minutes");
        assert_eq!(b.elapsed.days, "73.270833");
        // 2026-01-01 is a Thursday; 73 days to 2026-03-15 (a Sunday).
        assert_eq!(b.business_days, Some(52));
        assert!(b.transitions.is_empty());
    }

    #[test]
    fn reversed_and_formats() {
        let b = between("1767225600", "2025-12-31T00:00:00Z", "UTC", false, now()).unwrap();
        assert!(b.negative);
        assert_eq!(b.calendar, "1 day");
        assert_eq!(b.elapsed.short, "-1d");
        assert_eq!(b.from.label, "Unix seconds");
        assert_eq!(b.business_days, None);
    }

    #[test]
    fn dst_in_between() {
        let b = between(
            "2026-03-08T00:00:00",
            "2026-03-09T00:00:00",
            "America/New_York",
            false,
            now(),
        )
        .unwrap();
        assert_eq!(b.elapsed.short, "23h");
        assert_eq!(b.calendar, "1 day");
        assert_eq!(b.transitions.len(), 1);
        assert!(
            b.transitions[0].contains("go forward 1 hour"),
            "{:?}",
            b.transitions
        );
        assert!(
            b.notes[0].contains("wall-clock difference is 1 day"),
            "{:?}",
            b.notes
        );
    }

    #[test]
    fn many_transitions_are_counted() {
        let b = between(
            "2000-01-01T00:00:00Z",
            "2026-01-01T00:00:00Z",
            "Europe/Paris",
            false,
            now(),
        )
        .unwrap();
        assert_eq!(b.transitions.len(), MAX_TRANSITIONS);
        assert_eq!(b.transitions.len() + b.more_transitions, 52);
        assert!(b.notes.is_empty(), "{:?}", b.notes);
    }

    #[test]
    fn date_math_and_errors() {
        let b = between("now", "in 90 days", "UTC", false, now()).unwrap();
        assert_eq!(b.elapsed.short, "90d");
        assert!(
            between("", "now", "UTC", false, now())
                .unwrap_err()
                .starts_with("From")
        );
        assert!(
            between("now", "bogus", "UTC", false, now())
                .unwrap_err()
                .starts_with("To")
        );
        assert!(between("now", "now", "Mars/Base", false, now()).is_err());
    }

    #[test]
    fn extreme_range_does_not_panic() {
        let b = between("-377705116800", "253402207200", "Europe/Paris", true, now());
        assert!(b.is_ok(), "{b:?}");
    }
}
