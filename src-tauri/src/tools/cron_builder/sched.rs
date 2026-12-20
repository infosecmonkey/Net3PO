//! The schedule both cron and systemd `OnCalendar=` parse into: allowed
//! values per field as bit sets, next run times in any time zone (with DST
//! gaps and folds called out), and a plain-English description.

use jiff::civil::{self, DateTime};
use jiff::tz::{AmbiguousOffset, TimeZone};
use jiff::{Timestamp, Zoned};
use serde::Serialize;

pub const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
pub const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

/// Furthest a search looks ahead.
const MAX_YEARS_AHEAD: i16 = 100;
const MAX_STEPS: usize = 2_000_000;

/// Allowed values for one schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    /// Bits 0..=59.
    pub seconds: u64,
    /// Bits 0..=59.
    pub minutes: u64,
    /// Bits 0..=23.
    pub hours: u32,
    /// Bits 1..=31.
    pub days: u32,
    /// Bits 1..=31: 1 is the last day of the month, 2 the one before.
    pub days_from_end: u32,
    /// Bits 1..=12.
    pub months: u16,
    /// Bits 0..=6, Sunday is 0.
    pub weekdays: u8,
    /// Allowed years, sorted; None is every year.
    pub years: Option<Vec<i16>>,
    /// The day-of-month field was `*` (or began with `*`, as Vixie cron reads it).
    pub dom_star: bool,
    /// The day-of-week field was `*` (or began with `*`).
    pub dow_star: bool,
    /// Cron rule: when both day fields are restricted, a day matches either.
    pub day_or: bool,
}

pub const ALL_SECONDS: u64 = (1u64 << 60) - 1;
pub const ALL_HOURS: u32 = (1u32 << 24) - 1;
pub const ALL_DAYS: u32 = !1u32; // bits 1..=31
pub const ALL_MONTHS: u16 = 0b1_1111_1111_1110;
pub const ALL_WEEKDAYS: u8 = 0x7f;

impl Default for Schedule {
    fn default() -> Self {
        Schedule {
            seconds: 1,
            minutes: ALL_SECONDS,
            hours: ALL_HOURS,
            days: ALL_DAYS,
            days_from_end: 0,
            months: ALL_MONTHS,
            weekdays: ALL_WEEKDAYS,
            years: None,
            dom_star: true,
            dow_star: true,
            day_or: false,
        }
    }
}

fn has(bits: u64, v: i64) -> bool {
    (0..64).contains(&v) && bits & (1u64 << v) != 0
}

/// Values set in `bits`, ascending.
pub fn values(bits: u64) -> Vec<u32> {
    (0..64).filter(|v| bits & (1u64 << v) != 0).collect()
}

fn days_in_month(y: i16, m: i8) -> i8 {
    civil::date(y, m, 1).days_in_month()
}

fn weekday(y: i16, m: i8, d: i8) -> i8 {
    civil::date(y, m, d).weekday().to_sunday_zero_offset()
}

impl Schedule {
    fn dom_restricted(&self) -> bool {
        !self.dom_star || self.days_from_end != 0
    }

    /// Does this calendar day match the day fields?
    pub fn day_matches(&self, y: i16, m: i8, d: i8) -> bool {
        let last = days_in_month(y, m);
        let dom = has(self.days as u64, d as i64)
            || has(self.days_from_end as u64, (last - d + 1) as i64);
        let dow = has(self.weekdays as u64, weekday(y, m, d) as i64);
        if self.day_or && self.dom_restricted() && !self.dow_star {
            dom || dow
        } else {
            (!self.dom_restricted() || dom) && (self.dow_star || dow)
        }
    }

    fn year_ok(&self, y: i16) -> bool {
        self.years
            .as_ref()
            .is_none_or(|ys| ys.binary_search(&y).is_ok())
    }

    fn next_year(&self, y: i16) -> Option<i16> {
        match &self.years {
            None => Some(y + 1),
            Some(ys) => ys.iter().copied().find(|&x| x > y),
        }
    }

    /// The first matching civil time at or after `c`, searching up to `limit_year`.
    fn next_civil(&self, mut c: Civil, limit_year: i16) -> Option<Civil> {
        for _ in 0..MAX_STEPS {
            if c.y > limit_year {
                return None;
            }
            if !self.year_ok(c.y) {
                let y = self.next_year(c.y)?;
                c = Civil {
                    y,
                    mo: 1,
                    d: 1,
                    h: 0,
                    mi: 0,
                    s: 0,
                };
                continue;
            }
            if !has(self.months as u64, c.mo as i64) {
                c.next_month();
                continue;
            }
            if !self.day_matches(c.y, c.mo, c.d) {
                c.next_day();
                continue;
            }
            if !has(self.hours as u64, c.h as i64) {
                c.next_hour();
                continue;
            }
            if !has(self.minutes, c.mi as i64) {
                c.next_minute();
                continue;
            }
            if !has(self.seconds, c.s as i64) {
                c.next_second();
                continue;
            }
            return Some(c);
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Civil {
    y: i16,
    mo: i8,
    d: i8,
    h: i8,
    mi: i8,
    s: i8,
}

impl Civil {
    fn of(dt: DateTime) -> Civil {
        Civil {
            y: dt.year(),
            mo: dt.month(),
            d: dt.day(),
            h: dt.hour(),
            mi: dt.minute(),
            s: dt.second(),
        }
    }
    fn dt(&self) -> DateTime {
        civil::datetime(self.y, self.mo, self.d, self.h, self.mi, self.s, 0)
    }
    fn next_month(&mut self) {
        self.mo += 1;
        if self.mo > 12 {
            self.mo = 1;
            self.y += 1;
        }
        self.d = 1;
        self.h = 0;
        self.mi = 0;
        self.s = 0;
    }
    fn next_day(&mut self) {
        self.d += 1;
        if self.d > days_in_month(self.y, self.mo) {
            self.next_month();
        } else {
            self.h = 0;
            self.mi = 0;
            self.s = 0;
        }
    }
    fn next_hour(&mut self) {
        self.h += 1;
        if self.h > 23 {
            self.next_day();
        } else {
            self.mi = 0;
            self.s = 0;
        }
    }
    fn next_minute(&mut self) {
        self.mi += 1;
        if self.mi > 59 {
            self.next_hour();
        } else {
            self.s = 0;
        }
    }
    fn next_second(&mut self) {
        self.s += 1;
        if self.s > 59 {
            self.next_minute();
        }
    }
}

/// One upcoming run.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    /// "2027-01-04 02:30:00 Mon" in the chosen zone.
    pub local: String,
    /// RFC 3339 with offset.
    pub iso: String,
    pub unix: i64,
    /// DST note when the local time is skipped or repeated.
    pub note: Option<String>,
}

fn run_of(z: &Zoned, note: Option<String>) -> Run {
    Run {
        local: z.strftime("%Y-%m-%d %H:%M:%S %a").to_string(),
        iso: z.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string(),
        unix: z.timestamp().as_second(),
        note,
    }
}

/// Next `count` runs of any of `scheds` strictly after `after`, in `tz`.
pub fn next_runs(scheds: &[Schedule], tz: &TimeZone, after: Timestamp, count: usize) -> Vec<Run> {
    let start = after.to_zoned(tz.clone());
    let limit = start.year().saturating_add(MAX_YEARS_AHEAD);
    let mut cursors: Vec<Option<Civil>> = scheds
        .iter()
        .map(|_| Some(Civil::of(start.datetime())))
        .collect();
    // Begin one second after `after`.
    for c in cursors.iter_mut().flatten() {
        c.next_second();
    }
    let mut out: Vec<Run> = Vec::new();
    let mut last: Option<Timestamp> = None;
    let mut guard = 0;
    while out.len() < count && guard < count * 8 + 16 {
        guard += 1;
        // Earliest candidate across all schedules.
        let mut best: Option<(usize, Civil)> = None;
        for (i, cur) in cursors.iter_mut().enumerate() {
            let Some(c) = *cur else { continue };
            match scheds[i].next_civil(c, limit) {
                Some(found) => {
                    *cur = Some(found);
                    if best.is_none_or(|(_, b)| found.dt() < b.dt()) {
                        best = Some((i, found));
                    }
                }
                None => *cur = None,
            }
        }
        let Some((_, found)) = best else { break };
        // Advance every cursor sitting on this civil time, so unions do not repeat it.
        for c in cursors.iter_mut().flatten() {
            if *c == found {
                c.next_second();
            }
        }
        let (z, note) = match tz.to_ambiguous_zoned(found.dt()).offset() {
            AmbiguousOffset::Unambiguous { .. } => {
                (tz.to_ambiguous_zoned(found.dt()).compatible(), None)
            }
            AmbiguousOffset::Gap { .. } => (
                tz.to_ambiguous_zoned(found.dt()).compatible(),
                Some(format!(
                    "{} does not exist on this day (clocks go forward). Whether it runs depends on the daemon.",
                    found.dt().strftime("%H:%M")
                )),
            ),
            AmbiguousOffset::Fold { .. } => (
                tz.to_ambiguous_zoned(found.dt()).earlier(),
                Some(format!(
                    "{} happens twice on this day (clocks go back). It may run once or twice.",
                    found.dt().strftime("%H:%M")
                )),
            ),
        };
        let Ok(z) = z else { continue };
        if last.is_some_and(|l| z.timestamp() <= l) {
            continue;
        }
        last = Some(z.timestamp());
        out.push(run_of(&z, note));
    }
    out
}

/// Whether the schedule can ever match (catches February 30 and similar).
pub fn ever_runs(s: &Schedule) -> bool {
    let start = Civil {
        y: 1970,
        mo: 1,
        d: 1,
        h: 0,
        mi: 0,
        s: 0,
    };
    s.next_civil(start, 2199).is_some()
}

// ---- Describing values ----

/// Join words as "a, b and c".
pub fn and_list(items: &[String]) -> String {
    match items.len() {
        0 => String::new(),
        1 => items[0].clone(),
        n => format!("{} and {}", items[..n - 1].join(", "), items[n - 1]),
    }
}

/// Values as runs: (first, last, step) where step 1 means a plain range.
pub fn runs(vals: &[u32]) -> Vec<(u32, u32, u32)> {
    let mut out: Vec<(u32, u32, u32)> = Vec::new();
    let mut i = 0;
    while i < vals.len() {
        let mut j = i;
        while j + 1 < vals.len() && vals[j + 1] == vals[j] + 1 {
            j += 1;
        }
        if j - i >= 2 {
            out.push((vals[i], vals[j], 1));
        } else {
            for v in &vals[i..=j] {
                out.push((*v, *v, 1));
            }
        }
        i = j + 1;
    }
    out
}

/// A step pattern: all values min, min+n, ... up to max (n >= 2), as cron `*/n` writes it.
pub fn step_of(vals: &[u32], min: u32, max: u32) -> Option<u32> {
    if vals.len() < 2 || vals[0] != min {
        return None;
    }
    let n = vals[1] - vals[0];
    if n < 2 {
        return None;
    }
    let expect: Vec<u32> = (min..=max).step_by(n as usize).collect();
    (expect == vals).then_some(n)
}

fn names_of(vals: &[u32], name: &dyn Fn(u32) -> String) -> String {
    let parts: Vec<String> = runs(vals)
        .into_iter()
        .map(|(a, b, _)| {
            if a == b {
                name(a)
            } else {
                format!("{} through {}", name(a), name(b))
            }
        })
        .collect();
    and_list(&parts)
}

fn ordinal(n: u32) -> String {
    let suf = match (n % 10, n % 100) {
        (1, 11) | (2, 12) | (3, 13) => "th",
        (1, _) => "st",
        (2, _) => "nd",
        (3, _) => "rd",
        _ => "th",
    };
    format!("{n}{suf}")
}

fn time_part(s: &Schedule) -> String {
    let secs = values(s.seconds);
    let mins = values(s.minutes);
    let hours = values(s.hours as u64);
    let sec_txt = if secs == [0] {
        String::new()
    } else if secs.len() == 60 {
        "every second".into()
    } else if let Some(n) = step_of(&secs, 0, 59) {
        format!("every {n} seconds")
    } else {
        format!("at second {}", names_of(&secs, &|v| v.to_string()))
    };
    let all_h = hours.len() == 24;
    let t = if mins.len() == 60 && all_h {
        "Every minute".to_string()
    } else if let (Some(n), true) = (step_of(&mins, 0, 59), all_h) {
        format!("Every {n} minutes")
    } else if mins.len() == 1 && all_h {
        if mins[0] == 0 {
            "Every hour, on the hour".into()
        } else {
            format!("Every hour at minute {}", mins[0])
        }
    } else if mins.len() == 1 && hours.len() <= 8 {
        let times: Vec<String> = hours
            .iter()
            .map(|h| format!("{h:02}:{:02}", mins[0]))
            .collect();
        format!("At {}", and_list(&times))
    } else if mins.len() == 1
        && let Some(n) = step_of(&hours, 0, 23)
    {
        format!("Every {n} hours at minute {}", mins[0])
    } else if mins.len() * hours.len() <= 6 {
        let mut times = Vec::new();
        for h in &hours {
            for m in &mins {
                times.push(format!("{h:02}:{m:02}"));
            }
        }
        format!("At {}", and_list(&times))
    } else {
        let m = if mins.len() == 60 {
            "Every minute".to_string()
        } else if let Some(n) = step_of(&mins, 0, 59) {
            format!("Every {n} minutes")
        } else {
            format!("At minute {}", names_of(&mins, &|v| v.to_string()))
        };
        let h = if all_h {
            String::new()
        } else if let Some(n) = step_of(&hours, 0, 23) {
            format!(", every {n} hours")
        } else {
            format!(", during hour {}", names_of(&hours, &|v| format!("{v:02}")))
        };
        format!("{m}{h}")
    };
    if sec_txt.is_empty() {
        t
    } else {
        format!("{t}, {sec_txt}")
    }
}

/// Plain-English description, for example "At 02:30, Monday through Friday".
pub fn describe(s: &Schedule) -> String {
    let mut out = time_part(s);
    let mut day_parts: Vec<String> = Vec::new();
    let days = values(s.days as u64);
    let from_end = values(s.days_from_end as u64);
    if !s.dom_star && !days.is_empty() {
        let txt = if let Some(n) = step_of(&days, 1, 31) {
            format!("every {n} days of the month (from the 1st)")
        } else {
            format!("on the {} of the month", names_of(&days, &|v| ordinal(v)))
        };
        day_parts.push(txt);
    }
    if !from_end.is_empty() {
        let txt: Vec<String> = from_end
            .iter()
            .map(|&v| {
                if v == 1 {
                    "the last day of the month".to_string()
                } else {
                    format!("the {}-last day of the month", ordinal(v))
                }
            })
            .collect();
        day_parts.push(format!("on {}", and_list(&txt)));
    }
    let wd = values(s.weekdays as u64);
    let wd_txt = if s.dow_star || wd.len() == 7 {
        None
    } else if wd == [1, 2, 3, 4, 5] {
        Some("Monday through Friday".to_string())
    } else if wd == [0, 6] {
        Some("on Saturday and Sunday".to_string())
    } else {
        Some(format!(
            "on {}",
            names_of(&wd, &|v| WEEKDAYS[v as usize].to_string())
        ))
    };
    let day_txt = match (day_parts.is_empty(), wd_txt) {
        (true, None) => String::new(),
        (true, Some(w)) => w,
        (false, None) => day_parts.join(" and "),
        (false, Some(w)) if s.day_or => format!("{}, or {}", day_parts.join(" and "), w),
        (false, Some(w)) => format!(
            "{} if it is {}",
            day_parts.join(" and "),
            w.trim_start_matches("on ")
        ),
    };
    if !day_txt.is_empty() {
        out.push_str(", ");
        out.push_str(&day_txt);
    }
    let months = values(s.months as u64);
    if months.len() < 12 {
        out.push_str(", in ");
        out.push_str(&names_of(&months, &|v| {
            MONTHS[(v - 1) as usize].to_string()
        }));
    }
    if let Some(ys) = &s.years {
        let ys: Vec<u32> = ys.iter().map(|&y| y as u32).collect();
        out.push_str(", in ");
        out.push_str(&names_of(&ys, &|v| v.to_string()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sched(min: &[u32], hour: &[u32]) -> Schedule {
        Schedule {
            minutes: min.iter().fold(0, |a, v| a | 1 << v),
            hours: hour.iter().fold(0, |a, v| a | 1 << v),
            ..Default::default()
        }
    }

    fn at(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    #[test]
    fn next_runs_daily_and_union() {
        let s = sched(&[30], &[2]);
        let r = next_runs(
            std::slice::from_ref(&s),
            &TimeZone::UTC,
            at("2027-01-01T03:00:00Z"),
            3,
        );
        let l: Vec<&str> = r.iter().map(|x| x.local.as_str()).collect();
        assert_eq!(
            l,
            [
                "2027-01-02 02:30:00 Sat",
                "2027-01-03 02:30:00 Sun",
                "2027-01-04 02:30:00 Mon"
            ]
        );
        // Union with a schedule that coincides does not repeat runs.
        let r = next_runs(
            &[s.clone(), s],
            &TimeZone::UTC,
            at("2027-01-01T03:00:00Z"),
            2,
        );
        assert_eq!(r[1].local, "2027-01-03 02:30:00 Sun");
    }

    #[test]
    fn day_or_rule() {
        // 1st of the month OR Friday.
        let s = Schedule {
            days: 1 << 1,
            dom_star: false,
            weekdays: 1 << 5,
            dow_star: false,
            day_or: true,
            ..sched(&[0], &[0])
        };
        let r = next_runs(
            std::slice::from_ref(&s),
            &TimeZone::UTC,
            at("2027-01-01T01:00:00Z"),
            3,
        );
        let l: Vec<&str> = r.iter().map(|x| &x.local[..10]).collect();
        assert_eq!(l, ["2027-01-08", "2027-01-15", "2027-01-22"]);
        let and = Schedule { day_or: false, ..s };
        let r = next_runs(&[and], &TimeZone::UTC, at("2027-01-01T01:00:00Z"), 1);
        assert_eq!(&r[0].local[..10], "2027-10-01"); // next 1st that is a Friday
    }

    #[test]
    fn never_and_last_day() {
        let feb30 = Schedule {
            days: 1 << 30,
            dom_star: false,
            months: 1 << 2,
            ..sched(&[0], &[0])
        };
        assert!(!ever_runs(&feb30));
        let last = Schedule {
            days: 0,
            dom_star: true,
            days_from_end: 1 << 1,
            ..sched(&[0], &[0])
        };
        let r = next_runs(&[last], &TimeZone::UTC, at("2028-02-01T00:00:00Z"), 2);
        assert_eq!(&r[0].local[..10], "2028-02-29");
        assert_eq!(&r[1].local[..10], "2028-03-31");
    }

    #[test]
    fn dst_notes() {
        let tz = TimeZone::get("America/New_York").unwrap();
        // 02:30 does not exist on 2027-03-14 and 01:30 happens twice on 2027-11-07.
        let r = next_runs(&[sched(&[30], &[2])], &tz, at("2027-03-13T12:00:00Z"), 2);
        assert!(
            r[0].note.as_deref().unwrap().contains("does not exist"),
            "{r:?}"
        );
        let r = next_runs(&[sched(&[30], &[1])], &tz, at("2027-11-06T12:00:00Z"), 1);
        assert!(r[0].note.as_deref().unwrap().contains("twice"), "{r:?}");
    }

    #[test]
    fn descriptions() {
        assert_eq!(describe(&sched(&[30], &[2])), "At 02:30");
        let every15: Vec<u32> = (0..60).step_by(15).collect();
        let all_h: Vec<u32> = (0..24).collect();
        assert_eq!(describe(&sched(&every15, &all_h)), "Every 15 minutes");
        assert_eq!(describe(&sched(&[0], &all_h)), "Every hour, on the hour");
        let wk = Schedule {
            weekdays: 0b0011_1110,
            dow_star: false,
            ..sched(&[0], &[8, 17])
        };
        assert_eq!(describe(&wk), "At 08:00 and 17:00, Monday through Friday");
        let m = Schedule {
            days: 1 << 1 | 1 << 15,
            dom_star: false,
            months: 1 << 1 | 1 << 7,
            ..sched(&[0], &[0])
        };
        assert_eq!(
            describe(&m),
            "At 00:00, on the 1st and 15th of the month, in January and July"
        );
        let or = Schedule {
            days: 1 << 1,
            dom_star: false,
            weekdays: 1 << 1,
            dow_star: false,
            day_or: true,
            ..sched(&[0], &[0])
        };
        assert_eq!(
            describe(&or),
            "At 00:00, on the 1st of the month, or on Monday"
        );
        let last = Schedule {
            days_from_end: 1 << 1,
            ..sched(&[0], &[23])
        };
        assert_eq!(describe(&last), "At 23:00, on the last day of the month");
    }
}
