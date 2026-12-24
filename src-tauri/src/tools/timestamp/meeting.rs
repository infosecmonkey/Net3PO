//! Meeting grid: 24 one-hour slots from midnight in the first zone, shown in
//! every chosen zone, with working hours marked and the slots where every
//! zone is inside them.

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, Zoned};
use serde::Serialize;

/// Zones on one grid.
pub const MAX_ZONES: usize = 12;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Cell {
    /// `09:00`, or `09:30` in half-hour zones.
    pub time: String,
    /// `Tue`.
    pub weekday: String,
    pub date: String,
    /// Calendar days from the grid's date: -1, 0 or +1.
    pub day_shift: i64,
    pub working: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    pub zone: String,
    /// Abbreviation and offset at the grid's first slot: `EST, UTC-05:00`.
    pub offset: String,
    pub cells: Vec<Cell>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Meeting {
    pub date: String,
    pub rows: Vec<Row>,
    /// Every zone is in working hours.
    pub overlap: Vec<bool>,
    /// One line per zone for each slot, ready to paste.
    pub copy: Vec<String>,
    /// `14:00 to 17:00 America/New_York (3 hours)`, or why there is none.
    pub summary: String,
    pub notes: Vec<String>,
}

fn working(z: &Zoned, start: u8, end: u8, weekdays_only: bool) -> bool {
    if weekdays_only && z.date().weekday().to_monday_zero_offset() >= 5 {
        return false;
    }
    let m = i32::from(z.hour()) * 60 + i32::from(z.minute());
    let (s, e) = (i32::from(start) * 60, i32::from(end) * 60);
    match s.cmp(&e) {
        std::cmp::Ordering::Less => s <= m && m < e,
        // Overnight shift, e.g. 22 to 6.
        std::cmp::Ordering::Greater => m >= s || m < e,
        std::cmp::Ordering::Equal => true,
    }
}

fn offset_label(z: &Zoned) -> String {
    let secs = z.offset().seconds();
    let sign = if secs < 0 { '-' } else { '+' };
    let a = secs.unsigned_abs();
    format!(
        "{}, UTC{sign}{:02}:{:02}",
        z.strftime("%Z"),
        a / 3600,
        a % 3600 / 60
    )
}

/// Build the grid for `date` (`YYYY-MM-DD`, in the first zone).
pub fn meeting(
    date: &str,
    zones: &[String],
    work_start: u8,
    work_end: u8,
    weekdays_only: bool,
) -> Result<Meeting, String> {
    if zones.is_empty() {
        return Err("add at least one time zone".into());
    }
    if zones.len() > MAX_ZONES {
        return Err(format!("at most {MAX_ZONES} time zones"));
    }
    if work_start > 24 || work_end > 24 {
        return Err("working hours must be between 0 and 24".into());
    }
    if date.len() > 10 {
        return Err("date must be YYYY-MM-DD".into());
    }
    let day: Date = date
        .trim()
        .parse()
        .map_err(|_| "date must be YYYY-MM-DD".to_string())?;
    let mut tzs: Vec<(String, TimeZone)> = Vec::new();
    for z in zones {
        if z.len() > 64 {
            return Err("time zone name too long".into());
        }
        if tzs.iter().any(|(n, _)| n == z) {
            continue;
        }
        let tz = TimeZone::get(z).map_err(|_| format!("unknown time zone: {z}"))?;
        tzs.push((z.clone(), tz));
    }
    let (base_name, base_tz) = tzs[0].clone();
    let start = day
        .to_zoned(base_tz.clone())
        .map_err(|e| format!("cannot place the date in {base_name}: {e}"))?;
    let next = day
        .tomorrow()
        .and_then(|d| d.to_zoned(base_tz.clone()))
        .map_err(|e| format!("date out of range: {e}"))?;
    let slots: Vec<Timestamp> = (0..24)
        .map(|h| start.timestamp() + SignedDuration::from_hours(h))
        .collect();

    let mut rows = Vec::new();
    for (name, tz) in &tzs {
        let cells = slots
            .iter()
            .map(|t| {
                let z = t.to_zoned(tz.clone());
                let shift = z
                    .date()
                    .since((jiff::Unit::Day, day))
                    .map(|s| i64::from(s.get_days()))
                    .unwrap_or(0);
                Cell {
                    time: z.strftime("%H:%M").to_string(),
                    weekday: z.strftime("%a").to_string(),
                    date: z.strftime("%Y-%m-%d").to_string(),
                    day_shift: shift,
                    working: working(&z, work_start, work_end, weekdays_only),
                }
            })
            .collect();
        rows.push(Row {
            zone: name.clone(),
            offset: offset_label(&start.timestamp().to_zoned(tz.clone())),
            cells,
        });
    }
    let overlap: Vec<bool> = (0..slots.len())
        .map(|i| rows.iter().all(|r: &Row| r.cells[i].working))
        .collect();
    let copy = slots
        .iter()
        .map(|t| {
            tzs.iter()
                .map(|(n, tz)| {
                    let z = t.to_zoned(tz.clone());
                    format!("{n}: {}", z.strftime("%a %Y-%m-%d %H:%M %Z"))
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .collect();

    // Contiguous runs of overlap, in the first zone's times.
    let mut runs = Vec::new();
    let mut i = 0;
    while i < overlap.len() {
        if !overlap[i] {
            i += 1;
            continue;
        }
        let j = (i..overlap.len())
            .find(|&k| !overlap[k])
            .unwrap_or(overlap.len());
        let end = slots[j - 1] + SignedDuration::from_hours(1);
        let n = j - i;
        runs.push(format!(
            "{} to {} ({} hour{})",
            slots[i].to_zoned(base_tz.clone()).strftime("%H:%M"),
            end.to_zoned(base_tz.clone()).strftime("%H:%M"),
            n,
            if n == 1 { "" } else { "s" }
        ));
        i = j;
    }
    let summary = if runs.is_empty() {
        "No hour where every zone is in working hours.".to_string()
    } else {
        format!("Everyone in working hours: {} {base_name}", runs.join(", "))
    };

    let mut notes = Vec::new();
    let hours = next
        .timestamp()
        .duration_since(start.timestamp())
        .as_hours();
    if hours != 24 {
        notes.push(format!(
            "This day has {hours} hours in {base_name} (clock change); the grid shows 24 one-hour steps from midnight."
        ));
    }
    if start.hour() != 0 {
        notes.push(format!(
            "Midnight does not exist on this date in {base_name}; the day starts at {}.",
            start.strftime("%H:%M")
        ));
    }
    if tzs.len() < zones.len() {
        notes.push("Repeated zones were dropped.".into());
    }
    Ok(Meeting {
        date: day.to_string(),
        rows,
        overlap,
        copy,
        summary,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn z(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn new_york_and_london() {
        let m = meeting(
            "2026-12-23",
            &z(&["America/New_York", "Europe/London"]),
            9,
            17,
            true,
        )
        .unwrap();
        assert_eq!(m.rows.len(), 2);
        assert_eq!(m.rows[0].cells[9].time, "09:00");
        assert_eq!(m.rows[1].cells[9].time, "14:00");
        assert_eq!(m.rows[1].offset, "GMT, UTC+00:00");
        // New York 09:00 to 12:00 is London 14:00 to 17:00.
        assert_eq!(m.overlap.iter().filter(|&&o| o).count(), 3);
        assert!(
            m.summary
                .contains("09:00 to 12:00 (3 hours) America/New_York"),
            "{}",
            m.summary
        );
        assert_eq!(m.rows[1].cells[23].day_shift, 1);
        assert!(m.copy[9].contains("Europe/London: Wed 2026-12-23 14:00 GMT"));
    }

    #[test]
    fn half_hour_zone_and_no_overlap() {
        let m = meeting(
            "2026-12-23",
            &z(&["UTC", "Asia/Kolkata", "Pacific/Honolulu"]),
            9,
            17,
            true,
        )
        .unwrap();
        assert_eq!(m.rows[1].cells[0].time, "05:30");
        assert!(m.overlap.iter().all(|o| !o));
        assert!(m.summary.starts_with("No hour"));
    }

    #[test]
    fn weekends_and_overnight() {
        // 2026-12-26 is a Saturday.
        let m = meeting("2026-12-26", &z(&["UTC"]), 9, 17, true).unwrap();
        assert!(m.overlap.iter().all(|o| !o));
        let m = meeting("2026-12-26", &z(&["UTC"]), 22, 6, false).unwrap();
        assert_eq!(m.overlap.iter().filter(|&&o| o).count(), 8);
    }

    #[test]
    fn dst_day_noted() {
        let m = meeting("2026-03-08", &z(&["America/New_York"]), 9, 17, false).unwrap();
        assert!(m.notes[0].contains("23 hours"), "{:?}", m.notes);
        assert_eq!(m.rows[0].cells[3].time, "04:00");
    }

    #[test]
    fn bad_input() {
        assert!(meeting("2026-12-23", &[], 9, 17, true).is_err());
        assert!(meeting("12/23/2026", &z(&["UTC"]), 9, 17, true).is_err());
        assert!(meeting("2026-12-23", &z(&["Mars/Base"]), 9, 17, true).is_err());
        assert!(meeting("2026-12-23", &z(&["UTC"]), 9, 25, true).is_err());
        assert!(meeting("2026-12-23", &vec!["UTC".to_string(); 13], 9, 17, true).is_err());
        let m = meeting("2026-12-23", &z(&["UTC", "UTC"]), 9, 17, true).unwrap();
        assert_eq!(m.rows.len(), 1);
    }
}
