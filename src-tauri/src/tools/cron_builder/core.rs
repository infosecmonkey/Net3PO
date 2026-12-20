//! Cron and systemd timer builder: analyze an expression in either syntax,
//! explain a whole crontab, and write crontab lines, systemd units, a
//! Kubernetes CronJob and a Windows schtasks command.

use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

use super::cron::{self, Spec};
use super::oncal;
use super::sched::{self, Run, Schedule};

/// Most next runs listed.
pub const MAX_RUNS: usize = 50;
/// Largest crontab text explained.
pub const MAX_CRONTAB: usize = 256 * 1024;
/// Most crontab lines explained.
pub const MAX_LINES: usize = 2000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Syntax {
    #[default]
    Auto,
    Cron,
    Systemd,
}

/// Everything known about one expression.
#[derive(Debug, Clone, Serialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Analysis {
    /// "cron" or "systemd" (what it was read as).
    pub syntax: String,
    pub error: Option<String>,
    pub description: String,
    /// The expression as cron fields, when it can be one.
    pub cron: Option<String>,
    pub cron_note: Option<String>,
    /// `OnCalendar=` values (two when cron's day OR needs a union).
    pub on_calendar: Vec<String>,
    pub reboot: bool,
    /// Zone named inside a systemd expression.
    pub zone: Option<String>,
    pub next: Vec<Run>,
    pub warnings: Vec<String>,
    /// The five cron fields, for the builder (empty when not cron-able).
    pub fields: Vec<String>,
}

/// Read a zone name: "" or "local" is this computer's zone.
pub fn zone(name: &str) -> Result<TimeZone, String> {
    let n = name.trim();
    if n.is_empty() || n.eq_ignore_ascii_case("local") {
        return Ok(TimeZone::system());
    }
    TimeZone::get(n).map_err(|_| format!("Unknown time zone \"{n}\"."))
}

/// Guess the syntax: five fields or an @ word is cron, anything else systemd.
pub fn detect(expr: &str) -> Syntax {
    let e = expr.trim();
    if e.starts_with('@') {
        return Syntax::Cron;
    }
    let toks: Vec<&str> = e.split_whitespace().collect();
    let cronish = |t: &&str| {
        t.chars()
            .all(|c| c.is_ascii_alphanumeric() || "*/,-?#".contains(c))
    };
    if (5..=7).contains(&toks.len())
        && toks.iter().all(cronish)
        && !toks.iter().any(|t| t.contains(".."))
    {
        Syntax::Cron
    } else {
        Syntax::Systemd
    }
}

/// Syntax read, schedule (None for @reboot), zone named inside, warnings.
type Parsed = (Syntax, Option<Schedule>, Option<String>, Vec<String>);

fn parse_any(expr: &str, syntax: Syntax) -> Result<Parsed, String> {
    let syntax = if syntax == Syntax::Auto {
        detect(expr)
    } else {
        syntax
    };
    match syntax {
        Syntax::Systemd => {
            let e = oncal::parse(expr)?;
            Ok((Syntax::Systemd, Some(e.schedule), e.zone, Vec::new()))
        }
        _ => {
            let (spec, warnings) = cron::parse(expr)?;
            match spec {
                Spec::Reboot => Ok((Syntax::Cron, None, None, warnings)),
                Spec::At(s) => Ok((Syntax::Cron, Some(s), None, warnings)),
            }
        }
    }
}

/// Analyze one expression. `zone_name` is where next runs are shown.
pub fn analyze(
    expr: &str,
    syntax: Syntax,
    zone_name: &str,
    count: usize,
    now: Timestamp,
) -> Analysis {
    let mut a = Analysis::default();
    let (syn, sched, inner_zone, warnings) = match parse_any(expr, syntax) {
        Ok(v) => v,
        Err(e) => {
            a.syntax = if (syntax == Syntax::Auto && detect(expr) == Syntax::Cron)
                || syntax == Syntax::Cron
            {
                "cron".into()
            } else {
                "systemd".into()
            };
            a.error = Some(e);
            return a;
        }
    };
    a.syntax = if syn == Syntax::Systemd {
        "systemd".into()
    } else {
        "cron".into()
    };
    a.warnings = warnings;
    let Some(s) = sched else {
        a.reboot = true;
        a.description = "Once, when the cron daemon starts (at boot)".into();
        a.cron = Some("@reboot".into());
        a.on_calendar = Vec::new();
        a.cron_note = None;
        a.warnings.push(
            "systemd has no calendar event for boot; use OnBootSec= in the timer instead.".into(),
        );
        return a;
    };
    a.description = sched::describe(&s);
    match cron::format(&s) {
        Ok(c) => {
            a.fields = c.split(' ').map(str::to_string).collect();
            a.cron = Some(c);
        }
        Err(e) => a.cron_note = Some(e),
    }
    a.on_calendar = oncal::format(&s);
    // A zone inside the systemd expression wins over the picker.
    let tz_name = inner_zone.clone().unwrap_or_else(|| zone_name.to_string());
    a.zone = inner_zone;
    match zone(&tz_name) {
        Ok(tz) => a.next = sched::next_runs(&[s], &tz, now, count.clamp(1, MAX_RUNS)),
        Err(e) => a.warnings.push(e),
    }
    if a.next.is_empty() && a.error.is_none() {
        a.warnings.push("No run in the next 100 years.".into());
    }
    a
}

// ---- Crontab explain ----

/// One explained crontab line.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Line {
    pub number: usize,
    /// "job", "env" or "error".
    pub kind: String,
    pub text: String,
    pub schedule: String,
    pub user: String,
    pub command: String,
    pub description: String,
    pub next: Option<Run>,
    pub warnings: Vec<String>,
}

/// The explained crontab.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Explained {
    pub lines: Vec<Line>,
    pub jobs: usize,
    pub notes: Vec<String>,
}

fn is_env(line: &str) -> Option<(String, String)> {
    let (k, v) = line.split_once('=')?;
    let k = k.trim();
    if k.is_empty()
        || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        || k.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return None;
    }
    Some((
        k.to_string(),
        v.trim().trim_matches(['"', '\'']).to_string(),
    ))
}

/// Unescaped `%` in a crontab command becomes a newline (and the rest stdin).
fn bare_percent(cmd: &str) -> bool {
    let b = cmd.as_bytes();
    (0..b.len()).any(|i| b[i] == b'%' && (i == 0 || b[i - 1] != b'\\'))
}

/// Explain a crontab. `system` reads a user column after the schedule (as in
/// /etc/crontab and /etc/cron.d).
pub fn explain(
    text: &str,
    system: bool,
    zone_name: &str,
    now: Timestamp,
) -> Result<Explained, String> {
    if text.len() > MAX_CRONTAB {
        return Err(format!(
            "The crontab is larger than {} KB.",
            MAX_CRONTAB / 1024
        ));
    }
    let mut lines = Vec::new();
    let mut zone_now = zone_name.to_string();
    let mut has_path = false;
    let mut has_mailto = false;
    let mut jobs = 0;
    for (i, raw) in text.lines().enumerate().take(MAX_LINES) {
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let mut l = Line {
            number: i + 1,
            kind: "job".into(),
            text: raw.to_string(),
            schedule: String::new(),
            user: String::new(),
            command: String::new(),
            description: String::new(),
            next: None,
            warnings: Vec::new(),
        };
        if !t.starts_with('@')
            && let Some((k, v)) = is_env(t)
            && !t
                .split_whitespace()
                .next()
                .unwrap_or("")
                .chars()
                .all(|c| c.is_ascii_digit() || "*/,-?#".contains(c))
        {
            l.kind = "env".into();
            l.schedule = k.clone();
            l.command = v.clone();
            match k.as_str() {
                "PATH" => {
                    has_path = true;
                    l.description = "Search path for the commands below.".into();
                }
                "MAILTO" => {
                    has_mailto = true;
                    l.description = if v.is_empty() {
                        "Job output is discarded (not mailed).".into()
                    } else {
                        format!("Job output is mailed to {v}.")
                    };
                }
                "SHELL" => l.description = format!("Commands run with {v}."),
                "CRON_TZ" | "TZ" => {
                    l.description = format!(
                        "Schedules below are read in {v} (cronie; Vixie cron ignores CRON_TZ)."
                    );
                    if k == "CRON_TZ" {
                        zone_now = v.clone();
                    }
                }
                "RANDOM_DELAY" => {
                    l.description = format!("cronie waits up to {v} minutes before each job.")
                }
                _ => l.description = "Environment variable for the jobs below.".into(),
            }
            lines.push(l);
            continue;
        }
        let toks: Vec<&str> = t.split_whitespace().collect();
        let (sched_txt, rest_at) = if t.starts_with('@') {
            (toks[0].to_string(), 1)
        } else if toks.len() >= 5 {
            (toks[..5].join(" "), 5)
        } else {
            (t.to_string(), toks.len())
        };
        l.schedule = sched_txt.clone();
        let mut rest: Vec<&str> = toks[rest_at.min(toks.len())..].to_vec();
        if system && !rest.is_empty() {
            l.user = rest.remove(0).to_string();
        }
        // Keep the command's own spacing: cut the schedule (and user) off the line.
        let mut cmd = t;
        for _ in 0..(rest_at + usize::from(system && !l.user.is_empty())) {
            cmd = cmd.trim_start();
            cmd = cmd
                .find(char::is_whitespace)
                .map(|p| &cmd[p..])
                .unwrap_or("");
        }
        l.command = cmd.trim().to_string();
        let a = analyze(&sched_txt, Syntax::Cron, &zone_now, 1, now);
        if let Some(e) = a.error {
            l.kind = "error".into();
            l.description = e;
            lines.push(l);
            continue;
        }
        jobs += 1;
        l.description = a.description;
        l.next = a.next.into_iter().next();
        l.warnings = a.warnings;
        if l.command.is_empty() {
            l.warnings.push(if system {
                "No command (or no user column; untick System crontab for a user crontab).".into()
            } else {
                "No command after the schedule.".into()
            });
        } else {
            if bare_percent(&l.command) {
                l.warnings.push("% in a crontab command starts a new line (the rest goes to stdin). Escape it as \\% (date +\\%F).".into());
            }
            if system && !l.user.is_empty() && l.user.contains('/') {
                l.warnings.push(format!("\"{}\" in the user column looks like a command; this may be a user crontab, not a system one.", l.user));
            }
        }
        lines.push(l);
    }
    let mut notes = Vec::new();
    if jobs > 0 && !has_path {
        notes.push("No PATH line: cron runs jobs with a short PATH (often /usr/bin:/bin). Use full paths to commands or add PATH=.".into());
    }
    if jobs > 0 && !has_mailto {
        notes.push("No MAILTO line: output is mailed to the crontab's owner if local mail is set up, otherwise lost. Redirect output to a log file to keep it.".into());
    }
    if text.lines().count() > MAX_LINES {
        notes.push(format!("Only the first {MAX_LINES} lines were read."));
    }
    Ok(Explained { lines, jobs, notes })
}

// ---- Outputs ----

/// What to put in the generated files.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct OutputRequest {
    pub expr: String,
    pub syntax: Syntax,
    /// Job name: unit file names, CronJob name, task name.
    pub name: String,
    pub command: String,
    /// Run as this user (system crontab, service User=, schtasks /RU).
    pub user: String,
    pub description: String,
    /// IANA zone written into the outputs; empty or "local" writes none.
    pub zone: String,
    pub persistent: bool,
    pub randomized_delay: String,
    /// A per-user timer (systemctl --user) instead of a system one.
    pub user_timer: bool,
    pub image: String,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Outputs {
    pub error: Option<String>,
    pub crontab: Option<String>,
    pub crontab_note: Option<String>,
    pub service: String,
    pub timer: String,
    pub unit_name: String,
    pub install: String,
    pub kubernetes: Option<String>,
    pub kubernetes_note: Option<String>,
    pub schtasks: Option<String>,
    pub schtasks_note: Option<String>,
}

/// A name usable as a unit, CronJob and task name.
pub fn safe_name(name: &str) -> String {
    let mut s: String = name
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let s = s.trim_matches('-').chars().take(52).collect::<String>();
    let s = s.trim_matches('-').to_string();
    if s.is_empty() { "my-job".into() } else { s }
}

fn yaml_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

fn local_zone(z: &str) -> bool {
    let z = z.trim();
    z.is_empty() || z.eq_ignore_ascii_case("local")
}

const DAYS3: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
const MONS3: [&str; 12] = [
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];

/// The schtasks schedule switches for simple schedules.
pub fn schtasks_schedule(s: &Schedule) -> Result<String, String> {
    let one_trigger = "schtasks creates one trigger per task; this schedule needs several. Create one task per time, or add triggers in Task Scheduler.";
    if s.seconds != 1 || s.years.is_some() {
        return Err("schtasks cannot run at seconds other than :00 or in chosen years.".into());
    }
    let mins = sched::values(s.minutes);
    let hours = sched::values(s.hours as u64);
    let all_days = s.dom_star && s.days_from_end == 0;
    let all_wd = s.dow_star || s.weekdays == sched::ALL_WEEKDAYS;
    let all_months = s.months == sched::ALL_MONTHS;
    if s.day_or && !all_days && !all_wd {
        return Err(one_trigger.into());
    }
    // Interval schedules, every day.
    if all_days && all_wd && all_months {
        if hours.len() == 24 {
            if mins.len() == 60 {
                return Ok("/SC MINUTE /MO 1".into());
            }
            if let Some(n) = sched::step_of(&mins, 0, 59) {
                let note = if 60 % n != 0 {
                    " (cron restarts at each hour; schtasks keeps a steady interval)"
                } else {
                    ""
                };
                return Ok(format!("/SC MINUTE /MO {n}{note}"));
            }
            if mins.len() == 1 {
                return Ok(format!("/SC HOURLY /MO 1 /ST 00:{:02}", mins[0]));
            }
            return Err(one_trigger.into());
        }
        if mins.len() == 1
            && let Some(n) = sched::step_of(&hours, 0, 23)
        {
            return Ok(format!("/SC HOURLY /MO {n} /ST 00:{:02}", mins[0]));
        }
    }
    if mins.len() != 1 || hours.len() != 1 {
        return Err(one_trigger.into());
    }
    let st = format!("/ST {:02}:{:02}", hours[0], mins[0]);
    let months = if all_months {
        String::new()
    } else {
        format!(
            " /M {}",
            sched::values(s.months as u64)
                .iter()
                .map(|m| MONS3[(*m - 1) as usize])
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    if all_days && all_wd {
        if !all_months {
            return Ok(format!("/SC MONTHLY /D *{months} {st}"));
        }
        return Ok(format!("/SC DAILY {st}"));
    }
    if all_days && !all_wd {
        if !all_months {
            return Err("schtasks weekly triggers run every month; a weekday in chosen months needs a monthly trigger set up in Task Scheduler.".into());
        }
        let d: Vec<&str> = sched::values(s.weekdays as u64)
            .iter()
            .map(|v| DAYS3[*v as usize])
            .collect();
        return Ok(format!("/SC WEEKLY /D {} {st}", d.join(",")));
    }
    if !all_days && all_wd {
        if s.days_from_end == 1 << 1 && s.dom_star {
            let m = if all_months {
                " /M *".to_string()
            } else {
                months
            };
            return Ok(format!("/SC MONTHLY /MO LASTDAY{m} {st}"));
        }
        if s.days_from_end != 0 {
            return Err("schtasks can only count back to the last day of the month.".into());
        }
        let d: Vec<String> = sched::values(s.days as u64)
            .iter()
            .map(|v| v.to_string())
            .collect();
        return Ok(format!("/SC MONTHLY /D {}{months} {st}", d.join(",")));
    }
    Err(one_trigger.into())
}

fn quote_tr(cmd: &str) -> String {
    format!("\"{}\"", cmd.replace('"', "\\\""))
}

/// Write every output for one job.
pub fn render(req: &OutputRequest) -> Outputs {
    let mut o = Outputs::default();
    let (_, sched, inner_zone, _) = match parse_any(&req.expr, req.syntax) {
        Ok(v) => v,
        Err(e) => {
            o.error = Some(e);
            return o;
        }
    };
    let name = safe_name(&req.name);
    let command = if req.command.trim().is_empty() {
        "/usr/local/bin/my-job.sh".to_string()
    } else {
        req.command.trim().to_string()
    };
    let zone = inner_zone
        .clone()
        .unwrap_or_else(|| req.zone.trim().to_string());
    let desc = if req.description.trim().is_empty() {
        name.clone()
    } else {
        req.description.trim().to_string()
    };

    // crontab
    let cron_expr = match &sched {
        None => Ok("@reboot".to_string()),
        Some(s) => cron::format(s),
    };
    match &cron_expr {
        Ok(c) => {
            let mut text = String::new();
            if !local_zone(&zone) {
                text.push_str(&format!("CRON_TZ={zone}\n"));
            }
            let cmd = command.replace('%', "\\%");
            if req.user.trim().is_empty() {
                text.push_str(&format!("{c} {cmd}\n"));
            } else {
                text.push_str(&format!("{c} {} {cmd}\n", req.user.trim()));
            }
            o.crontab = Some(text);
            let mut notes = Vec::new();
            if !req.user.trim().is_empty() {
                notes.push("With a user column, this line goes in /etc/crontab or a file in /etc/cron.d, not in crontab -e.");
            }
            if !local_zone(&zone) {
                notes.push("CRON_TZ works with cronie (RHEL, Fedora, Arch); Debian and Ubuntu cron ignore it and use the system zone.");
            }
            if command.contains('%') {
                notes.push("% in the command is escaped as \\%.");
            }
            if !notes.is_empty() {
                o.crontab_note = Some(notes.join(" "));
            }
        }
        Err(e) => o.crontab_note = Some(e.clone()),
    }

    // systemd
    o.unit_name = name.clone();
    let mut timer = format!("[Unit]\nDescription=Timer for {desc}\n\n[Timer]\n");
    match &sched {
        None => timer.push_str("OnBootSec=1min\n"),
        Some(s) => {
            for c in oncal::format(s) {
                if local_zone(&zone) {
                    timer.push_str(&format!("OnCalendar={c}\n"));
                } else {
                    timer.push_str(&format!("OnCalendar={c} {zone}\n"));
                }
            }
        }
    }
    if req.persistent && sched.is_some() {
        timer.push_str("Persistent=true\n");
    }
    let delay = req.randomized_delay.trim();
    if !delay.is_empty() && delay != "0" {
        let ok = delay.chars().all(|c| c.is_ascii_alphanumeric() || c == ' ');
        if ok {
            timer.push_str(&format!("RandomizedDelaySec={delay}\n"));
        }
    }
    timer.push_str(&format!(
        "Unit={name}.service\n\n[Install]\nWantedBy=timers.target\n"
    ));
    o.timer = timer;
    let mut service =
        format!("[Unit]\nDescription={desc}\n\n[Service]\nType=oneshot\nExecStart={command}\n");
    if !req.user.trim().is_empty() && !req.user_timer {
        service.push_str(&format!("User={}\n", req.user.trim()));
    }
    o.service = service;
    let (dir, ctl) = if req.user_timer {
        ("~/.config/systemd/user", "systemctl --user")
    } else {
        ("/etc/systemd/system", "sudo systemctl")
    };
    o.install = format!(
        "# Save as {dir}/{name}.service and {dir}/{name}.timer, then:\n{ctl} daemon-reload\n{ctl} enable --now {name}.timer\n{ctl} list-timers {name}.timer\n# Run it once now: {ctl} start {name}.service\n# Logs: journalctl {}-u {name}.service",
        if req.user_timer { "--user " } else { "" }
    );

    // Kubernetes
    match (&sched, &cron_expr) {
        (None, _) => o.kubernetes_note = Some("A CronJob cannot run at boot.".into()),
        (Some(_), Err(e)) => {
            o.kubernetes_note = Some(format!("A CronJob needs a cron schedule: {e}"))
        }
        (Some(_), Ok(c)) => {
            let image = if req.image.trim().is_empty() {
                "busybox:1.36"
            } else {
                req.image.trim()
            };
            let mut y = format!(
                "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: {name}\nspec:\n  schedule: {}\n",
                yaml_str(c)
            );
            if !local_zone(&zone) {
                y.push_str(&format!("  timeZone: {}\n", yaml_str(&zone)));
            }
            y.push_str(&format!(
                "  concurrencyPolicy: Forbid\n  successfulJobsHistoryLimit: 3\n  failedJobsHistoryLimit: 3\n  jobTemplate:\n    spec:\n      backoffLimit: 2\n      template:\n        spec:\n          restartPolicy: OnFailure\n          containers:\n            - name: {name}\n              image: {}\n              command: [\"/bin/sh\", \"-c\", {}]\n",
                yaml_str(image),
                yaml_str(&command)
            ));
            o.kubernetes = Some(y);
            if local_zone(&zone) {
                o.kubernetes_note = Some("No timeZone set: the schedule runs in the kube-controller-manager's zone, usually UTC.".into());
            }
        }
    }

    // Windows
    match &sched {
        None => {
            o.schtasks = Some(format!(
                "schtasks /Create /TN {} /TR {} /SC ONSTART{}",
                quote_tr(&name),
                quote_tr(&command),
                if req.user.trim().is_empty() {
                    " /RU SYSTEM".to_string()
                } else {
                    format!(" /RU {}", quote_tr(req.user.trim()))
                }
            ));
        }
        Some(s) => match schtasks_schedule(s) {
            Ok(sc) => {
                let (sc, note) = match sc.split_once(" (") {
                    Some((a, b)) => (a.to_string(), Some(b.trim_end_matches(')').to_string())),
                    None => (sc, None),
                };
                let ru = if req.user.trim().is_empty() {
                    String::new()
                } else {
                    format!(" /RU {}", quote_tr(req.user.trim()))
                };
                o.schtasks = Some(format!(
                    "schtasks /Create /TN {} /TR {} {sc}{ru} /F",
                    quote_tr(&name),
                    quote_tr(&command)
                ));
                let mut n: Vec<String> = note.into_iter().collect();
                if !local_zone(&zone) {
                    n.push("Task Scheduler uses this computer's local time; the zone is not carried over.".into());
                }
                if !n.is_empty() {
                    o.schtasks_note = Some(n.join(" "));
                }
            }
            Err(e) => o.schtasks_note = Some(e),
        },
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Timestamp {
        "2027-01-01T00:00:00Z".parse().unwrap()
    }

    #[test]
    fn analyzes_both_syntaxes() {
        let a = analyze("30 2 * * 1-5", Syntax::Auto, "UTC", 3, now());
        assert_eq!(a.syntax, "cron");
        assert_eq!(a.description, "At 02:30, Monday through Friday");
        assert_eq!(a.on_calendar, ["Mon..Fri *-*-* 02:30:00"]);
        assert_eq!(a.fields, ["30", "2", "*", "*", "1-5"]);
        assert_eq!(a.next[0].local, "2027-01-01 02:30:00 Fri");
        assert_eq!(a.next[1].local, "2027-01-04 02:30:00 Mon");
        let a = analyze("Mon..Fri 02:30", Syntax::Auto, "UTC", 1, now());
        assert_eq!(a.syntax, "systemd");
        assert_eq!(a.cron.as_deref(), Some("30 2 * * 1-5"));
        let a = analyze(
            "*-*~01 23:00 America/Chicago",
            Syntax::Auto,
            "UTC",
            1,
            now(),
        );
        assert_eq!(a.zone.as_deref(), Some("America/Chicago"));
        assert!(a.cron.is_none() && a.cron_note.is_some());
        assert_eq!(a.next[0].iso, "2026-12-31T23:00:00-06:00");
        let a = analyze("@reboot", Syntax::Auto, "UTC", 1, now());
        assert!(a.reboot && a.next.is_empty());
        let a = analyze("61 * * * *", Syntax::Auto, "UTC", 1, now());
        assert!(a.error.unwrap().contains("outside"));
        assert_eq!(detect("0 0 12 * * ?"), Syntax::Cron);
        assert_eq!(detect("daily"), Syntax::Systemd);
        assert!(
            analyze("30 2 * * *", Syntax::Cron, "Mars/Base", 1, now()).warnings[0]
                .contains("Unknown time zone")
        );
    }

    #[test]
    fn explains_a_crontab() {
        let text = "# backups\nSHELL=/bin/bash\nMAILTO=ops@example.com\nCRON_TZ=UTC\n30 2 * * * /usr/local/bin/backup.sh > /var/log/backup.log 2>&1\n@reboot /opt/app/start.sh\n0 0 * * * date +%F >> /tmp/d\n99 * * * * broken\n";
        let e = explain(text, false, "America/New_York", now()).unwrap();
        assert_eq!(e.jobs, 3);
        let kinds: Vec<&str> = e.lines.iter().map(|l| l.kind.as_str()).collect();
        assert_eq!(kinds, ["env", "env", "env", "job", "job", "job", "error"]);
        let backup = &e.lines[3];
        assert_eq!(
            backup.command,
            "/usr/local/bin/backup.sh > /var/log/backup.log 2>&1"
        );
        assert_eq!(
            backup.next.as_ref().unwrap().iso,
            "2027-01-01T02:30:00+00:00"
        );
        assert!(e.lines[5].warnings.iter().any(|w| w.contains("\\%")));
        assert!(e.notes.iter().any(|n| n.contains("PATH")));
        assert!(!e.notes.iter().any(|n| n.contains("MAILTO")));

        let sys = explain(
            "PATH=/usr/bin:/bin\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n",
            true,
            "UTC",
            now(),
        )
        .unwrap();
        assert_eq!(sys.lines[1].user, "root");
        assert_eq!(
            sys.lines[1].command,
            "cd / && run-parts --report /etc/cron.hourly"
        );
        assert_eq!(sys.lines[1].description, "Every hour at minute 17");
    }

    #[test]
    fn renders_outputs() {
        let req = OutputRequest {
            expr: "30 2 * * 1-5".into(),
            name: "Nightly Backup!".into(),
            command: "/usr/local/bin/backup.sh --date %F".into(),
            zone: "America/New_York".into(),
            persistent: true,
            randomized_delay: "5min".into(),
            ..Default::default()
        };
        let o = render(&req);
        assert_eq!(o.unit_name, "nightly-backup");
        assert_eq!(
            o.crontab.as_deref(),
            Some("CRON_TZ=America/New_York\n30 2 * * 1-5 /usr/local/bin/backup.sh --date \\%F\n")
        );
        assert!(o.timer.contains("OnCalendar=Mon..Fri *-*-* 02:30:00 America/New_York\nPersistent=true\nRandomizedDelaySec=5min\nUnit=nightly-backup.service"));
        assert!(
            o.service
                .contains("ExecStart=/usr/local/bin/backup.sh --date %F")
        );
        assert!(
            o.install
                .contains("sudo systemctl enable --now nightly-backup.timer")
        );
        let k = o.kubernetes.unwrap();
        assert!(k.contains("schedule: \"30 2 * * 1-5\"\n  timeZone: \"America/New_York\""));
        assert_eq!(
            o.schtasks.as_deref(),
            Some(
                "schtasks /Create /TN \"nightly-backup\" /TR \"/usr/local/bin/backup.sh --date %F\" /SC WEEKLY /D MON,TUE,WED,THU,FRI /ST 02:30 /F"
            )
        );

        let or = render(&OutputRequest {
            expr: "0 0 1 * 1".into(),
            ..Default::default()
        });
        assert!(
            or.timer
                .contains("OnCalendar=*-*-01 00:00:00\nOnCalendar=Mon *-*-* 00:00:00\n")
        );
        assert!(or.schtasks.is_none() && or.schtasks_note.unwrap().contains("one trigger"));
        let secs = render(&OutputRequest {
            expr: "*:*:30".into(),
            ..Default::default()
        });
        assert!(secs.crontab.is_none() && secs.kubernetes.is_none());
        let user = render(&OutputRequest {
            expr: "@daily".into(),
            user: "backup".into(),
            user_timer: false,
            ..Default::default()
        });
        assert!(
            user.crontab
                .unwrap()
                .contains("0 0 * * * backup /usr/local/bin/my-job.sh")
        );
        assert!(user.service.contains("User=backup"));
    }

    #[test]
    fn schtasks_forms() {
        let s = |e: &str| match cron::parse(e).unwrap().0 {
            Spec::At(s) => schtasks_schedule(&s),
            Spec::Reboot => unreachable!(),
        };
        assert_eq!(s("*/15 * * * *").unwrap(), "/SC MINUTE /MO 15");
        assert_eq!(s("5 * * * *").unwrap(), "/SC HOURLY /MO 1 /ST 00:05");
        assert_eq!(s("0 */4 * * *").unwrap(), "/SC HOURLY /MO 4 /ST 00:00");
        assert_eq!(s("30 2 * * *").unwrap(), "/SC DAILY /ST 02:30");
        assert_eq!(s("0 6 1,15 * *").unwrap(), "/SC MONTHLY /D 1,15 /ST 06:00");
        assert!(s("0 8,17 * * *").is_err());
        let last = oncal::parse("*-*~01 23:00").unwrap().schedule;
        assert_eq!(
            schtasks_schedule(&last).unwrap(),
            "/SC MONTHLY /MO LASTDAY /M * /ST 23:00"
        );
    }

    #[test]
    fn names() {
        assert_eq!(safe_name("  Nightly Backup!! "), "nightly-backup");
        assert_eq!(safe_name("***"), "my-job");
        assert_eq!(safe_name(&"a".repeat(80)).len(), 52);
    }
}
