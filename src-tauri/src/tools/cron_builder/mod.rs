//! Cron and systemd timer builder: build or paste a schedule in cron or
//! systemd `OnCalendar=` syntax, see it in plain English with the next runs
//! in any time zone, explain a whole crontab, and write crontab lines,
//! systemd units, a Kubernetes CronJob or a schtasks command.

pub mod commands;
pub mod core;
pub mod cron;
pub mod oncal;
pub mod sched;
