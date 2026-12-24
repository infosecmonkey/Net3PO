//! Timestamp converter: Unix, Windows FILETIME, LDAP, ISO 8601, RFC 2822 and
//! syslog dates, shown in UTC and a chosen time zone; time between two
//! dates, durations in every notation, and a meeting grid across zones.
//! Offline.

pub mod between;
pub mod commands;
pub mod core;
pub mod duration;
pub mod meeting;
