//! User-Agent parser: browser, engine, OS, device and bot or tool
//! classification from hand-written rules, with Client Hints and log line
//! extraction. Offline; nothing is looked up.

pub mod commands;
pub mod core;
mod rules;
