//! Ping sweep: find live hosts in a subnet, range or list (the `nmap -sn`
//! equivalent) with unprivileged ICMP echo, TCP connect and the OS neighbor
//! table, plus an optional broadcast echo. Never needs admin rights.

pub mod broadcast;
pub mod commands;
pub mod core;
