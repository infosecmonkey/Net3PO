//! Client health report: one run checks addressing, gateway, DNS, Wi-Fi,
//! proxy, reachability, the clock and (optionally) the public IP and captive
//! portal, and grades each result pass, warn or fail for a ticket.

pub mod collect;
pub mod commands;
pub mod core;
