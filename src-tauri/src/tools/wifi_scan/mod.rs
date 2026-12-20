//! Wi-Fi Analyzer: scans nearby access points with the OS Wi-Fi API and
//! decodes their beacons (channel width, security, generation, load,
//! roaming features). No admin rights needed.

pub mod commands;
pub mod core;
pub mod ie;
pub mod platform;
