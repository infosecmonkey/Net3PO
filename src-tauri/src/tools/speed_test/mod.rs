//! Speed test: latency, jitter, download and upload against public test
//! servers (Cloudflare, OVH, Vultr, LibreSpeed, M-Lab) or your own
//! (LibreSpeed, OpenSpeedTest, any download URL), with loaded latency to show
//! bufferbloat.

pub mod commands;
pub mod core;
pub mod net;
pub mod servers;
