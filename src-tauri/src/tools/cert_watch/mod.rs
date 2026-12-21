//! Certificate expiry watch: check a list of TLS endpoints (with STARTTLS
//! where the scheme or port calls for it) and grade each certificate against
//! warn and fail thresholds.

pub mod commands;
pub mod core;
