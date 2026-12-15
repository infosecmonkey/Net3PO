//! SFTP Server: a temporary SSH file server (SFTP and legacy SCP) so a
//! firewall, switch or router can copy configs, captures and images to or
//! from this computer. Password login, a persistent Ed25519 host key, access
//! confined to one folder, live activity reporting and clean stop.

pub mod commands;
pub mod core;
pub mod hostkey;
pub mod scp;
pub mod server;
pub mod sftp;
