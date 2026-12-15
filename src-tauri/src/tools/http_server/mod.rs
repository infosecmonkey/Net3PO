//! HTTP Server: serve a folder over HTTP and HTTPS on several ports at once,
//! with directory listings, Range downloads, optional uploads (PUT and an
//! HTML form), optional Basic auth, a self-signed or user certificate and a
//! streamed access log. Confined to the chosen folder.

pub mod cert;
pub mod commands;
pub mod core;
pub mod server;
