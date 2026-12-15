//! FTP server: a hand-rolled RFC 959 server (with the common extensions:
//! EPSV, EPRT, MLSD, MLST, SIZE, MDTM, REST) that serves one folder over one
//! or more control ports, with login, access levels, passive and active data
//! connections, bounce protection, limits on every socket, live activity
//! events and clean stop. Plain text only: meant for labs and trusted networks.

pub mod commands;
pub mod core;
