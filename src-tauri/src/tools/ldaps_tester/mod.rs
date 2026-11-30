//! LDAPS tester: checks an LDAPS (or LDAP + StartTLS) server one step at a
//! time (trust anchors, TCP, TLS and certificate, bind, then optional WhoAmI
//! and a test search) and explains each failure. Ported from the standalone
//! ldaps-tester.

pub mod certs;
pub mod commands;
pub mod core;
pub mod verify;
