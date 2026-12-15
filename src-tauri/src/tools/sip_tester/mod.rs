//! SIP tester: DNS chain (NAPTR, SRV, A/AAAA), OPTIONS ping over UDP, TCP and
//! TLS, REGISTER with digest auth, Via based ALG and NAT checks, and a small
//! SIP echo reflector for full ALG detection. SIP is hand-rolled: messages,
//! digest and Via handling are pure and unit tested; the network code lives in
//! `client.rs` and `reflector.rs`.

pub mod alg;
pub mod client;
pub mod commands;
pub mod digest;
pub mod dns;
pub mod message;
pub mod reflector;

#[cfg(test)]
mod tests;
