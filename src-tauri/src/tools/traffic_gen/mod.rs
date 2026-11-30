//! Traffic Generator: test traffic toward or through a firewall, over normal
//! sockets with no admin rights. Two modes: generate (TCP, UDP, DNS, HTTP,
//! ICMP and EICAR events at a set rate) and replay (re-send the client side
//! of TCP and UDP flows from a capture as real sessions).

pub mod commands;
pub mod core;
pub mod flows;
pub mod generate;
pub mod replay;
