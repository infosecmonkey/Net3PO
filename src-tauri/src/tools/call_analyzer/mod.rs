//! Call Analyzer: SIP calls from a PCAP or PCAPNG capture, with a ladder,
//! problem flags, SDP offer/answer comparison and RTP stream health. Uses
//! the PCAP Inspector's reader and decoder; offline, never captures.

pub mod commands;
pub mod core;
pub mod rtp;
pub mod sdp;
pub mod sip;
