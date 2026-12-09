//! Broadcast echo: one ICMP echo request to a broadcast address on an
//! unprivileged ICMP datagram socket with `SO_BROADCAST`, then every echo
//! reply collected for a short window.
//!
//! - macOS: ICMP datagram sockets are always available; replies include the
//!   IP header and every ICMP message for the host, so they are matched by
//!   ident and sequence.
//! - Linux: needs ICMP datagram sockets (`net.ipv4.ping_group_range`); the
//!   kernel delivers replies for this socket's id without the IP header.
//! - Windows: not available. There is no unprivileged ICMP socket, and
//!   `IcmpSendEcho` returns only the first reply.

use std::net::Ipv4Addr;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// Most responders recorded from one broadcast.
pub const MAX_RESPONDERS: usize = 4096;

/// One host that answered, with its round-trip time.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Responder {
    pub ip: Ipv4Addr,
    pub rtt_ms: f64,
}

/// Whether broadcast echo works here, or why not.
pub fn support() -> Result<(), String> {
    imp::support()
}

/// Send one echo to `addr` and collect replies until `wait` passes or
/// `cancel` is set. Blocking; run on a blocking thread.
pub fn ping(
    addr: Ipv4Addr,
    wait: Duration,
    ident: u16,
    seq: u16,
    cancel: &AtomicBool,
) -> Result<Vec<Responder>, String> {
    imp::ping(addr, wait, ident, seq, cancel)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
mod imp {
    use std::collections::HashSet;
    use std::io::ErrorKind;
    use std::mem::MaybeUninit;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use socket2::{Domain, Protocol, SockAddr, Socket, Type};

    use super::{MAX_RESPONDERS, Responder};
    use crate::tools::traceroute::core::{ReplyKind, build_echo, parse_icmp};

    /// Payload bytes, as in the default `ping`.
    const PAYLOAD: usize = 56;
    /// Longest single wait between cancel checks.
    const SLICE: Duration = Duration::from_millis(200);

    fn open() -> Result<Socket, String> {
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).map_err(|e| {
            if cfg!(target_os = "linux") {
                format!(
                    "ICMP datagram sockets are not allowed for this user ({e}). \
                     Allow them with sysctl net.ipv4.ping_group_range, or use the sweep."
                )
            } else {
                format!("could not open an ICMP socket: {e}")
            }
        })
    }

    pub fn support() -> Result<(), String> {
        open().map(|_| ())
    }

    pub fn ping(
        addr: Ipv4Addr,
        wait: Duration,
        ident: u16,
        seq: u16,
        cancel: &AtomicBool,
    ) -> Result<Vec<Responder>, String> {
        let sock = open()?;
        sock.set_broadcast(true)
            .map_err(|e| format!("could not enable broadcast: {e}"))?;
        // Linux replaces the ident with the socket's own id.
        let pkt = build_echo(ident, seq, PAYLOAD);
        let dst = SockAddr::from(SocketAddrV4::new(addr, 0));
        let start = Instant::now();
        sock.send_to(&pkt, &dst)
            .map_err(|e| format!("could not send to {addr}: {e}"))?;

        let deadline = start + wait;
        let mut seen: HashSet<Ipv4Addr> = HashSet::new();
        let mut out = Vec::new();
        let mut buf = [MaybeUninit::<u8>::uninit(); 2048];
        while out.len() < MAX_RESPONDERS && !cancel.load(Ordering::Relaxed) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            sock.set_read_timeout(Some(remaining.min(SLICE).max(Duration::from_millis(1))))
                .map_err(|e| format!("could not set timeout: {e}"))?;
            let (n, from) = match sock.recv_from(&mut buf) {
                Ok(r) => r,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("receive failed: {e}")),
            };
            // SAFETY: recv_from initialized the first n bytes.
            let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
            let Some(ip) = from.as_socket_ipv4().map(|a| *a.ip()) else {
                continue;
            };
            if !matches_reply(bytes, ident, seq) || !seen.insert(ip) {
                continue;
            }
            out.push(Responder {
                ip,
                rtt_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        }
        Ok(out)
    }

    #[cfg(target_os = "macos")]
    fn matches_reply(bytes: &[u8], ident: u16, seq: u16) -> bool {
        use crate::tools::traceroute::core::strip_ipv4_header;
        strip_ipv4_header(bytes)
            .and_then(parse_icmp)
            .is_some_and(|r| r.kind == ReplyKind::EchoReply && r.ident == ident && r.seq == seq)
    }

    #[cfg(target_os = "linux")]
    fn matches_reply(bytes: &[u8], _ident: u16, seq: u16) -> bool {
        parse_icmp(bytes).is_some_and(|r| r.kind == ReplyKind::EchoReply && r.seq == seq)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod imp {
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use super::Responder;

    const REASON: &str = "Broadcast ping is not available on this OS: Windows has no \
        unprivileged ICMP socket, and IcmpSendEcho returns only the first reply. \
        Use the sweep instead.";

    pub fn support() -> Result<(), String> {
        Err(REASON.into())
    }

    pub fn ping(
        _addr: Ipv4Addr,
        _wait: Duration,
        _ident: u16,
        _seq: u16,
        _cancel: &AtomicBool,
    ) -> Result<Vec<Responder>, String> {
        Err(REASON.into())
    }
}
