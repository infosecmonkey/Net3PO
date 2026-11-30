//! Turn a capture into replayable flows: for each TCP connection and UDP
//! conversation, the payloads each side sent, in order, with their timing.
//! Pure parsing over the shared PCAP reader; no sockets.

use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;

use etherparse::{LaxNetSlice, TransportSlice};
use serde::Serialize;

use crate::tools::pcap_inspector::decode;
use crate::tools::pcap_inspector::packets::each_packet;

/// Most flows kept from one capture.
pub const MAX_FLOWS: usize = 5000;
/// Payload bytes kept across all flows.
pub const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Payload bytes kept per flow.
pub const MAX_FLOW_BYTES: usize = 16 * 1024 * 1024;
/// Payload chunks kept per flow.
pub const MAX_STEPS: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

/// Who sent a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    ToServer,
    ToClient,
}

/// One payload chunk as captured.
#[derive(Debug, Clone)]
pub struct Step {
    /// Nanoseconds after the flow's first packet.
    pub at_ns: i64,
    pub dir: Dir,
    pub data: Vec<u8>,
}

/// A flow ready to replay.
#[derive(Debug, Clone)]
pub struct Flow {
    pub proto: Proto,
    pub client: (IpAddr, u16),
    pub server: (IpAddr, u16),
    pub steps: Vec<Step>,
    /// The capture held the TCP handshake, so the roles are certain.
    pub saw_syn: bool,
    /// Some payload was dropped (gap, cap, out-of-order data).
    pub incomplete: bool,
}

/// What the panel lists for each flow.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowSummary {
    pub id: usize,
    pub proto: Proto,
    pub client: String,
    pub server: String,
    pub server_ip: String,
    pub server_port: u16,
    pub to_server_bytes: u64,
    pub to_client_bytes: u64,
    pub to_server_chunks: u32,
    pub duration_ms: u64,
    pub saw_syn: bool,
    pub incomplete: bool,
    /// A guess from the port, such as "HTTPS".
    pub service: String,
}

/// The parsed capture.
#[derive(Debug, Default)]
pub struct Capture {
    pub format: String,
    pub packets: u64,
    pub flows: Vec<Flow>,
    pub warnings: Vec<String>,
}

pub fn endpoint(e: &(IpAddr, u16)) -> String {
    match e.0 {
        IpAddr::V6(a) => format!("[{a}]:{}", e.1),
        IpAddr::V4(a) => format!("{a}:{}", e.1),
    }
}

/// A common service name for a port.
pub fn service(proto: Proto, port: u16) -> &'static str {
    match (proto, port) {
        (Proto::Tcp, 21) => "FTP",
        (Proto::Tcp, 22) => "SSH",
        (Proto::Tcp, 23) => "Telnet",
        (Proto::Tcp, 25) | (Proto::Tcp, 587) => "SMTP",
        (_, 53) => "DNS",
        (Proto::Udp, 67) | (Proto::Udp, 68) => "DHCP",
        (Proto::Udp, 69) => "TFTP",
        (Proto::Tcp, 80) | (Proto::Tcp, 8080) => "HTTP",
        (Proto::Tcp, 110) => "POP3",
        (Proto::Udp, 123) => "NTP",
        (Proto::Tcp, 143) => "IMAP",
        (Proto::Udp, 161) | (Proto::Udp, 162) => "SNMP",
        (Proto::Tcp, 389) => "LDAP",
        (Proto::Tcp, 443) | (Proto::Tcp, 8443) => "HTTPS",
        (Proto::Udp, 443) => "QUIC",
        (Proto::Tcp, 445) => "SMB",
        (Proto::Udp, 500) | (Proto::Udp, 4500) => "IPsec",
        (Proto::Udp, 514) => "Syslog",
        (Proto::Tcp, 636) => "LDAPS",
        (Proto::Tcp, 1433) => "MSSQL",
        (Proto::Udp, 1812) | (Proto::Udp, 1813) => "RADIUS",
        (Proto::Tcp, 3306) => "MySQL",
        (Proto::Tcp, 3389) => "RDP",
        (_, 5060) => "SIP",
        (Proto::Tcp, 5900) => "VNC",
        _ => "",
    }
}

type Ep = (IpAddr, u16);

struct Building {
    flow: Flow,
    first_ns: i64,
    last_ns: i64,
    /// Next expected relative sequence number per direction (TCP).
    next_seq: [Option<u32>; 2],
    bytes: usize,
}

fn key(proto: Proto, a: Ep, b: Ep) -> (Proto, Ep, Ep) {
    if a <= b { (proto, a, b) } else { (proto, b, a) }
}

struct Parser {
    open: HashMap<(Proto, Ep, Ep), usize>,
    building: Vec<Building>,
    total: usize,
    skipped: u64,
}

impl Parser {
    fn packet(&mut self, ts: i64, link: i32, data: &[u8]) {
        let Ok(pkt) = decode::slice(link, data) else {
            return;
        };
        let (src, dst) = match &pkt.net {
            Some(LaxNetSlice::Ipv4(v4)) if !v4.payload().fragmented => {
                let h = v4.header();
                (
                    IpAddr::V4(h.source_addr()),
                    IpAddr::V4(h.destination_addr()),
                )
            }
            Some(LaxNetSlice::Ipv6(v6)) if !v6.payload().fragmented => {
                let h = v6.header();
                (
                    IpAddr::V6(h.source_addr()),
                    IpAddr::V6(h.destination_addr()),
                )
            }
            _ => return,
        };
        match &pkt.transport {
            Some(TransportSlice::Tcp(t)) => {
                let s = (src, t.source_port());
                let d = (dst, t.destination_port());
                // A bare SYN names the client; a new SYN on a known tuple starts a new connection.
                let syn_only = t.syn() && !t.ack();
                self.tcp(
                    ts,
                    s,
                    d,
                    syn_only,
                    t.syn(),
                    t.fin() || t.rst(),
                    t.sequence_number(),
                    t.payload(),
                );
            }
            Some(TransportSlice::Udp(u)) => {
                let s = (src, u.source_port());
                let d = (dst, u.destination_port());
                self.udp(ts, s, d, u.payload());
            }
            _ => {}
        }
    }

    fn start(
        &mut self,
        proto: Proto,
        client: Ep,
        server: Ep,
        ts: i64,
        saw_syn: bool,
    ) -> Option<usize> {
        if self.building.len() >= MAX_FLOWS {
            self.skipped += 1;
            return None;
        }
        let i = self.building.len();
        self.building.push(Building {
            flow: Flow {
                proto,
                client,
                server,
                steps: Vec::new(),
                saw_syn,
                incomplete: false,
            },
            first_ns: ts,
            last_ns: ts,
            next_seq: [None, None],
            bytes: 0,
        });
        self.open.insert(key(proto, client, server), i);
        Some(i)
    }

    fn push(&mut self, i: usize, ts: i64, dir: Dir, payload: &[u8]) {
        let b = &mut self.building[i];
        b.last_ns = ts;
        if payload.is_empty() {
            return;
        }
        if b.bytes + payload.len() > MAX_FLOW_BYTES
            || self.total + payload.len() > MAX_TOTAL_BYTES
            || b.flow.steps.len() >= MAX_STEPS
        {
            b.flow.incomplete = true;
            return;
        }
        b.bytes += payload.len();
        self.total += payload.len();
        let at_ns = ts.saturating_sub(b.first_ns).max(0);
        // Merge with the previous chunk in the same direction at the same
        // moment (segmentation of one write).
        if let Some(last) = b.flow.steps.last_mut()
            && last.dir == dir
            && at_ns - last.at_ns < 1_000_000
        {
            last.data.extend_from_slice(payload);
            return;
        }
        b.flow.steps.push(Step {
            at_ns,
            dir,
            data: payload.to_vec(),
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp(
        &mut self,
        ts: i64,
        s: Ep,
        d: Ep,
        syn_only: bool,
        syn: bool,
        end: bool,
        seq: u32,
        payload: &[u8],
    ) {
        let k = key(Proto::Tcp, s, d);
        let mut idx = self.open.get(&k).copied();
        if syn_only {
            // A fresh handshake: start a new flow even if the tuple was seen.
            if let Some(i) = idx
                && (self.building[i].flow.steps.is_empty() && self.building[i].flow.client == s)
            {
                // Retransmitted SYN of the same connection.
                self.building[i].next_seq[0] = Some(seq.wrapping_add(1));
                return;
            }
            idx = self.start(Proto::Tcp, s, d, ts, true);
            if let Some(i) = idx {
                self.building[i].next_seq[0] = Some(seq.wrapping_add(1));
            }
            return;
        }
        let i = match idx {
            Some(i) => i,
            None => {
                if payload.is_empty() && !syn {
                    return; // stray ACK or FIN of a connection we never saw
                }
                // Mid-stream: the side that sent first is taken as the client,
                // unless it is a SYN-ACK (then the receiver is the client).
                let (c, sv) = if syn { (d, s) } else { (s, d) };
                match self.start(Proto::Tcp, c, sv, ts, false) {
                    Some(i) => i,
                    None => return,
                }
            }
        };
        let dir = if s == self.building[i].flow.client {
            Dir::ToServer
        } else {
            Dir::ToClient
        };
        let di = if dir == Dir::ToServer { 0 } else { 1 };
        if syn {
            self.building[i].next_seq[di] = Some(seq.wrapping_add(1));
            return;
        }
        if !payload.is_empty() {
            let expect = *self.building[i].next_seq[di].get_or_insert(seq);
            let off = seq.wrapping_sub(expect);
            let len = payload.len() as u32;
            if off == 0 {
                self.building[i].next_seq[di] = Some(seq.wrapping_add(len));
                self.push(i, ts, dir, payload);
            } else if off > 1 << 31 {
                // Starts before what we have: a retransmission, maybe with new bytes at the end.
                let overlap = expect.wrapping_sub(seq);
                if overlap < len {
                    self.building[i].next_seq[di] = Some(seq.wrapping_add(len));
                    self.push(i, ts, dir, &payload[overlap as usize..]);
                }
            } else {
                // A gap: bytes were lost from the capture.
                self.building[i].flow.incomplete = true;
                self.building[i].next_seq[di] = Some(seq.wrapping_add(len));
                self.push(i, ts, dir, payload);
            }
        } else {
            self.building[i].last_ns = ts;
        }
        if end {
            self.open.remove(&k);
        }
    }

    fn udp(&mut self, ts: i64, s: Ep, d: Ep, payload: &[u8]) {
        let k = key(Proto::Udp, s, d);
        let i = match self.open.get(&k).copied() {
            Some(i) => i,
            None => match self.start(Proto::Udp, s, d, ts, false) {
                Some(i) => i,
                None => return,
            },
        };
        let dir = if s == self.building[i].flow.client {
            Dir::ToServer
        } else {
            Dir::ToClient
        };
        // Each datagram stays its own step.
        let b = &mut self.building[i];
        b.last_ns = ts;
        if payload.is_empty() {
            return;
        }
        if b.bytes + payload.len() > MAX_FLOW_BYTES
            || self.total + payload.len() > MAX_TOTAL_BYTES
            || b.flow.steps.len() >= MAX_STEPS
        {
            b.flow.incomplete = true;
            return;
        }
        b.bytes += payload.len();
        self.total += payload.len();
        let at_ns = ts.saturating_sub(b.first_ns).max(0);
        b.flow.steps.push(Step {
            at_ns,
            dir,
            data: payload.to_vec(),
        });
    }
}

/// Parse a capture. `progress(bytes)` returns false to cancel.
pub fn parse<R: Read + Send>(
    input: R,
    progress: impl FnMut(u64) -> bool,
) -> Result<Capture, String> {
    let mut p = Parser {
        open: HashMap::new(),
        building: Vec::new(),
        total: 0,
        skipped: 0,
    };
    let info = each_packet(
        input,
        |pkt| {
            p.packet(pkt.ts_ns, pkt.link, pkt.data);
            true
        },
        progress,
    )?;
    let mut warnings = info.warnings;
    if info.cancelled {
        return Err("cancelled".into());
    }
    if p.skipped > 0 {
        warnings.push(format!("only the first {MAX_FLOWS} flows were kept"));
    }
    if p.total >= MAX_TOTAL_BYTES {
        warnings.push("payload over 64 MB was dropped; some flows are incomplete".into());
    }
    // Only flows where the client sent something can be replayed.
    let flows = p
        .building
        .into_iter()
        .map(|b| {
            let mut f = b.flow;
            f.steps.shrink_to_fit();
            (f, b.last_ns - b.first_ns)
        })
        .filter(|(f, _)| f.steps.iter().any(|s| s.dir == Dir::ToServer))
        .map(|(f, _)| f)
        .collect();
    Ok(Capture {
        format: info.format,
        packets: info.packets,
        flows,
        warnings,
    })
}

/// Summaries for the panel.
pub fn summaries(cap: &Capture) -> Vec<FlowSummary> {
    cap.flows
        .iter()
        .enumerate()
        .map(|(id, f)| {
            let (mut up, mut down, mut chunks) = (0u64, 0u64, 0u32);
            for s in &f.steps {
                match s.dir {
                    Dir::ToServer => {
                        up += s.data.len() as u64;
                        chunks += 1;
                    }
                    Dir::ToClient => down += s.data.len() as u64,
                }
            }
            FlowSummary {
                id,
                proto: f.proto,
                client: endpoint(&f.client),
                server: endpoint(&f.server),
                server_ip: f.server.0.to_string(),
                server_port: f.server.1,
                to_server_bytes: up,
                to_client_bytes: down,
                to_server_chunks: chunks,
                duration_ms: f
                    .steps
                    .last()
                    .map(|s| (s.at_ns / 1_000_000) as u64)
                    .unwrap_or(0),
                saw_syn: f.saw_syn,
                incomplete: f.incomplete,
                service: service(f.proto, f.server.1).to_string(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    const C: [u8; 4] = [10, 1, 1, 10];
    const S: [u8; 4] = [10, 2, 2, 20];

    fn pcap(frames: &[(i64, Vec<u8>)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&65535u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        for (ts_us, f) in frames {
            out.extend_from_slice(&((ts_us / 1_000_000) as u32).to_le_bytes());
            out.extend_from_slice(&((ts_us % 1_000_000) as u32).to_le_bytes());
            out.extend_from_slice(&(f.len() as u32).to_le_bytes());
            out.extend_from_slice(&(f.len() as u32).to_le_bytes());
            out.extend_from_slice(f);
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp(
        src: [u8; 4],
        sp: u16,
        dst: [u8; 4],
        dp: u16,
        seq: u32,
        syn: bool,
        ack: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut b = PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4(src, dst, 64)
            .tcp(sp, dp, seq, 1000);
        if syn {
            b = b.syn();
        }
        if ack {
            b = b.ack(1);
        }
        let mut out = Vec::new();
        b.write(&mut out, payload).unwrap();
        out
    }

    fn udp(src: [u8; 4], sp: u16, dst: [u8; 4], dp: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ethernet2([1; 6], [2; 6])
            .ipv4(src, dst, 64)
            .udp(sp, dp)
            .write(&mut out, payload)
            .unwrap();
        out
    }

    #[test]
    fn tcp_flow_keeps_both_sides_in_order() {
        let frames = vec![
            (0, tcp(C, 50000, S, 80, 100, true, false, b"")),
            (1_000, tcp(S, 80, C, 50000, 900, true, true, b"")),
            (
                2_000,
                tcp(C, 50000, S, 80, 101, false, true, b"GET / HTTP/1.1\r\n"),
            ),
            (
                2_100,
                tcp(C, 50000, S, 80, 117, false, true, b"Host: a\r\n\r\n"),
            ),
            // Retransmission of the first request segment: ignored.
            (
                3_000,
                tcp(C, 50000, S, 80, 101, false, true, b"GET / HTTP/1.1\r\n"),
            ),
            (
                50_000,
                tcp(
                    S,
                    80,
                    C,
                    50000,
                    901,
                    false,
                    true,
                    b"HTTP/1.1 200 OK\r\n\r\n",
                ),
            ),
        ];
        let cap = parse(&pcap(&frames)[..], |_| true).unwrap();
        assert_eq!(cap.flows.len(), 1);
        let f = &cap.flows[0];
        assert!(f.saw_syn && !f.incomplete);
        assert_eq!(endpoint(&f.client), "10.1.1.10:50000");
        assert_eq!(
            f.steps.len(),
            2,
            "request segments merged, retransmit dropped"
        );
        assert_eq!(f.steps[0].data, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(f.steps[0].dir, Dir::ToServer);
        assert_eq!(f.steps[1].dir, Dir::ToClient);
        assert_eq!(f.steps[1].at_ns, 50_000_000);
        let s = &summaries(&cap)[0];
        assert_eq!(
            (s.to_server_bytes, s.to_client_bytes, s.to_server_chunks),
            (27, 19, 1)
        );
        assert_eq!(s.service, "HTTP");
    }

    #[test]
    fn mid_stream_and_gaps_are_marked() {
        let frames = vec![
            (0, tcp(C, 50001, S, 443, 1000, false, true, b"abc")),
            // 3 bytes missing from the capture.
            (10, tcp(C, 50001, S, 443, 1006, false, true, b"ghi")),
        ];
        let cap = parse(&pcap(&frames)[..], |_| true).unwrap();
        let f = &cap.flows[0];
        assert!(!f.saw_syn);
        assert!(f.incomplete);
        assert_eq!(f.server.1, 443);
    }

    #[test]
    fn udp_conversation_and_server_only_flows() {
        let frames = vec![
            (0, udp(C, 53000, S, 53, b"q1")),
            (500, udp(S, 53, C, 53000, b"a1")),
            (1_000, udp(C, 53000, S, 53, b"q2")),
            // A flow where only the "server" side talks has nothing to replay.
            (2_000, tcp(S, 80, C, 50002, 5, false, true, b"orphan")),
        ];
        let cap = parse(&pcap(&frames)[..], |_| true).unwrap();
        // The orphan TCP data is taken as its own client (first sender), so it stays.
        assert_eq!(cap.flows.len(), 2);
        let u = cap.flows.iter().find(|f| f.proto == Proto::Udp).unwrap();
        assert_eq!(u.steps.len(), 3);
        assert_eq!(u.steps.iter().filter(|s| s.dir == Dir::ToServer).count(), 2);
        assert_eq!(service(Proto::Udp, 53), "DNS");
    }

    #[test]
    fn new_syn_on_same_tuple_starts_new_flow() {
        let frames = vec![
            (0, tcp(C, 50003, S, 22, 1, true, false, b"")),
            (1, tcp(C, 50003, S, 22, 2, false, true, b"one")),
            (2, tcp(C, 50003, S, 22, 7000, true, false, b"")),
            (3, tcp(C, 50003, S, 22, 7001, false, true, b"two")),
        ];
        let cap = parse(&pcap(&frames)[..], |_| true).unwrap();
        assert_eq!(cap.flows.len(), 2);
        assert_eq!(cap.flows[1].steps[0].data, b"two");
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(parse(&b"not a capture at all"[..], |_| true).is_err());
    }
}
