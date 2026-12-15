//! Read a capture once with the shared PCAP reader, pull out SIP (UDP, TCP
//! with per-stream Content-Length framing, IPv4-fragmented UDP), group it
//! into calls by Call-ID, and track every RTP stream and RTCP report. Then
//! tie streams to calls by their SDP addresses and flag the usual problems:
//! retransmissions, unacknowledged 200 OK, error codes, NAT hints, codec
//! mismatches and one-way audio.
//!
//! All capture input is hostile: messages, calls, messages per call, kept
//! message text, TCP buffers, fragments and streams are all capped.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;

use etherparse::{LaxNetSlice, TransportSlice};
use serde::Serialize;

use super::rtp::{self, Mos, ReportBlock, Tracker};
use super::sdp::{self, Mismatch, Sdp};
use super::sip::{self, Framed, Message, StartLine};
use crate::tools::pcap_inspector::{decode, packets};

/// Calls (distinct Call-IDs) tracked.
pub const MAX_CALLS: usize = 5000;
/// SIP messages kept per call.
pub const MAX_MSGS_PER_CALL: usize = 1000;
/// SIP message text kept in memory across all calls.
const MAX_TEXT: usize = 128 * 1024 * 1024;
/// Parsed SIP headers kept for analysis across all calls.
const MAX_RECORDS: usize = 128 * 1024 * 1024;
/// Headers the analysis reads; the rest stay in the message text only.
const KEEP_HEADERS: [&str; 9] = [
    "Call-ID",
    "CSeq",
    "From",
    "To",
    "Via",
    "Contact",
    "Content-Type",
    "Reason",
    "Warning",
];
/// TCP connections followed for SIP.
const MAX_TCP_FLOWS: usize = 10_000;
/// Bytes buffered across all SIP TCP connections.
const MAX_TCP_BUFFERED: usize = 64 * 1024 * 1024;
/// IPv4 datagrams being reassembled at once.
const MAX_FRAGS: usize = 256;
/// RTP streams tracked.
const MAX_STREAMS: usize = 20_000;
/// SDP media addresses remembered for clock-rate lookup.
const MAX_MEDIA_KEYS: usize = 50_000;
/// Flags kept per call.
const MAX_FLAGS: usize = 60;
/// Columns in a ladder; more endpoints share the last one.
const MAX_COLUMNS: usize = 16;
/// Streams not tied to any call, listed.
const MAX_UNMATCHED: usize = 200;
/// Minimum packets for a stream tied by SDP address, or by port only.
const MIN_SDP_PACKETS: u64 = 5;
const MIN_PORT_PACKETS: u64 = 20;
/// UDP ports that are never RTP.
const NOT_RTP: [u16; 14] = [
    53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 4500, 5060, 5061,
];

pub type Endpoint = (IpAddr, u16);
type Flow = (Endpoint, Endpoint);

pub fn ep(e: &Endpoint) -> String {
    match e.0 {
        IpAddr::V6(a) => format!("[{a}]:{}", e.1),
        IpAddr::V4(a) => format!("{a}:{}", e.1),
    }
}

/// RFC 1918, CGNAT, link-local, unique local and loopback addresses.
pub fn is_private(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            a.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

// ------------------------------------------------------------- output

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Flag {
    /// "fail", "warn" or "info".
    pub severity: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallSummary {
    pub index: usize,
    pub call_id: String,
    /// "call" for INVITE dialogs, else the first request's method.
    pub kind: String,
    pub from: String,
    pub to: String,
    pub start_ns: i64,
    pub end_ns: i64,
    /// From answer to BYE (or last message), answered calls only.
    pub duration_ms: Option<f64>,
    /// answered, busy, cancelled, failed, no-answer, ringing, ok, other.
    pub status: String,
    pub status_text: String,
    pub code: Option<u16>,
    pub messages: usize,
    pub retransmissions: usize,
    pub fails: usize,
    pub warns: usize,
    pub streams: usize,
    pub min_mos: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MsgOut {
    pub index: usize,
    pub ts_ns: i64,
    pub src: String,
    pub dst: String,
    pub src_col: usize,
    pub dst_col: usize,
    pub label: String,
    pub cseq: String,
    /// "req", "1xx", "2xx", "3xx", "4xx", "5xx" or "6xx".
    pub class: String,
    pub transport: String,
    /// 1-based packet number (the last segment for TCP).
    pub packet: u64,
    pub retransmission: bool,
    pub has_sdp: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SdpPair {
    pub label: String,
    pub offer_msg: usize,
    pub offer_from: String,
    pub offer: Sdp,
    pub answer_msg: Option<usize>,
    pub answer_from: Option<String>,
    pub answer: Option<Sdp>,
    pub mismatches: Vec<Mismatch>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RtcpOut {
    pub reports: u64,
    /// Last reported fraction lost, percent.
    pub fraction_lost_pct: f64,
    pub max_fraction_lost_pct: f64,
    pub cumulative_lost: i64,
    pub jitter_ms: f64,
    pub max_jitter_ms: f64,
    pub reporter: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamOut {
    /// Key for audio export.
    pub id: usize,
    pub src: String,
    pub dst: String,
    pub ssrc: String,
    pub pt: u8,
    pub codec: String,
    pub clock: u32,
    pub packets: u64,
    pub expected: u64,
    pub lost: i64,
    pub loss_pct: f64,
    pub out_of_order: u64,
    pub duplicates: u64,
    pub max_jitter_ms: f64,
    pub mean_jitter_ms: f64,
    pub max_delta_ms: f64,
    pub first_ns: i64,
    pub last_ns: i64,
    pub first_packet: u64,
    /// "sdp" when the address matches the call's SDP, "port" when only the port does.
    pub matched_by: String,
    /// "to caller", "to callee" or "".
    pub direction: String,
    /// Other payload types in the stream (DTMF events, comfort noise).
    pub other_pt: Vec<(u8, u64)>,
    pub mos: Mos,
    pub rtcp: Option<RtcpOut>,
    /// G.711, so it can be saved as WAV.
    pub g711: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CallDetail {
    pub summary: CallSummary,
    pub endpoints: Vec<String>,
    pub caller: Option<String>,
    pub callee: Option<String>,
    pub messages: Vec<MsgOut>,
    pub sdp: Vec<SdpPair>,
    pub streams: Vec<StreamOut>,
    pub flags: Vec<Flag>,
    /// INVITE to first 18x.
    pub ring_ms: Option<f64>,
    /// INVITE to 200 OK.
    pub answer_ms: Option<f64>,
    pub ended_by: Option<String>,
    /// Messages beyond the per-call limit.
    pub dropped_messages: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Totals {
    pub packets: u64,
    pub sip_messages: u64,
    pub sip_malformed: u64,
    pub sip_tcp_gaps: u64,
    pub tls_packets: u64,
    pub tls_flows: usize,
    pub rtp_streams: usize,
    pub calls_capped: bool,
}

/// Everything learned from one capture.
pub struct Analysis {
    pub format: String,
    pub totals: Totals,
    pub calls: Vec<CallDetail>,
    /// Message text per call, `None` when the memory cap was reached.
    pub texts: Vec<Vec<Option<String>>>,
    pub unmatched: Vec<StreamOut>,
    /// Stream id to (source, destination, SSRC, payload type).
    pub stream_keys: Vec<(Endpoint, Endpoint, u32, u8)>,
    pub warnings: Vec<String>,
    pub cancelled: bool,
}

// ------------------------------------------------------------- collection

struct Rec {
    ts_ns: i64,
    src: Endpoint,
    dst: Endpoint,
    tcp: bool,
    packet: u64,
    msg: Message,
    sdp: Option<Sdp>,
}

#[derive(Default)]
struct CallAcc {
    call_id: String,
    recs: Vec<Rec>,
    texts: Vec<Option<String>>,
    dropped: u64,
}

#[derive(Default)]
struct TcpBuf {
    next: Option<u32>,
    buf: Vec<u8>,
    /// Lost track (gap or garbage): wait for a segment that starts a message.
    desync: bool,
}

impl TcpBuf {
    /// Add one segment; returns the complete messages it finished. `room`
    /// is how large this buffer may grow within the shared budget.
    fn feed(
        &mut self,
        seq: u32,
        syn: bool,
        payload: &[u8],
        room: usize,
        totals: &mut Totals,
    ) -> Vec<(Box<Message>, Vec<u8>)> {
        let mut found = Vec::new();
        if syn {
            self.next = Some(seq.wrapping_add(1));
            self.buf.clear();
            self.desync = false;
            return found;
        }
        if payload.is_empty() {
            return found;
        }
        let next = *self.next.get_or_insert(seq);
        let rel = seq.wrapping_sub(next) as i32;
        let fresh: &[u8] = if rel == 0 {
            payload
        } else if rel < 0 {
            // Retransmission or overlap: keep only the new tail.
            let skip = rel.unsigned_abs() as usize;
            if skip >= payload.len() {
                return found;
            }
            &payload[skip..]
        } else {
            // Gap: bytes are missing; resync on the next message start.
            totals.sip_tcp_gaps += 1;
            self.buf.clear();
            self.desync = true;
            payload
        };
        self.next = Some(seq.wrapping_add(payload.len() as u32));
        if self.buf.len() + fresh.len() > room {
            self.buf.clear();
            self.desync = true;
            return found;
        }
        if self.desync {
            if !sip::looks_sip(fresh) {
                return found;
            }
            self.desync = false;
        }
        self.buf.extend_from_slice(fresh);
        loop {
            match sip::frame(&self.buf) {
                Framed::Message(m, used) => {
                    let raw = self.buf[..used].to_vec();
                    self.buf.drain(..used);
                    found.push((m, raw));
                }
                Framed::Skip(k) => {
                    self.buf.drain(..k);
                }
                Framed::NeedMore => break,
                Framed::Bad(_) => {
                    totals.sip_malformed += 1;
                    self.buf.clear();
                    self.desync = true;
                    break;
                }
            }
        }
        if self.buf.len() > sip::MAX_MESSAGE * 2 {
            self.buf.clear();
            self.desync = true;
        }
        found
    }
}

struct Frag {
    first_ns: i64,
    parts: Vec<(usize, Vec<u8>)>,
    total: Option<usize>,
    size: usize,
}

#[derive(Default)]
struct RtcpAcc {
    reports: u64,
    last: Option<ReportBlock>,
    max_fraction: u8,
    max_jitter: u32,
    reporter: Option<Endpoint>,
}

#[derive(Default)]
struct Collector {
    totals: Totals,
    ids: HashMap<String, usize>,
    calls: Vec<CallAcc>,
    text_budget: usize,
    record_budget: usize,
    records_capped: bool,
    tcp: HashMap<Flow, TcpBuf>,
    tcp_buffered: usize,
    tls: HashSet<Flow>,
    frags: HashMap<(IpAddr, IpAddr, u16), Frag>,
    streams: HashMap<(Endpoint, Endpoint, u32), Tracker>,
    streams_capped: bool,
    rtcp: HashMap<u32, RtcpAcc>,
    /// SDP media address to (payload type, clock rate) pairs.
    media: HashMap<Endpoint, Vec<(u8, u32, String)>>,
}

impl Collector {
    fn new() -> Self {
        Collector {
            text_budget: MAX_TEXT,
            record_budget: MAX_RECORDS,
            ..Default::default()
        }
    }

    fn packet(&mut self, n: u64, ts: i64, link: i32, data: &[u8]) {
        self.totals.packets += 1;
        let Ok(pkt) = decode::slice(link, data) else {
            return;
        };
        let (src, dst) = match &pkt.net {
            Some(LaxNetSlice::Ipv4(v4)) => {
                let h = v4.header();
                let (s, d) = (
                    IpAddr::V4(h.source_addr()),
                    IpAddr::V4(h.destination_addr()),
                );
                let pl = v4.payload();
                if pl.fragmented {
                    if pl.ip_number.0 == 17 {
                        let off = usize::from(h.fragments_offset().value()) * 8;
                        if let Some(dgram) = self.defrag(
                            (s, d, h.identification()),
                            off,
                            h.more_fragments(),
                            pl.payload,
                            ts,
                        ) && dgram.len() >= 8
                        {
                            let sp = u16::from_be_bytes([dgram[0], dgram[1]]);
                            let dp = u16::from_be_bytes([dgram[2], dgram[3]]);
                            let len = usize::from(u16::from_be_bytes([dgram[4], dgram[5]]));
                            let end = if len >= 8 {
                                len.min(dgram.len())
                            } else {
                                dgram.len()
                            };
                            self.udp(n, ts, (s, sp), (d, dp), &dgram[8..end]);
                        }
                    }
                    return;
                }
                (s, d)
            }
            Some(LaxNetSlice::Ipv6(v6)) => {
                if v6.payload().fragmented {
                    return;
                }
                let h = v6.header();
                (
                    IpAddr::V6(h.source_addr()),
                    IpAddr::V6(h.destination_addr()),
                )
            }
            _ => return,
        };
        match &pkt.transport {
            Some(TransportSlice::Udp(u)) => {
                self.udp(
                    n,
                    ts,
                    (src, u.source_port()),
                    (dst, u.destination_port()),
                    u.payload(),
                );
            }
            Some(TransportSlice::Tcp(t)) => self.tcp(
                n,
                ts,
                ((src, t.source_port()), (dst, t.destination_port())),
                t.sequence_number(),
                t.syn(),
                t.payload(),
            ),
            _ => {}
        }
    }

    /// Add an IPv4 fragment; returns the datagram once every byte is there.
    fn defrag(
        &mut self,
        key: (IpAddr, IpAddr, u16),
        off: usize,
        more: bool,
        data: &[u8],
        ts: i64,
    ) -> Option<Vec<u8>> {
        if off + data.len() > 65_535 {
            self.frags.remove(&key);
            return None;
        }
        if !self.frags.contains_key(&key) {
            // Drop stale entries (30 s), then the oldest when still full.
            self.frags.retain(|_, f| ts - f.first_ns < 30_000_000_000);
            if self.frags.len() >= MAX_FRAGS
                && let Some(old) = self
                    .frags
                    .iter()
                    .min_by_key(|(_, f)| f.first_ns)
                    .map(|(k, _)| *k)
            {
                self.frags.remove(&old);
            }
        }
        let f = self.frags.entry(key).or_insert(Frag {
            first_ns: ts,
            parts: Vec::new(),
            total: None,
            size: 0,
        });
        if f.parts.len() >= 64 || f.size + data.len() > 65_535 * 2 {
            self.frags.remove(&key);
            return None;
        }
        f.size += data.len();
        f.parts.push((off, data.to_vec()));
        if !more {
            f.total = Some(off + data.len());
        }
        let total = f.total?;
        f.parts.sort_by_key(|p| p.0);
        let mut have = 0usize;
        for (o, d) in &f.parts {
            if *o > have {
                return None;
            }
            have = have.max(o + d.len());
        }
        if have < total {
            return None;
        }
        let f = self.frags.remove(&key)?;
        let mut out = vec![0u8; total];
        for (o, d) in f.parts {
            let end = (o + d.len()).min(total);
            if o < end {
                out[o..end].copy_from_slice(&d[..end - o]);
            }
        }
        Some(out)
    }

    fn udp(&mut self, n: u64, ts: i64, src: Endpoint, dst: Endpoint, p: &[u8]) {
        let sip_port = src.1 == 5060 || dst.1 == 5060;
        if sip::looks_sip(p) {
            match sip::parse(p) {
                Ok(m) => self.add_msg(m, p, ts, src, dst, false, n),
                Err(_) => self.totals.sip_malformed += 1,
            }
            return;
        }
        if sip_port {
            // Keep-alives (CRLF, zero bytes) are not malformed.
            if p.iter().any(|b| !matches!(b, b'\r' | b'\n' | 0)) {
                self.totals.sip_malformed += 1;
            }
            return;
        }
        if NOT_RTP.contains(&src.1) || NOT_RTP.contains(&dst.1) || src.1 < 1024 || dst.1 < 1024 {
            return;
        }
        if rtp::is_rtcp(p) {
            for (_, b) in rtp::parse_rtcp(p) {
                if self.rtcp.len() >= MAX_STREAMS && !self.rtcp.contains_key(&b.ssrc) {
                    continue;
                }
                let r = self.rtcp.entry(b.ssrc).or_default();
                r.reports += 1;
                r.max_fraction = r.max_fraction.max(b.fraction_lost);
                r.max_jitter = r.max_jitter.max(b.jitter);
                r.last = Some(b);
                r.reporter = Some(src);
            }
            return;
        }
        let Some(h) = rtp::parse_rtp(p) else {
            return;
        };
        let key = (src, dst, h.ssrc);
        if !self.streams.contains_key(&key) {
            if self.streams.len() >= MAX_STREAMS {
                self.streams_capped = true;
                return;
            }
            let clock = self
                .media
                .get(&dst)
                .or_else(|| self.media.get(&src))
                .and_then(|v| v.iter().find(|x| x.0 == h.pt).map(|x| x.1))
                .or_else(|| sdp::static_pt(h.pt).map(|x| x.1));
            self.streams.insert(key, Tracker::new(h.pt, clock, n));
        }
        if let Some(t) = self.streams.get_mut(&key) {
            t.add(&h, h.end - h.start, ts);
        }
    }

    fn tcp(&mut self, n: u64, ts: i64, flow: Flow, seq: u32, syn: bool, payload: &[u8]) {
        if flow.0.1 == 5061 || flow.1.1 == 5061 {
            if !payload.is_empty() {
                self.totals.tls_packets += 1;
                let canon = if flow.0 <= flow.1 {
                    flow
                } else {
                    (flow.1, flow.0)
                };
                if self.tls.len() < MAX_TCP_FLOWS {
                    self.tls.insert(canon);
                }
            }
            return;
        }
        if !self.tcp.contains_key(&flow) {
            if payload.is_empty() && !syn {
                return;
            }
            let wanted = flow.0.1 == 5060 || flow.1.1 == 5060 || sip::looks_sip(payload);
            if !wanted || self.tcp.len() >= MAX_TCP_FLOWS {
                return;
            }
            self.tcp.insert(flow, TcpBuf::default());
        }
        let Some(b) = self.tcp.get_mut(&flow) else {
            return;
        };
        let before = b.buf.len();
        let room = MAX_TCP_BUFFERED - (self.tcp_buffered - before);
        let found = b.feed(seq, syn, payload, room, &mut self.totals);
        self.tcp_buffered = self.tcp_buffered - before + b.buf.len();
        for (m, raw) in found {
            self.add_msg(*m, &raw, ts, flow.0, flow.1, true, n);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_msg(
        &mut self,
        msg: Message,
        raw: &[u8],
        ts: i64,
        src: Endpoint,
        dst: Endpoint,
        tcp: bool,
        n: u64,
    ) {
        self.totals.sip_messages += 1;
        let Some(cid) = msg
            .call_id()
            .map(|c| c.chars().take(256).collect::<String>())
        else {
            self.totals.sip_malformed += 1;
            return;
        };
        let idx = match self.ids.get(&cid) {
            Some(i) => *i,
            None => {
                if self.calls.len() >= MAX_CALLS {
                    self.totals.calls_capped = true;
                    return;
                }
                self.ids.insert(cid.clone(), self.calls.len());
                self.calls.push(CallAcc {
                    call_id: cid,
                    ..Default::default()
                });
                self.calls.len() - 1
            }
        };
        let sdp = msg.sdp().map(|t| sdp::parse(&t));
        if let Some(s) = &sdp {
            for m in &s.media {
                let Some(ip) = m.addr.as_deref().and_then(|a| a.parse::<IpAddr>().ok()) else {
                    continue;
                };
                if m.port == 0
                    || (self.media.len() >= MAX_MEDIA_KEYS
                        && !self.media.contains_key(&(ip, m.port)))
                {
                    continue;
                }
                self.media.insert(
                    (ip, m.port),
                    m.codecs
                        .iter()
                        .map(|c| (c.pt, c.rate, c.name.clone()))
                        .collect(),
                );
            }
        }
        let call = &mut self.calls[idx];
        let mut msg = msg;
        msg.body = Vec::new();
        msg.headers
            .retain(|(n, _)| KEEP_HEADERS.iter().any(|k| k.eq_ignore_ascii_case(n)));
        let cost = 256
            + msg
                .headers
                .iter()
                .map(|(a, b)| a.len() + b.len())
                .sum::<usize>();
        if call.recs.len() >= MAX_MSGS_PER_CALL || cost > self.record_budget {
            call.dropped += 1;
            self.records_capped |= cost > self.record_budget;
            return;
        }
        self.record_budget -= cost;
        let start = raw
            .iter()
            .position(|&b| b != b'\r' && b != b'\n')
            .unwrap_or(raw.len());
        let raw = &raw[start..];
        let text = if raw.len() <= self.text_budget {
            self.text_budget -= raw.len();
            Some(String::from_utf8_lossy(raw).into_owned())
        } else {
            None
        };
        call.texts.push(text);
        call.recs.push(Rec {
            ts_ns: ts,
            src,
            dst,
            tcp,
            packet: n,
            msg,
            sdp,
        });
    }
}

// ------------------------------------------------------------- analysis

fn class_of(m: &Message) -> String {
    match m.code() {
        Some(c) => format!("{}xx", c / 100),
        None => "req".into(),
    }
}

fn flag(flags: &mut Vec<Flag>, sev: &str, text: String) {
    if flags.len() < MAX_FLAGS && !flags.iter().any(|f| f.text == text) {
        flags.push(Flag {
            severity: sev.into(),
            text,
        });
    }
}

fn ms(a: i64, b: i64) -> f64 {
    (b - a) as f64 / 1e6
}

/// Status class and text from the final response to the initial INVITE.
fn status_of(code: Option<u16>, reason: &str, cancel: bool, ringing: bool) -> (String, String) {
    match code {
        Some(c) if (200..300).contains(&c) => {
            ("answered".into(), format!("Answered ({c} {reason})"))
        }
        Some(c @ (486 | 600)) => ("busy".into(), format!("Busy ({c} {reason})")),
        Some(487) => (
            "cancelled".into(),
            "Cancelled (487 Request Terminated)".into(),
        ),
        Some(c) => (
            "failed".into(),
            format!("Failed ({c} {reason})").replace(" )", ")"),
        ),
        None if cancel => (
            "cancelled".into(),
            "Cancelled (no final response seen)".into(),
        ),
        None if ringing => ("ringing".into(), "Ringing, no final response seen".into()),
        None => ("no-answer".into(), "No final response seen".into()),
    }
}

struct Built {
    detail: CallDetail,
    /// SDP media addresses: (address, port, side that will receive there).
    media: Vec<(IpAddr, u16, &'static str, u32, String)>,
    order: Vec<usize>,
}

/// Turn one Call-ID's messages into the call detail (without streams).
fn build_call(index: usize, acc: &CallAcc) -> Built {
    let mut order: Vec<usize> = (0..acc.recs.len()).collect();
    order.sort_by_key(|&i| (acc.recs[i].ts_ns, acc.recs[i].packet));
    let recs: Vec<&Rec> = order.iter().map(|&i| &acc.recs[i]).collect();
    let mut flags: Vec<Flag> = Vec::new();

    // Endpoint columns, in order of appearance.
    let mut cols: Vec<Endpoint> = Vec::new();
    let col = |e: Endpoint, cols: &mut Vec<Endpoint>| -> usize {
        if let Some(i) = cols.iter().position(|c| *c == e) {
            return i;
        }
        if cols.len() < MAX_COLUMNS {
            cols.push(e);
            cols.len() - 1
        } else {
            MAX_COLUMNS - 1
        }
    };

    // Retransmissions: the same request or response, same hop, again.
    let mut seen: HashSet<(String, u32, String, String, Endpoint, Endpoint, String)> =
        HashSet::new();
    let mut messages = Vec::new();
    let mut retrans = 0usize;
    let mut retrans_200 = 0usize;
    for (i, r) in recs.iter().enumerate() {
        let (cn, cm) = r.msg.cseq().unwrap_or((0, String::new()));
        let key = (
            r.msg.label(),
            cn,
            cm.clone(),
            r.msg.branch().unwrap_or_default(),
            r.src,
            r.dst,
            r.msg.to_tag().unwrap_or_default(),
        );
        let is_re = !seen.insert(key);
        if is_re {
            retrans += 1;
            if r.msg.code().is_some_and(|c| (200..300).contains(&c)) && cm == "INVITE" {
                retrans_200 += 1;
            }
        }
        let (sc, dc) = (col(r.src, &mut cols), col(r.dst, &mut cols));
        messages.push(MsgOut {
            index: i,
            ts_ns: r.ts_ns,
            src: ep(&r.src),
            dst: ep(&r.dst),
            src_col: sc,
            dst_col: dc,
            label: r.msg.label().chars().take(80).collect(),
            cseq: if cm.is_empty() {
                String::new()
            } else {
                format!("{cn} {cm}")
            },
            class: class_of(&r.msg),
            transport: if r.tcp { "TCP" } else { "UDP" }.into(),
            packet: r.packet,
            retransmission: is_re,
            has_sdp: r.sdp.is_some(),
        });
    }

    let first_req = recs.iter().find(|r| r.msg.is_request());
    let invite = recs
        .iter()
        .find(|r| r.msg.method() == Some("INVITE") && r.msg.to_tag().is_none());
    let kind = if recs.iter().any(|r| r.msg.method() == Some("INVITE")) {
        "call".to_string()
    } else {
        first_req
            .and_then(|r| r.msg.method())
            .unwrap_or("unknown")
            .to_string()
    };
    let head = invite.or(first_req).or(recs.first());
    let user = |h: &str| {
        head.and_then(|r| r.msg.header(h))
            .map(sip::uri_user)
            .unwrap_or_default()
    };
    let (from, to) = (user("From"), user("To"));
    let start_ns = recs.first().map(|r| r.ts_ns).unwrap_or(0);
    let end_ns = recs.last().map(|r| r.ts_ns).unwrap_or(0);
    let caller = invite.map(|r| r.src);
    let callee = invite.map(|r| r.dst);

    // CSeq numbers of initial INVITEs (re-sent with credentials after 401/407).
    let initial: HashSet<u32> = recs
        .iter()
        .filter(|r| r.msg.method() == Some("INVITE") && r.msg.to_tag().is_none())
        .filter_map(|r| r.msg.cseq().map(|c| c.0))
        .collect();
    let last_initial = initial.iter().max().copied();
    let is_invite_resp = |r: &Rec, num: Option<u32>| {
        r.msg.code().is_some()
            && r.msg
                .cseq()
                .is_some_and(|(n, m)| m == "INVITE" && num.is_none_or(|x| x == n))
    };
    let finals: Vec<&&Rec> = recs
        .iter()
        .filter(|r| is_invite_resp(r, last_initial) && r.msg.code().unwrap_or(0) >= 200)
        .collect();
    let final_resp = finals
        .iter()
        .find(|r| r.msg.code().is_some_and(|c| c < 300))
        .or(finals.first())
        .copied();
    let cancel = recs.iter().any(|r| r.msg.method() == Some("CANCEL"));
    let ringing_at = recs
        .iter()
        .find(|r| {
            is_invite_resp(r, last_initial) && r.msg.code().is_some_and(|c| (180..200).contains(&c))
        })
        .map(|r| r.ts_ns);
    let (code, reason) = match final_resp.map(|r| &r.msg.start) {
        Some(StartLine::Response { code, reason }) => (Some(*code), reason.clone()),
        _ => (None, String::new()),
    };

    let (status, status_text) = if kind == "call" {
        status_of(code, &reason, cancel, ringing_at.is_some())
    } else {
        // Non-call dialogs: the last final response.
        let last = recs
            .iter()
            .rev()
            .find(|r| r.msg.code().is_some_and(|c| c >= 200));
        match last.map(|r| &r.msg.start) {
            Some(StartLine::Response {
                code: c,
                reason: why,
            }) if *c < 300 => ("ok".into(), format!("{c} {why}")),
            Some(StartLine::Response {
                code: c,
                reason: why,
            }) => ("failed".into(), format!("Failed ({c} {why})")),
            _ => ("other".into(), "No final response seen".into()),
        }
    };
    let code = if kind == "call" {
        code
    } else {
        recs.iter()
            .rev()
            .find_map(|r| r.msg.code().filter(|c| *c >= 200))
    };

    let answer = final_resp.filter(|r| r.msg.code().is_some_and(|c| c < 300));
    let bye = recs.iter().find(|r| r.msg.method() == Some("BYE"));
    let duration_ms = answer.map(|a| ms(a.ts_ns, bye.map(|b| b.ts_ns).unwrap_or(end_ns)));
    let ring_ms = invite.zip(ringing_at).map(|(i, t)| ms(i.ts_ns, t));
    let answer_ms = invite.zip(answer).map(|(i, a)| ms(i.ts_ns, a.ts_ns));
    let side = |e: &Endpoint| -> String {
        if caller.is_some_and(|c| c.0 == e.0) {
            format!("caller ({})", e.0)
        } else if callee.is_some_and(|c| c.0 == e.0) || answer.is_some_and(|a| a.src.0 == e.0) {
            format!("callee ({})", e.0)
        } else {
            e.0.to_string()
        }
    };
    let ended_by = bye.map(|b| side(&b.src));
    if let Some(e) = &ended_by {
        flag(&mut flags, "info", format!("Ended by BYE from {e}"));
    }

    // Retransmissions.
    if retrans > 0 {
        let sev = if retrans >= 3 { "warn" } else { "info" };
        let extra = if retrans_200 > 0 {
            format!(" ({retrans_200} of them 200 OK to INVITE)")
        } else {
            String::new()
        };
        flag(
            &mut flags,
            sev,
            format!(
                "{retrans} retransmitted SIP messages{extra}: lost packets or a peer not answering"
            ),
        );
    }

    // 200 OK to INVITE without ACK, and the 32 s BYE that follows.
    let mut oks: Vec<&&Rec> = recs
        .iter()
        .filter(|r| {
            is_invite_resp(r, None) && r.msg.code().is_some_and(|c| (200..300).contains(&c))
        })
        .collect();
    oks.dedup_by_key(|r| r.msg.cseq().map(|c| c.0));
    for ok in oks {
        let num = ok.msg.cseq().map(|c| c.0).unwrap_or(0);
        let acked = recs.iter().any(|r| {
            r.msg.method() == Some("ACK")
                && r.msg.cseq().is_some_and(|c| c.0 == num)
                && r.ts_ns >= ok.ts_ns
        });
        if acked {
            continue;
        }
        flag(
            &mut flags,
            "fail",
            format!("200 OK to INVITE (CSeq {num}) was never acknowledged: no ACK in the capture"),
        );
        if let Some(b) = recs
            .iter()
            .find(|r| r.msg.method() == Some("BYE") && r.ts_ns > ok.ts_ns)
        {
            let gap = ms(ok.ts_ns, b.ts_ns) / 1000.0;
            if (28.0..=40.0).contains(&gap) {
                flag(
                    &mut flags,
                    "fail",
                    format!(
                        "BYE {gap:.1} s after the 200 OK with no ACK: the classic 32 s drop (64 x T1). The ACK is not reaching {}; check NAT, SIP ALG, and the Contact and Record-Route of the 200 OK",
                        ok.src.0
                    ),
                );
            }
        }
    }

    // Error responses.
    let mut errs: Vec<(u16, u32, String)> = Vec::new();
    for r in &recs {
        let Some(c) = r.msg.code().filter(|c| *c >= 300) else {
            continue;
        };
        let num = r.msg.cseq().map(|c| c.0).unwrap_or(0);
        if errs.iter().any(|e| e.0 == c && e.1 == num) {
            continue;
        }
        let label = r.msg.label();
        errs.push((c, num, label.clone()));
        let mut why = String::new();
        if let Some(rs) = r.msg.header("Reason") {
            why = format!(", Reason: {}", rs.chars().take(120).collect::<String>());
        } else if let Some(w) = r.msg.header("Warning") {
            why = format!(", Warning: {}", w.chars().take(120).collect::<String>());
        }
        let from = r.src.0;
        match c {
            401 | 407 => flag(
                &mut flags,
                "info",
                format!("{label} from {from}: authentication challenge{why}"),
            ),
            487 if cancel => {}
            488 | 415 | 606 => flag(
                &mut flags,
                "fail",
                format!(
                    "{label} from {from}: codec or SDP not accepted; compare the offer and answer{why}"
                ),
            ),
            _ if Some(c) == code && kind == "call" => {
                flag(&mut flags, "fail", format!("{label} from {from}{why}"))
            }
            _ => flag(&mut flags, "warn", format!("{label} from {from}{why}")),
        }
    }

    // NAT hints: private Via or Contact from a public source.
    for r in &recs {
        if is_private(&r.src.0) {
            continue;
        }
        let mut check = |what: &str, host: Option<String>| {
            if let Some(ip) = host.and_then(|h| h.parse::<IpAddr>().ok())
                && is_private(&ip)
            {
                flag(
                    &mut flags,
                    "warn",
                    format!(
                        "{what} {ip} is private but the packet came from public {}: likely NAT without rport or STUN, or a SIP ALG",
                        r.src.0
                    ),
                );
            }
        };
        if r.msg.is_request() {
            check("Via sent-by", r.msg.via_host());
        }
        check("Contact", r.msg.contact_host());
    }

    // SDP connection address vs packet source.
    for r in &recs {
        let Some(s) = &r.sdp else { continue };
        for m in s.media.iter().filter(|m| m.port != 0) {
            let Some(ip) = m.addr.as_deref().and_then(|a| a.parse::<IpAddr>().ok()) else {
                continue;
            };
            if ip.is_unspecified() || ip == r.src.0 {
                continue;
            }
            if is_private(&ip) && !is_private(&r.src.0) {
                flag(
                    &mut flags,
                    "warn",
                    format!(
                        "SDP c= {ip} is private but the {} came from public {}: media will be sent to an unreachable address (one-way or no audio)",
                        r.msg.label(),
                        r.src.0
                    ),
                );
            } else {
                flag(
                    &mut flags,
                    "info",
                    format!(
                        "SDP c= {ip} differs from the signaling source {} (media handled elsewhere, or NAT)",
                        r.src.0
                    ),
                );
            }
        }
    }

    // Offer/answer pairs per INVITE or UPDATE transaction.
    let mut pairs: Vec<SdpPair> = Vec::new();
    let mut media: Vec<(IpAddr, u16, &'static str, u32, String)> = Vec::new();
    let mut done: HashSet<(u32, String)> = HashSet::new();
    for (i, r) in recs.iter().enumerate() {
        let Some(m) = r.msg.method().filter(|m| *m == "INVITE" || *m == "UPDATE") else {
            continue;
        };
        let Some((num, _)) = r.msg.cseq() else {
            continue;
        };
        if !done.insert((num, m.to_string())) || pairs.len() >= 20 {
            continue;
        }
        let resp_sdp = recs.iter().enumerate().skip(i).find(|(_, x)| {
            x.msg.code().is_some_and(|c| c < 300)
                && x.sdp.is_some()
                && x.msg.cseq().is_some_and(|(n, mm)| n == num && mm == m)
        });
        let (offer_i, answer_i) = if r.sdp.is_some() {
            (Some(i), resp_sdp.map(|x| x.0))
        } else {
            // Late offer: SDP in the 200 OK, answer in the ACK.
            let ack = recs.iter().enumerate().skip(i).find(|(_, x)| {
                x.msg.method() == Some("ACK")
                    && x.sdp.is_some()
                    && x.msg.cseq().is_some_and(|c| c.0 == num)
            });
            (resp_sdp.map(|x| x.0), ack.map(|x| x.0))
        };
        let Some(oi) = offer_i else { continue };
        let offer = recs[oi].sdp.clone().unwrap_or_default();
        let answer = answer_i.and_then(|a| recs[a].sdp.clone());
        let mismatches = answer
            .as_ref()
            .map(|a| sdp::compare(&offer, a))
            .unwrap_or_default();
        for mm in mismatches.iter().filter(|x| x.severity == "fail") {
            flag(&mut flags, "fail", format!("SDP: {}", mm.text));
        }
        for (idx, s) in [(Some(oi), Some(&offer)), (answer_i, answer.as_ref())] {
            let (Some(idx), Some(s)) = (idx, s) else {
                continue;
            };
            let who = if caller.is_some_and(|c| c.0 == recs[idx].src.0) {
                "caller"
            } else {
                "callee"
            };
            for md in s.media.iter().filter(|x| x.kind == "audio" && x.port != 0) {
                if let Some(ip) = md.addr.as_deref().and_then(|a| a.parse::<IpAddr>().ok()) {
                    let codec = md
                        .voice_codecs()
                        .next()
                        .map(|c| c.name.clone())
                        .unwrap_or_default();
                    media.push((ip, md.port, who, md.ptime.unwrap_or(20), codec));
                }
            }
        }
        pairs.push(SdpPair {
            label: format!("{m} (CSeq {num})"),
            offer_msg: oi,
            offer_from: ep(&recs[oi].src),
            offer,
            answer_msg: answer_i,
            answer_from: answer_i.map(|a| ep(&recs[a].src)),
            answer,
            mismatches,
        });
    }

    let fails = flags.iter().filter(|f| f.severity == "fail").count();
    let warns = flags.iter().filter(|f| f.severity == "warn").count();
    let summary = CallSummary {
        index,
        call_id: acc.call_id.clone(),
        kind,
        from,
        to,
        start_ns,
        end_ns,
        duration_ms,
        status,
        status_text,
        code,
        messages: recs.len(),
        retransmissions: retrans,
        fails,
        warns,
        streams: 0,
        min_mos: None,
    };
    Built {
        detail: CallDetail {
            summary,
            endpoints: cols.iter().map(ep).collect(),
            caller: caller.map(|c| ep(&c)),
            callee: callee.map(|c| ep(&c)),
            messages,
            sdp: pairs,
            streams: Vec::new(),
            flags,
            ring_ms,
            answer_ms,
            ended_by,
            dropped_messages: acc.dropped,
        },
        media,
        order,
    }
}

#[allow(clippy::too_many_arguments)]
fn stream_out(
    id: usize,
    key: &(Endpoint, Endpoint, u32),
    t: &Tracker,
    codec: String,
    ptime: u32,
    matched_by: &str,
    direction: &str,
    rtcp: Option<&RtcpAcc>,
) -> StreamOut {
    let clock = t.clock.unwrap_or(8000);
    let mos = rtp::emodel(&codec, t.loss_pct(), t.mean_jitter_ms(), f64::from(ptime));
    let to_ms = |u: u32| f64::from(u) * 1000.0 / f64::from(clock);
    StreamOut {
        id,
        src: ep(&key.0),
        dst: ep(&key.1),
        ssrc: format!("0x{:08x}", key.2),
        pt: t.pt,
        g711: t.pt == 0 || t.pt == 8,
        codec,
        clock,
        packets: t.packets,
        expected: t.expected(),
        lost: t.lost(),
        loss_pct: t.loss_pct(),
        out_of_order: t.out_of_order,
        duplicates: t.duplicates,
        max_jitter_ms: t.max_jitter_ms(),
        mean_jitter_ms: t.mean_jitter_ms(),
        max_delta_ms: t.max_delta_ms(),
        first_ns: t.first_ns,
        last_ns: t.last_ns,
        first_packet: t.first_packet,
        matched_by: matched_by.into(),
        direction: direction.into(),
        other_pt: t.other_pt.clone(),
        mos,
        rtcp: rtcp.and_then(|r| {
            let last = r.last?;
            Some(RtcpOut {
                reports: r.reports,
                fraction_lost_pct: f64::from(last.fraction_lost) * 100.0 / 256.0,
                max_fraction_lost_pct: f64::from(r.max_fraction) * 100.0 / 256.0,
                cumulative_lost: i64::from(last.cumulative_lost),
                jitter_ms: to_ms(last.jitter),
                max_jitter_ms: to_ms(r.max_jitter),
                reporter: r.reporter.map(|e| ep(&e)).unwrap_or_default(),
            })
        }),
    }
}

/// Analyze a capture. `progress(bytes_read)` returns false to stop.
pub fn analyze<R: Read + Send>(
    input: R,
    progress: impl FnMut(u64) -> bool,
) -> Result<Analysis, String> {
    let mut c = Collector::new();
    let mut n = 0u64;
    let info = packets::each_packet(
        input,
        |p| {
            n += 1;
            c.packet(n, p.ts_ns, p.link, p.data);
            true
        },
        progress,
    )?;
    let mut warnings = info.warnings;
    let mut totals = std::mem::take(&mut c.totals);
    totals.tls_flows = c.tls.len();
    if totals.calls_capped {
        warnings.push(format!(
            "More than {MAX_CALLS} Call-IDs; later calls are not listed."
        ));
    }
    if c.streams_capped {
        warnings.push(format!(
            "More than {MAX_STREAMS} RTP streams; later streams are not tracked."
        ));
    }
    if c.records_capped {
        warnings
            .push("SIP over the 128 MB analysis limit; later messages are not included.".into());
    }
    if c.text_budget == 0 || c.calls.iter().any(|x| x.texts.iter().any(Option::is_none)) {
        warnings.push("SIP text over 128 MB; some messages show without their full text.".into());
    }

    let mut built: Vec<Built> = c
        .calls
        .iter()
        .enumerate()
        .map(|(i, a)| build_call(i, a))
        .collect();
    let texts: Vec<Vec<Option<String>>> = c
        .calls
        .iter_mut()
        .zip(&built)
        .map(|(a, b)| b.order.iter().map(|&i| a.texts[i].take()).collect())
        .collect();

    // Tie streams to calls.
    let mut keys: Vec<(&(Endpoint, Endpoint, u32), &mut Tracker)> = c.streams.iter_mut().collect();
    keys.sort_by_key(|(_, t)| t.first_packet);
    let mut stream_keys = Vec::new();
    let mut unmatched = Vec::new();
    let mut plausible = 0usize;
    for (key, t) in keys {
        t.settle();
        if !t.plausible(MIN_SDP_PACKETS) {
            continue;
        }
        let in_time = |b: &Built| {
            let s = &b.detail.summary;
            t.first_ns >= s.start_ns - 1_000_000_000 && t.first_ns <= s.end_ns + 30_000_000_000
        };
        // Best call: the SDP address exactly (destination, or source for
        // symmetric RTP), else the port only; time overlap counts most, ties
        // go to the latest call.
        let mut best: Option<(usize, u8, &'static str, usize)> = None;
        for (ci, b) in built.iter().enumerate() {
            for (mi, m) in b.media.iter().enumerate() {
                let (ip, port, to_caller) = (m.0, m.1, m.2 == "caller");
                let (base, toward_caller) = if key.1 == (ip, port) {
                    (3, to_caller)
                } else if key.0 == (ip, port) {
                    (2, !to_caller)
                } else if key.1.1 == port {
                    (1, to_caller)
                } else if key.0.1 == port {
                    (1, !to_caller)
                } else {
                    continue;
                };
                let timely = in_time(b);
                if base == 1 && !(timely && t.plausible(MIN_PORT_PACKETS)) {
                    continue;
                }
                let score = base + if timely { 4 } else { 0 };
                let dir = if toward_caller {
                    "to caller"
                } else {
                    "to callee"
                };
                if best.is_none_or(|x| score >= x.1) {
                    best = Some((ci, score, dir, mi));
                }
            }
        }
        let id = stream_keys.len();
        let rtcp = c.rtcp.get(&key.2);
        match best {
            Some((ci, s, dir, mi)) => {
                plausible += 1;
                stream_keys.push((key.0, key.1, key.2, t.pt));
                let m = &built[ci].media[mi];
                let codec = codec_name(t.pt, &c.media, key).unwrap_or_else(|| m.4.clone());
                let by = if s % 4 >= 2 { "sdp" } else { "port" };
                let so = stream_out(id, key, t, codec, m.3, by, dir, rtcp);
                built[ci].detail.streams.push(so);
            }
            None if t.plausible(MIN_PORT_PACKETS) => {
                plausible += 1;
                stream_keys.push((key.0, key.1, key.2, t.pt));
                if unmatched.len() < MAX_UNMATCHED {
                    let codec =
                        codec_name(t.pt, &c.media, key).unwrap_or_else(|| format!("PT {}", t.pt));
                    unmatched.push(stream_out(id, key, t, codec, 20, "", "", rtcp));
                }
            }
            None => {}
        }
    }
    totals.rtp_streams = plausible;

    // Media checks per call.
    for b in &mut built {
        let d = &mut b.detail;
        d.summary.streams = d.streams.len();
        d.summary.min_mos = d.streams.iter().map(|s| s.mos.mos).min_by(f64::total_cmp);
        for s in &d.streams {
            if s.loss_pct >= 5.0 {
                flag(
                    &mut d.flags,
                    "warn",
                    format!("RTP {} > {}: {:.1}% loss", s.src, s.dst, s.loss_pct),
                );
            }
            if s.max_jitter_ms >= 30.0 {
                flag(
                    &mut d.flags,
                    "warn",
                    format!(
                        "RTP {} > {}: jitter up to {:.1} ms",
                        s.src, s.dst, s.max_jitter_ms
                    ),
                );
            }
            if s.max_delta_ms >= 200.0 {
                flag(
                    &mut d.flags,
                    "info",
                    format!(
                        "RTP {} > {}: a {:.0} ms gap between packets (silence suppression, hold, or loss)",
                        s.src, s.dst, s.max_delta_ms
                    ),
                );
            }
        }
        let answered = d.summary.status == "answered";
        let has_media = !b.media.is_empty();
        if answered && has_media {
            let sum = |dir: &str| {
                d.streams
                    .iter()
                    .filter(|s| s.direction == dir)
                    .map(|s| s.packets)
                    .sum::<u64>()
            };
            let (to_caller, to_callee) = (sum("to caller"), sum("to callee"));
            let long = d.summary.duration_ms.unwrap_or(0.0) >= 2000.0;
            match (to_caller, to_callee) {
                (0, 0) if long => flag(&mut d.flags, "info", "No RTP for this call in the capture: the capture point may not see the media path".into()),
                (0, x) if x > 0 => flag(&mut d.flags, "fail", "One-way audio: RTP only toward the callee, none toward the caller".into()),
                (x, 0) if x > 0 => flag(&mut d.flags, "fail", "One-way audio: RTP only toward the caller, none toward the callee".into()),
                (a, z) if a.max(z) >= 50 && a.min(z) * 5 < a.max(z) => flag(&mut d.flags, "warn", format!(
                    "One direction has far fewer RTP packets (toward caller {a}, toward callee {z})"
                )),
                _ => {}
            }
        }
        d.summary.fails = d.flags.iter().filter(|f| f.severity == "fail").count();
        d.summary.warns = d.flags.iter().filter(|f| f.severity == "warn").count();
        let rank = |f: &Flag| match f.severity.as_str() {
            "fail" => 0,
            "warn" => 1,
            _ => 2,
        };
        d.flags.sort_by_key(rank);
    }

    Ok(Analysis {
        format: info.format,
        totals,
        calls: built.into_iter().map(|b| b.detail).collect(),
        texts,
        unmatched,
        stream_keys,
        warnings,
        cancelled: info.cancelled,
    })
}

/// Codec name for a stream from any SDP that announced its address, else
/// the static payload type name.
fn codec_name(
    pt: u8,
    media: &HashMap<Endpoint, Vec<(u8, u32, String)>>,
    key: &(Endpoint, Endpoint, u32),
) -> Option<String> {
    media
        .get(&key.1)
        .or_else(|| media.get(&key.0))
        .and_then(|v| v.iter().find(|x| x.0 == pt).map(|x| x.2.clone()))
        .or_else(|| sdp::static_pt(pt).map(|x| x.0.to_string()))
}

/// G.711 audio of one stream as WAV, read back from the capture.
pub fn stream_wav<R: Read + Send>(
    input: R,
    key: (Endpoint, Endpoint, u32, u8),
    progress: impl FnMut(u64) -> bool,
) -> Result<Vec<u8>, String> {
    use crate::tools::pcap_inspector::extract;
    if key.3 != 0 && key.3 != 8 {
        return Err("only G.711 (PCMU or PCMA) streams can be saved as audio".into());
    }
    /// Payload bytes kept (4 hours of G.711).
    const MAX_AUDIO: usize = 8000 * 3600 * 4;
    let mut pk: Vec<(u64, u32, Vec<u8>)> = Vec::new();
    let mut kept = 0usize;
    let mut last: Option<i64> = None;
    let mut cycles = 0u64;
    packets::each_packet(
        input,
        |p| {
            let Ok(pkt) = decode::slice(p.link, p.data) else {
                return true;
            };
            let (src, dst) = match &pkt.net {
                Some(LaxNetSlice::Ipv4(v4)) => (
                    IpAddr::V4(v4.header().source_addr()),
                    IpAddr::V4(v4.header().destination_addr()),
                ),
                Some(LaxNetSlice::Ipv6(v6)) => (
                    IpAddr::V6(v6.header().source_addr()),
                    IpAddr::V6(v6.header().destination_addr()),
                ),
                _ => return true,
            };
            let Some(TransportSlice::Udp(u)) = &pkt.transport else {
                return true;
            };
            if (src, u.source_port()) != key.0 || (dst, u.destination_port()) != key.1 {
                return true;
            }
            let pl = u.payload();
            let Some(h) = rtp::parse_rtp(pl) else {
                return true;
            };
            if h.ssrc != key.2 || h.pt != key.3 || kept >= MAX_AUDIO {
                return true;
            }
            let seq = i64::from(h.seq);
            if let Some(l) = last
                && seq < 0x1000
                && l > 0xf000
            {
                cycles += 1;
            }
            last = Some(seq);
            let data = pl[h.start..h.end].to_vec();
            kept += data.len();
            pk.push(((cycles << 16) | u64::from(h.seq), h.ts, data));
            true
        },
        progress,
    )?;
    if pk.is_empty() {
        return Err("no packets of this stream were found in the capture".into());
    }
    pk.sort_by_key(|p| p.0);
    pk.dedup_by_key(|p| p.0);
    let refs: Vec<&(u64, u32, Vec<u8>)> = pk.iter().collect();
    Ok(extract::wav(&extract::g711_pcm(key.3, &refs), 8000))
}

#[cfg(test)]
mod tests;
