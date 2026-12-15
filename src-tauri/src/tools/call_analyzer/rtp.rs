//! RTP and RTCP header parsing, per-stream health (loss, order, duplicates,
//! RFC 3550 interarrival jitter, largest gap) kept in constant memory per
//! stream, and a simplified ITU-T G.107 E-model for an estimated MOS.

use serde::Serialize;

/// Sequence numbers remembered for duplicate detection.
const WINDOW: u64 = 4096;
/// Packets held while the clock rate of a dynamic payload type is guessed.
const MAX_PENDING: usize = 64;
/// Other payload types (DTMF events, comfort noise) counted per stream.
const MAX_OTHER_PT: usize = 8;

/// Fixed RTP header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpHeader {
    pub pt: u8,
    pub marker: bool,
    pub seq: u16,
    pub ts: u32,
    pub ssrc: u32,
    /// Offset of the payload in the datagram.
    pub start: usize,
    /// End of the payload (before padding).
    pub end: usize,
}

/// Parse an RTP header (version 2). RTCP packet types (200 to 204 in the
/// second byte) are rejected.
pub fn parse_rtp(p: &[u8]) -> Option<RtpHeader> {
    if p.len() < 12 || p[0] >> 6 != 2 || is_rtcp(p) {
        return None;
    }
    let pt = p[1] & 0x7f;
    let cc = usize::from(p[0] & 0x0f);
    let mut start = 12 + 4 * cc;
    if p[0] & 0x10 != 0 {
        let len = usize::from(u16::from_be_bytes([*p.get(start + 2)?, *p.get(start + 3)?]));
        start += 4 + len * 4;
    }
    let mut end = p.len();
    if p[0] & 0x20 != 0 {
        let pad = usize::from(*p.last()?);
        if pad == 0 {
            return None;
        }
        end = end.checked_sub(pad)?;
    }
    if start > end {
        return None;
    }
    Some(RtpHeader {
        pt,
        marker: p[1] & 0x80 != 0,
        seq: u16::from_be_bytes([p[2], p[3]]),
        ts: u32::from_be_bytes([p[4], p[5], p[6], p[7]]),
        ssrc: u32::from_be_bytes([p[8], p[9], p[10], p[11]]),
        start,
        end,
    })
}

/// True for an RTCP packet (version 2, SR/RR/SDES/BYE/APP).
pub fn is_rtcp(p: &[u8]) -> bool {
    p.len() >= 8 && p[0] >> 6 == 2 && (200..=204).contains(&p[1])
}

/// One reception report block from an SR or RR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportBlock {
    /// Stream the report is about.
    pub ssrc: u32,
    pub fraction_lost: u8,
    pub cumulative_lost: i32,
    /// Interarrival jitter in timestamp units.
    pub jitter: u32,
}

/// Report blocks from a (compound) RTCP packet, with the reporter's SSRC.
pub fn parse_rtcp(p: &[u8]) -> Vec<(u32, ReportBlock)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    for _ in 0..16 {
        let Some(h) = p.get(i..i + 8) else { break };
        if h[0] >> 6 != 2 {
            break;
        }
        let count = usize::from(h[0] & 0x1f);
        let kind = h[1];
        let len = (usize::from(u16::from_be_bytes([h[2], h[3]])) + 1) * 4;
        let Some(pkt) = p.get(i..i + len) else { break };
        let reporter = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        let first = match kind {
            200 => Some(28),
            201 => Some(8),
            _ => None,
        };
        if let Some(mut at) = first {
            for _ in 0..count {
                let Some(b) = pkt.get(at..at + 24) else { break };
                let cum = i32::from_be_bytes([0, b[5], b[6], b[7]]);
                // 24-bit signed.
                let cum = if cum & 0x80_0000 != 0 {
                    cum - 0x100_0000
                } else {
                    cum
                };
                out.push((
                    reporter,
                    ReportBlock {
                        ssrc: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
                        fraction_lost: b[4],
                        cumulative_lost: cum,
                        jitter: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
                    },
                ));
                at += 24;
            }
        }
        i += len;
    }
    out
}

/// Running health of one RTP stream.
#[derive(Debug, Clone)]
pub struct Tracker {
    /// Payload type of the first packet; other types are counted apart.
    pub pt: u8,
    pub clock: Option<u32>,
    pub packets: u64,
    pub bytes: u64,
    pub first_ns: i64,
    pub last_ns: i64,
    pub first_packet: u64,
    base: i64,
    max: i64,
    seen: Vec<u64>,
    pub duplicates: u64,
    pub out_of_order: u64,
    pub other_pt: Vec<(u8, u64)>,
    first_ts: u32,
    last_transit: Option<f64>,
    /// RFC 3550 jitter estimate, timestamp units.
    jitter: f64,
    max_jitter: f64,
    sum_jitter: f64,
    jitter_n: u64,
    last_arrival: Option<i64>,
    max_delta_ns: i64,
    pending: Vec<(i64, u32)>,
}

impl Tracker {
    pub fn new(pt: u8, clock: Option<u32>, first_packet: u64) -> Self {
        Tracker {
            pt,
            clock,
            packets: 0,
            bytes: 0,
            first_ns: 0,
            last_ns: 0,
            first_packet,
            base: 0,
            max: 0,
            seen: vec![0; (WINDOW / 64) as usize],
            duplicates: 0,
            out_of_order: 0,
            other_pt: Vec::new(),
            first_ts: 0,
            last_transit: None,
            jitter: 0.0,
            max_jitter: 0.0,
            sum_jitter: 0.0,
            jitter_n: 0,
            last_arrival: None,
            max_delta_ns: 0,
            pending: Vec::new(),
        }
    }

    fn bit(&mut self, ext: i64) -> (usize, u64) {
        let i = ext.rem_euclid(WINDOW as i64) as usize;
        (i / 64, 1u64 << (i % 64))
    }

    /// Add one packet seen at `arrival_ns`.
    pub fn add(&mut self, h: &RtpHeader, payload_len: usize, arrival_ns: i64) {
        if self.packets == 0 {
            self.first_ns = arrival_ns;
            self.base = i64::from(h.seq);
            self.max = i64::from(h.seq);
            self.first_ts = h.ts;
            let (w, b) = self.bit(self.max);
            self.seen[w] |= b;
        } else {
            let delta = i64::from(h.seq.wrapping_sub(self.max as u16) as i16);
            let ext = self.max + delta;
            if ext > self.max {
                if ext - self.max >= WINDOW as i64 {
                    self.seen.iter_mut().for_each(|x| *x = 0);
                } else {
                    for s in self.max + 1..ext {
                        let (w, b) = self.bit(s);
                        self.seen[w] &= !b;
                    }
                }
                self.max = ext;
                let (w, b) = self.bit(ext);
                self.seen[w] |= b;
            } else {
                let (w, b) = self.bit(ext);
                if self.max - ext < WINDOW as i64 && self.seen[w] & b != 0 {
                    self.duplicates += 1;
                } else {
                    self.out_of_order += 1;
                    self.seen[w] |= b;
                    self.base = self.base.min(ext);
                }
            }
        }
        self.packets += 1;
        self.bytes += payload_len as u64;
        self.last_ns = self.last_ns.max(arrival_ns);
        if let Some(prev) = self.last_arrival {
            self.max_delta_ns = self.max_delta_ns.max(arrival_ns - prev);
        }
        self.last_arrival = Some(arrival_ns);
        if h.pt != self.pt {
            if let Some(x) = self.other_pt.iter_mut().find(|x| x.0 == h.pt) {
                x.1 += 1;
            } else if self.other_pt.len() < MAX_OTHER_PT {
                self.other_pt.push((h.pt, 1));
            }
            return;
        }
        match self.clock {
            Some(_) => self.jitter_step(arrival_ns, h.ts),
            None => {
                self.pending.push((arrival_ns, h.ts));
                if let Some(rate) = guess_clock(&self.pending) {
                    self.clock = Some(rate);
                    for (a, t) in std::mem::take(&mut self.pending) {
                        self.jitter_step(a, t);
                    }
                } else if self.pending.len() >= MAX_PENDING {
                    self.clock = Some(8000);
                    for (a, t) in std::mem::take(&mut self.pending) {
                        self.jitter_step(a, t);
                    }
                }
            }
        }
    }

    fn jitter_step(&mut self, arrival_ns: i64, ts: u32) {
        let rate = f64::from(self.clock.unwrap_or(8000));
        let arrival = (arrival_ns - self.first_ns) as f64 * rate / 1e9;
        let rtp = f64::from(ts.wrapping_sub(self.first_ts) as i32);
        let transit = arrival - rtp;
        if let Some(last) = self.last_transit {
            let d = (transit - last).abs();
            self.jitter += (d - self.jitter) / 16.0;
            self.max_jitter = self.max_jitter.max(self.jitter);
            self.sum_jitter += self.jitter;
            self.jitter_n += 1;
        }
        self.last_transit = Some(transit);
    }

    /// Finish a stream whose clock rate was never settled.
    pub fn settle(&mut self) {
        if self.clock.is_none() {
            self.clock = Some(8000);
            for (a, t) in std::mem::take(&mut self.pending) {
                self.jitter_step(a, t);
            }
        }
    }

    /// Packets the sequence numbers say should have arrived.
    pub fn expected(&self) -> u64 {
        if self.packets == 0 {
            0
        } else {
            (self.max - self.base + 1) as u64
        }
    }

    pub fn lost(&self) -> i64 {
        self.expected() as i64 - (self.packets - self.duplicates) as i64
    }

    /// Lost share in percent (never negative).
    pub fn loss_pct(&self) -> f64 {
        let e = self.expected();
        if e == 0 {
            0.0
        } else {
            (self.lost().max(0) as f64) * 100.0 / e as f64
        }
    }

    fn to_ms(&self, units: f64) -> f64 {
        units * 1000.0 / f64::from(self.clock.unwrap_or(8000))
    }

    #[cfg(test)]
    pub fn jitter_ms(&self) -> f64 {
        self.to_ms(self.jitter)
    }

    pub fn max_jitter_ms(&self) -> f64 {
        self.to_ms(self.max_jitter)
    }

    pub fn mean_jitter_ms(&self) -> f64 {
        if self.jitter_n == 0 {
            0.0
        } else {
            self.to_ms(self.sum_jitter / self.jitter_n as f64)
        }
    }

    pub fn max_delta_ms(&self) -> f64 {
        self.max_delta_ns as f64 / 1e6
    }

    /// Mostly increasing sequence numbers: a real stream, not noise.
    pub fn plausible(&self, min_packets: u64) -> bool {
        self.packets >= min_packets && (self.packets - self.duplicates) * 2 >= self.expected()
    }
}

/// Guess a clock rate from timestamp advance over arrival time, once there
/// is at least 100 ms of packets.
fn guess_clock(p: &[(i64, u32)]) -> Option<u32> {
    let (a0, t0) = *p.first()?;
    let (a1, t1) = *p.last()?;
    let dt = (a1 - a0) as f64 / 1e9;
    if p.len() < 8 || dt < 0.1 {
        return None;
    }
    let rate = f64::from(t1.wrapping_sub(t0)) / dt;
    [8000u32, 16000, 24000, 32000, 44100, 48000, 90000]
        .into_iter()
        .min_by(|a, b| {
            (f64::from(*a) - rate)
                .abs()
                .total_cmp(&(f64::from(*b) - rate).abs())
        })
}

/// E-model inputs and result.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Mos {
    pub r: f64,
    pub mos: f64,
    /// Equipment impairment and packet-loss robustness used.
    pub ie: f64,
    pub bpl: f64,
    /// One-way delay proxy used for Id, ms.
    pub delay_ms: f64,
    /// Codec defaults were not known and G.711 values were used.
    pub assumed: bool,
}

/// (Ie, Bpl, codec delay in ms) from ITU-T G.113 Appendix I where listed.
fn codec_values(name: &str) -> Option<(f64, f64, f64)> {
    let n = name.to_ascii_uppercase();
    Some(match n.as_str() {
        // G.711 with packet loss concealment.
        "PCMU" | "PCMA" | "G711" => (0.0, 25.1, 0.0),
        // Wideband G.722 rated on the narrowband scale like G.711.
        "G722" => (0.0, 25.1, 1.5),
        "G729" | "G729A" | "G729AB" => (11.0, 19.0, 15.0),
        // Opus has no G.113 entry; mid-rate values.
        "OPUS" => (0.0, 20.0, 26.5),
        "ILBC" => (11.0, 32.0, 25.0),
        "GSM" => (20.0, 10.0, 20.0),
        _ => return None,
    })
}

/// Estimated MOS from a simplified E-model (G.107): default R0 and Is
/// (93.2), Id from a delay proxy (packetization plus codec delay plus a
/// jitter buffer of twice the mean jitter), Ie-eff from loss with random
/// (not bursty) loss assumed.
pub fn emodel(codec: &str, loss_pct: f64, jitter_ms: f64, ptime_ms: f64) -> Mos {
    let (ie, bpl, codec_ms, assumed) = match codec_values(codec) {
        Some((a, b, c)) => (a, b, c, false),
        None => (0.0, 25.1, 0.0, true),
    };
    let d = ptime_ms.max(0.0) + codec_ms + 2.0 * jitter_ms.max(0.0);
    let id = 0.024 * d + if d > 177.3 { 0.11 * (d - 177.3) } else { 0.0 };
    let ppl = loss_pct.clamp(0.0, 100.0);
    let ie_eff = ie + (95.0 - ie) * ppl / (ppl + bpl);
    let r = (93.2 - id - ie_eff).clamp(0.0, 100.0);
    Mos {
        r,
        mos: r_to_mos(r),
        ie,
        bpl,
        delay_ms: d,
        assumed,
    }
}

/// G.107 R-factor to MOS-CQE.
pub fn r_to_mos(r: f64) -> f64 {
    if r <= 0.0 {
        1.0
    } else if r >= 100.0 {
        4.5
    } else {
        1.0 + 0.035 * r + r * (r - 60.0) * (100.0 - r) * 7e-6
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn rtp(pt: u8, seq: u16, ts: u32, ssrc: u32, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x80, pt];
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&ts.to_be_bytes());
        p.extend_from_slice(&ssrc.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    fn feed(t: &mut Tracker, seq: u16, ts: u32, at_ms: f64) {
        let p = rtp(t.pt, seq, ts, 1, &[0; 160]);
        let h = parse_rtp(&p).unwrap();
        t.add(&h, 160, (at_ms * 1e6) as i64);
    }

    #[test]
    fn header_and_rtcp() {
        let p = rtp(0, 7, 160, 0xdead_beef, &[1, 2, 3]);
        let h = parse_rtp(&p).unwrap();
        assert_eq!((h.pt, h.seq, h.ts, h.ssrc), (0, 7, 160, 0xdead_beef));
        assert_eq!(&p[h.start..h.end], &[1, 2, 3]);
        assert!(parse_rtp(&p[..11]).is_none());
        assert!(parse_rtp(&[0x40; 20]).is_none());
        // Padding longer than the packet.
        let mut bad = rtp(0, 1, 1, 1, &[0, 0, 200]);
        bad[0] |= 0x20;
        assert!(parse_rtp(&bad).is_none());
        // Extension header running past the end.
        let mut ext = rtp(0, 1, 1, 1, &[0, 0, 0, 9]);
        ext[0] |= 0x10;
        assert!(parse_rtp(&ext).is_none());

        // RR with one block: 5% (13/256) lost, 42 cumulative, jitter 80.
        let mut rr = vec![0x81, 201, 0, 7];
        rr.extend_from_slice(&0x1111u32.to_be_bytes());
        rr.extend_from_slice(&0x2222u32.to_be_bytes());
        rr.extend_from_slice(&[13, 0, 0, 42]);
        rr.extend_from_slice(&100u32.to_be_bytes());
        rr.extend_from_slice(&80u32.to_be_bytes());
        rr.extend_from_slice(&[0; 8]);
        assert!(is_rtcp(&rr));
        assert!(parse_rtp(&rr).is_none());
        let b = parse_rtcp(&rr);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].0, 0x1111);
        assert_eq!(
            b[0].1,
            ReportBlock {
                ssrc: 0x2222,
                fraction_lost: 13,
                cumulative_lost: 42,
                jitter: 80
            }
        );
        for n in 0..rr.len() {
            let _ = parse_rtcp(&rr[..n]);
        }
    }

    #[test]
    fn loss_order_duplicates() {
        let mut t = Tracker::new(0, Some(8000), 1);
        // 1..=10 with 4 lost, 7 duplicated, 9 and 8 swapped.
        for (seq, ms) in [
            (1, 0),
            (2, 20),
            (3, 40),
            (5, 80),
            (6, 100),
            (7, 120),
            (7, 121),
            (9, 160),
            (8, 140),
            (10, 180),
        ] {
            feed(&mut t, seq, u32::from(seq) * 160, f64::from(ms));
        }
        assert_eq!(t.packets, 10);
        assert_eq!(t.expected(), 10);
        assert_eq!(t.duplicates, 1);
        assert_eq!(t.out_of_order, 1);
        assert_eq!(t.lost(), 1);
        assert!((t.loss_pct() - 10.0).abs() < 1e-9);
        assert!((t.max_delta_ms() - 40.0).abs() < 1e-6);
    }

    #[test]
    fn sequence_wrap() {
        let mut t = Tracker::new(8, Some(8000), 1);
        for (i, seq) in [65534u16, 65535, 0, 1].into_iter().enumerate() {
            feed(&mut t, seq, i as u32 * 160, i as f64 * 20.0);
        }
        assert_eq!(t.expected(), 4);
        assert_eq!(t.lost(), 0);
        assert_eq!(t.out_of_order, 0);
    }

    #[test]
    fn jitter_matches_rfc3550_by_hand() {
        // 8 kHz, 20 ms packets (160 units). Arrivals 0, 20, 45, 60 ms are
        // 0, 160, 360, 480 units; timestamps 0, 160, 320, 480; transit 0,
        // 0, 40, 0. D: 0, 40, 40. J: 0, 2.5, 2.5 + (40 - 2.5) / 16 = 4.84375.
        let mut t = Tracker::new(0, Some(8000), 1);
        for (i, ms) in [0.0, 20.0, 45.0, 60.0].into_iter().enumerate() {
            feed(&mut t, i as u16, i as u32 * 160, ms);
        }
        assert!((t.jitter - 4.84375).abs() < 1e-9, "{}", t.jitter);
        assert!((t.jitter_ms() - 4.84375 / 8.0).abs() < 1e-9);
        assert!((t.max_jitter_ms() - 4.84375 / 8.0).abs() < 1e-9);
        // Mean of 0, 2.5 and 4.84375 units.
        assert!((t.mean_jitter_ms() - (7.34375 / 3.0) / 8.0).abs() < 1e-9);
        // Perfect pacing: zero jitter.
        let mut p = Tracker::new(0, Some(8000), 1);
        for i in 0..50 {
            feed(&mut p, i, u32::from(i) * 160, f64::from(i) * 20.0);
        }
        assert!(p.jitter_ms().abs() < 1e-9);
    }

    #[test]
    fn dynamic_clock_is_guessed() {
        let mut t = Tracker::new(111, None, 1);
        for i in 0..20u16 {
            feed(&mut t, i, u32::from(i) * 960, f64::from(i) * 20.0);
        }
        assert_eq!(t.clock, Some(48000));
        assert!(t.jitter_ms().abs() < 1e-6);
        // Other payload types are counted, not used for jitter.
        let p = rtp(101, 20, 1, 1, &[0; 4]);
        t.add(&parse_rtp(&p).unwrap(), 4, 400_000_000);
        assert_eq!(t.other_pt, vec![(101, 1)]);
    }

    #[test]
    fn emodel_sanity() {
        let clean = emodel("PCMU", 0.0, 0.0, 20.0);
        assert!((clean.r - 92.72).abs() < 0.01, "{}", clean.r);
        assert!((clean.mos - 4.40).abs() < 0.01, "{}", clean.mos);
        let g729 = emodel("G729", 0.0, 0.0, 20.0);
        assert!((g729.r - 81.36).abs() < 0.01);
        assert!((g729.mos - 4.07).abs() < 0.01, "{}", g729.mos);
        // 5% random loss on G.711: Ie-eff = 95 * 5 / 30.1 = 15.78.
        let lossy = emodel("PCMA", 5.0, 0.0, 20.0);
        assert!((lossy.r - (92.72 - 95.0 * 5.0 / 30.1)).abs() < 0.01);
        assert!(lossy.mos < clean.mos);
        // Heavy jitter pushes delay past 177.3 ms.
        let late = emodel("PCMU", 0.0, 100.0, 20.0);
        assert!(late.delay_ms > 177.3 && late.mos < clean.mos);
        assert_eq!(emodel("PCMU", 100.0, 500.0, 20.0).mos, 1.0);
        assert!(emodel("AMR", 0.0, 0.0, 20.0).assumed);
        assert_eq!(r_to_mos(100.0), 4.5);
    }
}
