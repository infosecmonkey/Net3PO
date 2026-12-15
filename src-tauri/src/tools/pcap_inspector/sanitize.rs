//! Write a cleaned copy of a capture for sharing: cut packets down to their
//! headers, and replace IP and MAC addresses with keyed fakes that keep
//! subnets and vendor prefixes (the Obfuscator's engine). Checksums are
//! adjusted for the new addresses. Frames whose contents cannot be cleaned
//! are cut to their link header, and link types that cannot be parsed are
//! dropped, so nothing passes through unexamined. Output is PCAPNG with
//! nanosecond timestamps.
//!
//! With `sip`, SIP payloads are kept and scrubbed (see `sanitize_sip`) and
//! RTP keeps its header with the audio zeroed unless `rtp_audio` is set.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use super::packets;
use super::sanitize_sip::{self, Fakes, ScrubError, Scrubbed};
use crate::report::fake::{self, FakeKey};

/// Most address pairs returned for the preview.
const MAX_MAPPING: usize = 2000;
/// Most numbers, names and hosts remembered for consistent SIP fakes; past
/// this, fakes are still keyed and consistent but not listed.
const MAX_SIP_NAMES: usize = 50_000;
/// Most media endpoints learned from SDP.
const MAX_MEDIA: usize = 4096;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
    /// Keep only link, IP and transport headers.
    pub strip_payload: bool,
    pub addresses: bool,
    pub macs: bool,
    /// Hex session key (from the Obfuscator, to match its fakes); empty for new.
    pub key: String,
    /// Keep SIP payloads, scrubbed, even when payloads are removed.
    pub sip: bool,
    /// With `sip`: keep RTP audio of streams announced in SDP.
    pub rtp_audio: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            strip_payload: true,
            addresses: true,
            macs: true,
            key: String::new(),
            sip: false,
            rtp_audio: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MapEntry {
    pub kind: String,
    pub original: String,
    pub fake: String,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub packets: u64,
    pub written: u64,
    /// Packets dropped because their link type cannot be parsed.
    pub dropped: u64,
    /// Packets whose payload was removed.
    pub stripped: u64,
    pub bytes_removed: u64,
    /// Non-IP frames (LLDP, CDP, STP and others) cut to their link header.
    pub other_cut: u64,
    pub addresses: usize,
    pub macs: usize,
    /// SIP messages kept and scrubbed.
    pub sip_messages: u64,
    /// SIP payloads stripped because they were not whole, parseable SIP.
    pub sip_unparsed: u64,
    /// TCP SIP payloads stripped because the rewrite could not keep their length.
    pub sip_tcp_length: u64,
    /// SIP bodies other than SDP removed.
    pub sip_bodies_removed: u64,
    /// Distinct phone numbers replaced.
    pub numbers: usize,
    /// Distinct SIP user, display and host names replaced.
    pub sip_names: usize,
    /// Auth headers, SDES keys, ICE passwords and SDP keys blanked.
    pub auth_blanked: u64,
    pub rtp_zeroed: u64,
    pub rtp_kept: u64,
    pub mapping: Vec<MapEntry>,
    pub key: String,
    pub format: String,
    pub warnings: Vec<String>,
    pub cancelled: bool,
}

// ------------------------------------------------------------- checksums

fn sum16(data: &[u8]) -> u32 {
    data.chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum()
}

fn fold(mut s: u32) -> u16 {
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// RFC 1624: adjust a checksum for `old` bytes replaced by `new` (even length).
fn csum_adjust(csum: u16, old: &[u8], new: &[u8]) -> u16 {
    let mut s = u32::from(!csum);
    for c in old.chunks(2) {
        s += u32::from(!u16::from_be_bytes([c[0], c[1]]));
    }
    s += sum16(new);
    !fold(s)
}

fn sum_words(data: &[u8], invert: bool) -> u64 {
    data.chunks(2)
        .map(|c| {
            let w = u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]);
            u64::from(if invert { !w } else { w })
        })
        .sum()
}

fn fold64(mut s: u64) -> u16 {
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// RFC 1624 for any length: `old` bytes replaced by `new`, starting at an
/// even offset of the checksummed data.
fn csum_replace(csum: u16, old: &[u8], new: &[u8]) -> u16 {
    !fold64(u64::from(!csum) + sum_words(old, true) + sum_words(new, false))
}

fn ipv4_header_checksum(b: &mut [u8], off: usize, ihl: usize) {
    b[off + 10] = 0;
    b[off + 11] = 0;
    let c = !fold(sum16(&b[off..off + ihl]));
    b[off + 10..off + 12].copy_from_slice(&c.to_be_bytes());
}

/// Apply an address change to the checksum at `at`, if it was captured.
/// `zero_means_none`: UDP over IPv4, where 0 means no checksum.
fn fix_l4(b: &mut [u8], at: usize, changes: &[(Vec<u8>, Vec<u8>)], zero_means_none: bool) {
    if at + 2 > b.len() {
        return;
    }
    let mut c = u16::from_be_bytes([b[at], b[at + 1]]);
    if zero_means_none && c == 0 {
        return;
    }
    for (old, new) in changes {
        c = csum_adjust(c, old, new);
    }
    if zero_means_none && c == 0 {
        c = 0xffff;
    }
    b[at..at + 2].copy_from_slice(&c.to_be_bytes());
}

// ------------------------------------------------------------- rewriting

struct Cleaner {
    opts: Options,
    key: FakeKey,
    /// Key material for SIP number and name fakes.
    secret: Vec<u8>,
    seen_ip: HashSet<Vec<u8>>,
    seen_mac: HashSet<[u8; 6]>,
    numbers: HashMap<String, String>,
    used_numbers: HashSet<String>,
    users: HashMap<String, String>,
    hosts: HashMap<String, String>,
    /// Media endpoints from SDP (original addresses).
    media: HashSet<(IpAddr, u16)>,
    /// Bytes the current packet grew (or shrank) by.
    delta: i64,
    report: Report,
}

/// Where a transport header sits, for the SIP and RTP rewrites.
struct Net {
    ip: usize,
    v6: bool,
    l4: usize,
    ip_end: usize,
    /// The whole datagram was captured and is not a fragment.
    complete: bool,
    /// Original (not rewritten) addresses.
    src: IpAddr,
    dst: IpAddr,
}

/// Recompute the UDP checksum over the whole datagram.
fn udp_checksum(b: &mut [u8], n: &Net, end: usize) {
    let l4 = n.l4;
    b[l4 + 6] = 0;
    b[l4 + 7] = 0;
    let mut s = if n.v6 {
        sum_words(&b[n.ip + 8..n.ip + 40], false)
    } else {
        sum_words(&b[n.ip + 12..n.ip + 20], false)
    };
    s += 17 + (end - l4) as u64;
    s += sum_words(&b[l4..end], false);
    let mut c = !fold64(s);
    if c == 0 {
        c = 0xffff;
    }
    b[l4 + 6..l4 + 8].copy_from_slice(&c.to_be_bytes());
}

fn ip_at(b: &[u8], at: usize, v6: bool) -> IpAddr {
    if v6 {
        let mut o = [0u8; 16];
        o.copy_from_slice(&b[at..at + 16]);
        IpAddr::V6(Ipv6Addr::from(o))
    } else {
        IpAddr::V4(Ipv4Addr::new(b[at], b[at + 1], b[at + 2], b[at + 3]))
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

impl Cleaner {
    fn record(&mut self, kind: &str, original: String, fake: String) {
        if self.report.mapping.len() < MAX_MAPPING {
            self.report.mapping.push(MapEntry {
                kind: kind.into(),
                original,
                fake,
            });
        }
    }

    /// Replace a MAC at `at`; returns (old, new) when it changed.
    fn mac(&mut self, b: &mut [u8], at: usize) -> Option<(Vec<u8>, Vec<u8>)> {
        if !self.opts.macs || at + 6 > b.len() {
            return None;
        }
        let old: [u8; 6] = b[at..at + 6].try_into().ok()?;
        let text = old
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        let fake = fake::fake_mac(&self.key, &text)?;
        let new: Vec<u8> = fake
            .split(':')
            .filter_map(|h| u8::from_str_radix(h, 16).ok())
            .collect();
        if new.len() != 6 || new == old {
            return None;
        }
        b[at..at + 6].copy_from_slice(&new);
        if self.seen_mac.insert(old) {
            self.report.macs += 1;
            self.record("mac", text, fake);
        }
        Some((old.to_vec(), new))
    }

    fn v4(&mut self, b: &mut [u8], at: usize) -> Option<(Vec<u8>, Vec<u8>)> {
        if !self.opts.addresses || at + 4 > b.len() {
            return None;
        }
        let old: [u8; 4] = b[at..at + 4].try_into().ok()?;
        let ip = Ipv4Addr::from(old);
        let fake = self.fake4(ip);
        if fake == ip {
            return None;
        }
        b[at..at + 4].copy_from_slice(&fake.octets());
        Some((old.to_vec(), fake.octets().to_vec()))
    }

    /// The fake for an address, recorded the first time it is seen.
    fn fake4(&mut self, ip: Ipv4Addr) -> Ipv4Addr {
        if !self.opts.addresses {
            return ip;
        }
        let fake = fake::fake_v4(&self.key, ip);
        if fake != ip && self.seen_ip.insert(ip.octets().to_vec()) {
            self.report.addresses += 1;
            self.record("ip", ip.to_string(), fake.to_string());
        }
        fake
    }

    fn fake6(&mut self, ip: Ipv6Addr) -> Ipv6Addr {
        if !self.opts.addresses {
            return ip;
        }
        let fake = fake::fake_v6(&self.key, ip);
        if fake != ip && self.seen_ip.insert(ip.octets().to_vec()) {
            self.report.addresses += 1;
            self.record("ip", ip.to_string(), fake.to_string());
        }
        fake
    }

    fn v6(&mut self, b: &mut [u8], at: usize) -> Option<(Vec<u8>, Vec<u8>)> {
        if !self.opts.addresses || at + 16 > b.len() {
            return None;
        }
        let old: [u8; 16] = b[at..at + 16].try_into().ok()?;
        let ip = Ipv6Addr::from(old);
        let fake = self.fake6(ip);
        if fake == ip {
            return None;
        }
        b[at..at + 16].copy_from_slice(&fake.octets());
        Some((old.to_vec(), fake.octets().to_vec()))
    }

    /// Clean one packet. None drops it.
    fn packet(&mut self, link: i32, data: &[u8]) -> Option<Vec<u8>> {
        let mut b = data.to_vec();
        self.delta = 0;
        let (ethertype, l3) = match link {
            1 => {
                self.mac(&mut b, 0);
                self.mac(&mut b, 6);
                let mut off = 12;
                let mut et = u16_at(&b, off);
                let mut tags = 0;
                while matches!(et, Some(0x8100 | 0x88a8 | 0x9100)) && tags < 4 {
                    off += 4;
                    tags += 1;
                    et = u16_at(&b, off);
                }
                match et {
                    Some(et) => (et, off + 2),
                    None => (0, b.len().min(12)),
                }
            }
            113 => {
                if u16_at(&b, 4) == Some(6) {
                    self.mac(&mut b, 6);
                }
                (u16_at(&b, 14).unwrap_or(0), 16)
            }
            276 => {
                if b.get(11) == Some(&6) {
                    self.mac(&mut b, 12);
                }
                (u16_at(&b, 0).unwrap_or(0), 20)
            }
            12 | 14 | 101 | 228 | 229 => match b.first().map(|v| v >> 4) {
                Some(4) => (0x0800, 0),
                Some(6) => (0x86dd, 0),
                _ => (0, 0),
            },
            0 | 108 => {
                let fam = b.get(..4)?;
                let le = u32::from_le_bytes([fam[0], fam[1], fam[2], fam[3]]);
                let be = u32::from_be_bytes([fam[0], fam[1], fam[2], fam[3]]);
                let et = if le == 2 || be == 2 {
                    0x0800
                } else if [24, 28, 30].contains(&le) || [24, 28, 30].contains(&be) {
                    0x86dd
                } else {
                    0
                };
                (et, 4)
            }
            _ => return None,
        };
        let l3 = l3.min(b.len());
        let keep = match ethertype {
            0x0800 => self.ipv4(&mut b, l3, false),
            0x86dd => self.ipv6(&mut b, l3, false),
            0x0806 => self.arp(&mut b, l3),
            _ => {
                if b.len() > l3 {
                    self.report.other_cut += 1;
                }
                l3
            }
        };
        if keep < b.len() {
            self.report.bytes_removed += (b.len() - keep) as u64;
            if matches!(ethertype, 0x0800 | 0x86dd) {
                self.report.stripped += 1;
            }
            b.truncate(keep);
        }
        Some(b)
    }

    fn arp(&mut self, b: &mut [u8], off: usize) -> usize {
        let ipv4_eth = u16_at(b, off) == Some(1)
            && u16_at(b, off + 2) == Some(0x0800)
            && b.get(off + 4) == Some(&6)
            && b.get(off + 5) == Some(&4);
        if !ipv4_eth {
            self.report.other_cut += 1;
            return off;
        }
        self.mac(b, off + 8);
        self.v4(b, off + 14);
        self.mac(b, off + 18);
        self.v4(b, off + 24);
        (off + 28).min(b.len())
    }

    /// Returns how many bytes to keep. `inner`: an IP header quoted inside an
    /// ICMP error; rewritten, never cut.
    fn ipv4(&mut self, b: &mut Vec<u8>, off: usize, inner: bool) -> usize {
        if off + 20 > b.len() {
            return off;
        }
        let ihl = usize::from(b[off] & 0x0f) * 4;
        if ihl < 20 || off + ihl > b.len() {
            return off;
        }
        let proto = b[off + 9];
        let flags = u16_at(b, off + 6).unwrap_or(0);
        let frag = flags & 0x1fff;
        let (src, dst) = (ip_at(b, off + 12, false), ip_at(b, off + 16, false));
        let mut changes = Vec::new();
        changes.extend(self.v4(b, off + 12));
        changes.extend(self.v4(b, off + 16));
        if !changes.is_empty() {
            ipv4_header_checksum(b, off, ihl);
        }
        let l4 = off + ihl;
        // Padding after the IP datagram is never needed.
        let ip_end = u16_at(b, off + 2)
            .map(|t| (off + usize::from(t)).clamp(l4, b.len()))
            .unwrap_or(b.len());
        let total = u16_at(b, off + 2).map(usize::from).unwrap_or(0);
        let net = Net {
            ip: off,
            v6: false,
            l4,
            ip_end,
            complete: flags & 0x2000 == 0 && total >= ihl && off + total <= b.len(),
            src,
            dst,
        };
        if frag != 0 {
            return if self.opts.strip_payload && !inner {
                l4
            } else {
                ip_end
            };
        }
        let hdr_end = match proto {
            6 => {
                if !changes.is_empty() {
                    fix_l4(b, l4 + 16, &changes, false);
                }
                let he = b
                    .get(l4 + 12)
                    .map(|d| l4 + usize::from(d >> 4) * 4)
                    .unwrap_or(l4);
                if !inner && let Some(end) = self.tcp_app(b, &net, he) {
                    return end;
                }
                he
            }
            17 => {
                if !changes.is_empty() {
                    fix_l4(b, l4 + 6, &changes, true);
                }
                if !inner && let Some(end) = self.udp_app(b, &net) {
                    return end;
                }
                l4 + 8
            }
            1 => {
                let ty = b.get(l4).copied().unwrap_or(0);
                if !self.opts.strip_payload && !inner && matches!(ty, 3 | 5 | 11 | 12) {
                    self.ipv4(b, l4 + 8, true);
                    self.icmp4_checksum(b, l4, ip_end);
                }
                l4 + 8
            }
            _ => l4,
        };
        if self.opts.strip_payload && !inner {
            hdr_end.min(ip_end)
        } else {
            ip_end
        }
    }

    /// ICMPv4 checksums cover the whole message; recompute when it is all here.
    fn icmp4_checksum(&self, b: &mut [u8], l4: usize, end: usize) {
        if l4 + 4 > end || end > b.len() {
            return;
        }
        b[l4 + 2] = 0;
        b[l4 + 3] = 0;
        let c = !fold(sum16(&b[l4..end]));
        b[l4 + 2..l4 + 4].copy_from_slice(&c.to_be_bytes());
    }

    fn ipv6(&mut self, b: &mut Vec<u8>, off: usize, inner: bool) -> usize {
        if off + 40 > b.len() {
            return off;
        }
        let (src, dst) = (ip_at(b, off + 8, true), ip_at(b, off + 24, true));
        let mut changes = Vec::new();
        changes.extend(self.v6(b, off + 8));
        changes.extend(self.v6(b, off + 24));
        let payload_len = u16_at(b, off + 4).map(usize::from).unwrap_or(0);
        let ip_end = (off + 40 + payload_len).clamp(off + 40, b.len());
        let mut nh = b[off + 6];
        let mut p = off + 40;
        let mut fragmented = false;
        let mut more = false;
        for _ in 0..8 {
            match nh {
                0 | 43 | 60 => match (b.get(p), b.get(p + 1)) {
                    (Some(n), Some(l)) => {
                        nh = *n;
                        p += (usize::from(*l) + 1) * 8;
                    }
                    _ => break,
                },
                44 => match (b.get(p), u16_at(b, p + 2)) {
                    (Some(n), Some(fo)) => {
                        nh = *n;
                        fragmented = fo >> 3 != 0;
                        more = fo & 1 != 0;
                        p += 8;
                    }
                    _ => break,
                },
                51 => match (b.get(p), b.get(p + 1)) {
                    (Some(n), Some(l)) => {
                        nh = *n;
                        p += (usize::from(*l) + 2) * 4;
                    }
                    _ => break,
                },
                _ => break,
            }
        }
        let l4 = p.min(ip_end);
        let net = Net {
            ip: off,
            v6: true,
            l4,
            ip_end,
            complete: !more && off + 40 + payload_len <= b.len(),
            src,
            dst,
        };
        if fragmented {
            return if self.opts.strip_payload && !inner {
                l4
            } else {
                ip_end
            };
        }
        let hdr_end = match nh {
            6 => {
                if !changes.is_empty() {
                    fix_l4(b, l4 + 16, &changes, false);
                }
                let he = b
                    .get(l4 + 12)
                    .map(|d| l4 + usize::from(d >> 4) * 4)
                    .unwrap_or(l4);
                if !inner && let Some(end) = self.tcp_app(b, &net, he) {
                    return end;
                }
                he
            }
            17 => {
                if !changes.is_empty() {
                    fix_l4(b, l4 + 6, &changes, false);
                }
                if !inner && let Some(end) = self.udp_app(b, &net) {
                    return end;
                }
                l4 + 8
            }
            58 => {
                let ty = b.get(l4).copied().unwrap_or(0);
                let mut ch = changes.clone();
                if !self.opts.strip_payload && !inner {
                    ch.extend(self.icmp6_body(b, l4, ip_end, ty));
                }
                if !ch.is_empty() {
                    fix_l4(b, l4 + 2, &ch, false);
                }
                l4 + 8
            }
            _ => l4,
        };
        if self.opts.strip_payload && !inner {
            hdr_end.min(ip_end)
        } else {
            ip_end
        }
    }

    /// Addresses inside ICMPv6 messages: quoted packets in errors, and
    /// target addresses and link-layer options in neighbor discovery.
    fn icmp6_body(
        &mut self,
        b: &mut Vec<u8>,
        l4: usize,
        end: usize,
        ty: u8,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut ch = Vec::new();
        match ty {
            1..=4 => {
                // The quoted header's own changes do not reach our checksum
                // through the pseudo header, but they change the body.
                let start = l4 + 8;
                if start < end {
                    let before = b[start..end].to_vec();
                    self.ipv6(b, start, true);
                    let after = b[start..end].to_vec();
                    if before != after {
                        let even = before.len() & !1;
                        ch.push((before[..even].to_vec(), after[..even].to_vec()));
                        if before.len() % 2 == 1 {
                            ch.push((vec![before[even], 0], vec![after[even], 0]));
                        }
                    }
                }
            }
            133..=137 => {
                let (targets, opts_at): (&[usize], usize) = match ty {
                    133 => (&[], l4 + 8),
                    134 => (&[], l4 + 16),
                    135 | 136 => (&[l4 + 8], l4 + 24),
                    _ => (&[l4 + 8, l4 + 24], l4 + 40),
                };
                for t in targets {
                    if t + 16 <= end {
                        ch.extend(self.v6(b, *t));
                    }
                }
                let mut o = opts_at;
                for _ in 0..32 {
                    let (Some(&kind), Some(&len)) = (b.get(o), b.get(o + 1)) else {
                        break;
                    };
                    if len == 0 || o + usize::from(len) * 8 > end {
                        break;
                    }
                    if matches!(kind, 1 | 2) && len == 1 {
                        ch.extend(self.mac(b, o + 2));
                    }
                    o += usize::from(len) * 8;
                }
            }
            _ => {}
        }
        ch
    }

    fn absorb(&mut self, s: &Scrubbed) {
        self.report.sip_messages += s.messages;
        self.report.auth_blanked += s.auth_blanked;
        self.report.sip_bodies_removed += s.bodies_removed;
        for m in &s.media {
            if self.media.len() < MAX_MEDIA {
                self.media.insert(*m);
            }
        }
    }

    /// SIP over TCP: scrubbed in place at the same length, or stripped.
    /// Some(end) overrides the normal keep length.
    fn tcp_app(&mut self, b: &mut [u8], n: &Net, data: usize) -> Option<usize> {
        if !self.opts.sip || data >= n.ip_end {
            return None;
        }
        let (sport, dport) = (u16_at(b, n.l4)?, u16_at(b, n.l4 + 2)?);
        if !sanitize_sip::is_sip(&b[data..n.ip_end], sport, dport) {
            return None;
        }
        if !n.complete {
            self.report.sip_unparsed += 1;
            return Some(data);
        }
        let p = b[data..n.ip_end].to_vec();
        match sanitize_sip::scrub(&p, true, self) {
            Ok(s) if s.text.len() == p.len() => {
                // The payload starts at an even offset (data offset * 4).
                if let Some(c) = u16_at(b, n.l4 + 16) {
                    let c = csum_replace(c, &p, &s.text);
                    b[n.l4 + 16..n.l4 + 18].copy_from_slice(&c.to_be_bytes());
                }
                b[data..n.ip_end].copy_from_slice(&s.text);
                self.absorb(&s);
                Some(n.ip_end)
            }
            Err(ScrubError::Malformed) => {
                self.report.sip_unparsed += 1;
                Some(data)
            }
            _ => {
                self.report.sip_tcp_length += 1;
                Some(data)
            }
        }
    }

    /// SIP over UDP (scrubbed, lengths and checksum fixed) and RTP (audio
    /// zeroed unless kept). Some(end) overrides the normal keep length.
    fn udp_app(&mut self, b: &mut Vec<u8>, n: &Net) -> Option<usize> {
        let data = n.l4 + 8;
        if !self.opts.sip || data > n.ip_end {
            return None;
        }
        let (sport, dport) = (u16_at(b, n.l4)?, u16_at(b, n.l4 + 2)?);
        let ulen = usize::from(u16_at(b, n.l4 + 4)?);
        let whole = n.complete && ulen == n.ip_end - n.l4;
        if sanitize_sip::is_sip(&b[data..n.ip_end], sport, dport) {
            if !whole {
                self.report.sip_unparsed += 1;
                return Some(data);
            }
            let p = b[data..n.ip_end].to_vec();
            let Ok(s) = sanitize_sip::scrub(&p, false, self) else {
                self.report.sip_unparsed += 1;
                return Some(data);
            };
            let end = data + s.text.len();
            let ip_len = if n.v6 { end - n.ip - 40 } else { end - n.ip };
            if end - n.l4 > 0xffff || ip_len > 0xffff {
                self.report.sip_unparsed += 1;
                return Some(data);
            }
            self.delta += s.text.len() as i64 - p.len() as i64;
            self.absorb(&s);
            b.splice(data..n.ip_end, s.text);
            b[n.l4 + 4..n.l4 + 6].copy_from_slice(&((end - n.l4) as u16).to_be_bytes());
            if n.v6 {
                b[n.ip + 4..n.ip + 6].copy_from_slice(&(ip_len as u16).to_be_bytes());
            } else {
                b[n.ip + 2..n.ip + 4].copy_from_slice(&(ip_len as u16).to_be_bytes());
                let ihl = usize::from(b[n.ip] & 0x0f) * 4;
                ipv4_header_checksum(b, n.ip, ihl);
            }
            // Over IPv4, 0 means the sender did not compute one.
            if n.v6 || u16_at(b, n.l4 + 6) != Some(0) {
                udp_checksum(b, n, end);
            }
            return Some(end);
        }
        let hl = sanitize_sip::rtp_header_len(&b[data..n.ip_end])?;
        let learned = self.media.contains(&(n.dst, dport)) || self.media.contains(&(n.src, sport));
        if !learned && !sanitize_sip::rtp_likely(&b[data..n.ip_end], sport, dport) {
            return None;
        }
        if learned && self.opts.rtp_audio {
            self.report.rtp_kept += 1;
            return Some(n.ip_end);
        }
        let zs = data + hl;
        let mut ze = n.ip_end;
        // Keep the RTP padding count.
        if whole && b[data] & 0x20 != 0 {
            ze -= 1;
        }
        if zs < ze {
            let old = b[zs..ze].to_vec();
            b[zs..ze].fill(0);
            if let Some(c) = u16_at(b, n.l4 + 6)
                && (n.v6 || c != 0)
            {
                let mut c = csum_replace(c, &old, &b[zs..ze]);
                if c == 0 {
                    c = 0xffff;
                }
                b[n.l4 + 6..n.l4 + 8].copy_from_slice(&c.to_be_bytes());
            }
        }
        self.report.rtp_zeroed += 1;
        Some(n.ip_end)
    }
}

impl Fakes for Cleaner {
    fn ip(&mut self, ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(a) => IpAddr::V4(self.fake4(a)),
            IpAddr::V6(a) => IpAddr::V6(self.fake6(a)),
        }
    }

    fn number(&mut self, digits: &str) -> String {
        if let Some(f) = self.numbers.get(digits) {
            return f.clone();
        }
        let mut fake = sanitize_sip::fake_digits(&self.secret, digits, 0);
        for attempt in 1..32 {
            if fake != digits && !self.used_numbers.contains(&fake) {
                break;
            }
            fake = sanitize_sip::fake_digits(&self.secret, digits, attempt);
        }
        if self.numbers.len() < MAX_SIP_NAMES {
            self.numbers.insert(digits.into(), fake.clone());
            self.used_numbers.insert(fake.clone());
            self.report.numbers += 1;
            self.record("phone", digits.into(), fake.clone());
        }
        fake
    }

    fn user(&mut self, name: &str) -> String {
        if let Some(f) = self.users.get(name) {
            return f.clone();
        }
        if self.users.len() >= MAX_SIP_NAMES {
            return format!("user-{}", sanitize_sip::keyed_tag(&self.secret, "u", name));
        }
        let fake = format!("user{}", self.users.len() + 1);
        self.users.insert(name.into(), fake.clone());
        self.report.sip_names += 1;
        self.record("sip-user", name.into(), fake.clone());
        fake
    }

    fn host(&mut self, host: &str) -> String {
        let k = host.to_ascii_lowercase();
        if let Some(f) = self.hosts.get(&k) {
            return f.clone();
        }
        if self.hosts.len() >= MAX_SIP_NAMES {
            return format!(
                "host-{}.example",
                sanitize_sip::keyed_tag(&self.secret, "h", &k)
            );
        }
        let fake = format!("host{}.example", self.hosts.len() + 1);
        self.hosts.insert(k.clone(), fake.clone());
        self.report.sip_names += 1;
        self.record("sip-host", k, fake.clone());
        fake
    }
}

// ------------------------------------------------------------- PCAPNG out

struct NgWriter<W: Write> {
    w: W,
    ifaces: HashMap<i32, u32>,
}

impl<W: Write> NgWriter<W> {
    fn new(mut w: W) -> std::io::Result<Self> {
        let mut shb = Vec::with_capacity(28);
        shb.extend_from_slice(&0x0a0d_0d0au32.to_le_bytes());
        shb.extend_from_slice(&28u32.to_le_bytes());
        shb.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        shb.extend_from_slice(&1u16.to_le_bytes());
        shb.extend_from_slice(&0u16.to_le_bytes());
        shb.extend_from_slice(&(-1i64).to_le_bytes());
        shb.extend_from_slice(&28u32.to_le_bytes());
        w.write_all(&shb)?;
        Ok(NgWriter {
            w,
            ifaces: HashMap::new(),
        })
    }

    fn iface(&mut self, link: i32) -> std::io::Result<u32> {
        if let Some(i) = self.ifaces.get(&link) {
            return Ok(*i);
        }
        let id = self.ifaces.len() as u32;
        let mut idb = Vec::with_capacity(32);
        idb.extend_from_slice(&1u32.to_le_bytes());
        idb.extend_from_slice(&32u32.to_le_bytes());
        idb.extend_from_slice(&(link as u16).to_le_bytes());
        idb.extend_from_slice(&0u16.to_le_bytes());
        idb.extend_from_slice(&0u32.to_le_bytes());
        // if_tsresol = 9: nanoseconds.
        idb.extend_from_slice(&9u16.to_le_bytes());
        idb.extend_from_slice(&1u16.to_le_bytes());
        idb.extend_from_slice(&[9, 0, 0, 0]);
        idb.extend_from_slice(&[0, 0, 0, 0]);
        idb.extend_from_slice(&32u32.to_le_bytes());
        self.w.write_all(&idb)?;
        self.ifaces.insert(link, id);
        Ok(id)
    }

    fn packet(&mut self, link: i32, ts_ns: i64, orig: u32, data: &[u8]) -> std::io::Result<()> {
        let id = self.iface(link)?;
        let pad = (4 - data.len() % 4) % 4;
        let total = (32 + data.len() + pad) as u32;
        let ts = ts_ns.max(0) as u64;
        let mut h = Vec::with_capacity(28);
        h.extend_from_slice(&6u32.to_le_bytes());
        h.extend_from_slice(&total.to_le_bytes());
        h.extend_from_slice(&id.to_le_bytes());
        h.extend_from_slice(&((ts >> 32) as u32).to_le_bytes());
        h.extend_from_slice(&(ts as u32).to_le_bytes());
        h.extend_from_slice(&(data.len() as u32).to_le_bytes());
        h.extend_from_slice(&orig.max(data.len() as u32).to_le_bytes());
        self.w.write_all(&h)?;
        self.w.write_all(data)?;
        self.w.write_all(&[0u8; 3][..pad])?;
        self.w.write_all(&total.to_le_bytes())
    }
}

/// Read a capture and write the cleaned copy to `out`.
pub fn sanitize<R: Read + Send, W: Write>(
    input: R,
    out: W,
    opts: &Options,
    progress: impl FnMut(u64) -> bool,
) -> Result<Report, String> {
    let key = FakeKey::from_hex(&opts.key).unwrap_or_else(FakeKey::generate);
    let mut c = Cleaner {
        opts: opts.clone(),
        key: key.clone(),
        secret: key.to_hex().into_bytes(),
        seen_ip: HashSet::new(),
        seen_mac: HashSet::new(),
        numbers: HashMap::new(),
        used_numbers: HashSet::new(),
        users: HashMap::new(),
        hosts: HashMap::new(),
        media: HashSet::new(),
        delta: 0,
        report: Report {
            key: key.to_hex(),
            ..Default::default()
        },
    };
    let mut w = NgWriter::new(out).map_err(|e| format!("could not write: {e}"))?;
    let mut write_err: Option<String> = None;
    let mut dropped_links: Vec<i32> = Vec::new();
    let info = packets::each_packet(
        input,
        |p| {
            c.report.packets += 1;
            match c.packet(p.link, p.data) {
                Some(bytes) => {
                    // A SIP rewrite changes the length on the wire too.
                    let orig = (i64::from(p.orig) + c.delta).clamp(0, i64::from(u32::MAX)) as u32;
                    if let Err(e) = w.packet(p.link, p.ts_ns, orig, &bytes) {
                        write_err = Some(format!("could not write: {e}"));
                        return false;
                    }
                    c.report.written += 1;
                }
                None => {
                    c.report.dropped += 1;
                    if !dropped_links.contains(&p.link) {
                        dropped_links.push(p.link);
                    }
                }
            }
            true
        },
        progress,
    )?;
    if let Some(e) = write_err {
        return Err(e);
    }
    w.w.flush().map_err(|e| format!("could not write: {e}"))?;
    let mut report = c.report;
    report.format = info.format;
    report.cancelled = info.cancelled;
    report.warnings = info.warnings;
    for l in dropped_links {
        report.warnings.push(format!(
            "link type {l} cannot be cleaned; its packets were left out"
        ));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::super::core::tests::{dns_query, pcap, tcp, udp};
    use super::*;
    use etherparse::{PacketBuilder, SlicedPacket, TransportSlice};
    use std::io::Cursor;

    const KEY: &str = "0202020202020202020202020202020202020202020202020202020202020202";

    fn run(frames: &[Vec<u8>], opts: Options) -> (Report, Vec<(i32, Vec<u8>, u32)>) {
        let input = pcap(frames, 65535);
        let mut out = Vec::new();
        let r = sanitize(Cursor::new(input), &mut out, &opts, |_| true).unwrap();
        let mut pk = Vec::new();
        packets::each_packet(
            Cursor::new(out),
            |p| {
                pk.push((p.link, p.data.to_vec(), p.orig));
                true
            },
            |_| true,
        )
        .unwrap();
        (r, pk)
    }

    fn opts(strip: bool) -> Options {
        Options {
            strip_payload: strip,
            key: KEY.into(),
            ..Default::default()
        }
    }

    /// Verify TCP/UDP checksums of an Ethernet frame.
    fn checksums_ok(frame: &[u8]) -> bool {
        let s = SlicedPacket::from_ethernet(frame).unwrap();
        let Some(etherparse::NetSlice::Ipv4(ip)) = &s.net else {
            return true;
        };
        let h = ip.header().to_header();
        let hdr_ok = h.calc_header_checksum() == h.header_checksum;
        let l4_ok = match &s.transport {
            Some(TransportSlice::Tcp(t)) => {
                t.to_header().calc_checksum_ipv4(&h, t.payload()).unwrap() == t.checksum()
            }
            Some(TransportSlice::Udp(u)) => {
                u.to_header().calc_checksum_ipv4(&h, u.payload()).unwrap() == u.checksum()
            }
            _ => true,
        };
        hdr_ok && l4_ok
    }

    #[test]
    fn anonymizes_and_keeps_checksums_valid() {
        let frames = vec![
            tcp(
                51000,
                443,
                false,
                false,
                b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
            ),
            udp(5353, 53, &dns_query("a.example")),
        ];
        let (r, pk) = run(&frames, opts(false));
        assert_eq!((r.packets, r.written, r.dropped), (2, 2, 0));
        assert_eq!(r.stripped, 0);
        for (_, data, _) in &pk {
            assert!(checksums_ok(data), "bad checksum");
            let s = SlicedPacket::from_ethernet(data).unwrap();
            let Some(etherparse::NetSlice::Ipv4(ip)) = &s.net else {
                panic!()
            };
            let src = ip.header().source_addr();
            assert_ne!(src, Ipv4Addr::new(10, 0, 0, 1));
            assert_eq!(src.octets()[0], 10, "private stays private");
            // 10.0.0.x: only the host octet can change.
            assert_eq!(src.octets()[..3], [10, 0, 0]);
        }
        // Same original, same fake, across packets.
        let src = |d: &[u8]| d[26..30].to_vec();
        assert_eq!(src(&pk[0].1), src(&pk[1].1));
        // Documentation address 192.0.2.7 stays in 192.0.2.0/24; only the
        // host octet changes.
        assert_eq!(&pk[0].1[30..33], &[192, 0, 2]);
        assert_ne!(pk[0].1[33], 7);
        // MACs keep their vendor prefix.
        assert_eq!(&pk[0].1[0..3], &[0x66, 0x77, 0x88]);
        assert_ne!(&pk[0].1[0..6], &[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        assert!(r.addresses >= 2 && r.macs == 2);
        assert!(r.mapping.iter().any(|m| m.original == "10.0.0.1"));
        assert_eq!(r.key, KEY);
    }

    #[test]
    fn strips_payloads_to_headers() {
        let payload = b"secret application data";
        let frames = vec![
            tcp(51000, 80, false, false, payload),
            udp(5353, 53, &dns_query("host.example")),
        ];
        let (r, pk) = run(&frames, opts(true));
        assert_eq!(r.stripped, 2);
        assert_eq!(pk[0].1.len(), 14 + 20 + 20);
        assert_eq!(pk[1].1.len(), 14 + 20 + 8);
        // The wire length is kept, so tools show the packets as cut short.
        assert_eq!(pk[0].2 as usize, frames[0].len());
        assert!(
            !pk.iter()
                .any(|(_, d, _)| d.windows(6).any(|w| w == b"secret"))
        );
        assert!(r.bytes_removed > 0);
    }

    #[test]
    fn arp_ipv6_and_other_frames() {
        // ARP request.
        let mut arp = vec![0xff; 6];
        arp.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x06]);
        arp.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 10, 9, 9, 1]);
        arp.extend_from_slice(&[0, 0, 0, 0, 0, 0, 10, 9, 9, 2]);
        // LLDP frame with a system name.
        let mut lldp = vec![
            0x01, 0x80, 0xc2, 0, 0, 0x0e, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x88, 0xcc,
        ];
        lldp.extend_from_slice(b"\x0a\x08core-sw1");
        // IPv6 UDP.
        let mut v6 = Vec::new();
        PacketBuilder::ethernet2(
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
        )
        .ipv6(
            [
                0x26, 0, 0x1f, 0x18, 0xaa, 0xaa, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x10,
            ],
            [
                0x26, 0, 0x1f, 0x18, 0xaa, 0xaa, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x20,
            ],
            64,
        )
        .udp(1000, 2000)
        .write(&mut v6, b"hello")
        .unwrap();
        let (r, pk) = run(&[arp, lldp, v6], opts(false));
        // ARP sender IP rewritten, broadcast target MAC kept.
        assert_ne!(&pk[0].1[28..32], &[10, 9, 9, 1]);
        assert_eq!(&pk[0].1[0..6], &[0xff; 6]);
        assert_eq!(pk[0].1.len(), 42);
        // LLDP cut to the Ethernet header.
        assert_eq!(pk[1].1.len(), 14);
        assert_eq!(r.other_cut, 1);
        // IPv6 rewritten with a valid UDP checksum.
        let s = SlicedPacket::from_ethernet(&pk[2].1).unwrap();
        let Some(etherparse::NetSlice::Ipv6(ip)) = &s.net else {
            panic!()
        };
        let h = ip.header().to_header();
        assert_ne!(h.source[15], 0, "interface id kept nonzero");
        assert_ne!(
            h.source,
            [
                0x26, 0, 0x1f, 0x18, 0xaa, 0xaa, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x10
            ]
        );
        assert_eq!(h.source[..8], h.destination[..8], "same /64");
        let Some(TransportSlice::Udp(u)) = &s.transport else {
            panic!()
        };
        assert_eq!(
            u.to_header().calc_checksum_ipv6(&h, u.payload()).unwrap(),
            u.checksum()
        );
    }

    #[test]
    fn unknown_links_are_dropped_and_junk_is_safe() {
        // Link type 147 (user-defined) cannot be cleaned.
        let mut input = pcap(&[vec![1, 2, 3]], 65535);
        input[20..24].copy_from_slice(&147u32.to_le_bytes());
        let mut out = Vec::new();
        let r = sanitize(Cursor::new(input), &mut out, &opts(true), |_| true).unwrap();
        assert_eq!((r.packets, r.written, r.dropped), (1, 0, 1));
        assert!(r.warnings.iter().any(|w| w.contains("147")));
        // Truncated and hostile Ethernet frames never panic.
        let frames: Vec<Vec<u8>> = vec![
            vec![],
            vec![0; 13],
            {
                let mut f = vec![0u8; 14];
                f[12] = 0x08;
                f.extend_from_slice(&[0x4f, 0, 0, 0]);
                f
            },
            {
                let mut f = vec![0u8; 14];
                f[12] = 0x86;
                f[13] = 0xdd;
                f.extend_from_slice(&[0x60; 45]);
                f
            },
        ];
        for strip in [true, false] {
            let (r, _) = run(&frames, opts(strip));
            assert_eq!(r.written, 4);
        }
        assert!(
            sanitize(
                Cursor::new(b"nope".to_vec()),
                Vec::new(),
                &opts(true),
                |_| true
            )
            .is_err()
        );
    }

    #[test]
    fn checksum_math() {
        let data = [
            0x45u8, 0x00, 0x00, 0x1c, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        let mut a = data;
        ipv4_header_checksum(&mut a, 0, 20);
        let c0 = u16::from_be_bytes([a[10], a[11]]);
        let mut b = data;
        b[12..16].copy_from_slice(&[10, 9, 9, 9]);
        ipv4_header_checksum(&mut b, 0, 20);
        let c1 = u16::from_be_bytes([b[10], b[11]]);
        assert_eq!(csum_adjust(c0, &[10, 0, 0, 1], &[10, 9, 9, 9]), c1);
    }

    /// Clean PCAP_IN into PCAP_OUT (PCAP_STRIP=1 to remove payloads), for checks with Wireshark.
    #[test]
    #[ignore = "writes a file; run by hand"]
    fn dump() {
        let (Ok(src), Ok(dst)) = (std::env::var("PCAP_IN"), std::env::var("PCAP_OUT")) else {
            return;
        };
        let o = Options {
            strip_payload: std::env::var("PCAP_STRIP").is_ok_and(|v| v == "1"),
            ..Default::default()
        };
        let r = sanitize(
            std::fs::File::open(src).unwrap(),
            std::fs::File::create(dst).unwrap(),
            &o,
            |_| true,
        )
        .unwrap();
        eprintln!("{r:?}");
    }
}
