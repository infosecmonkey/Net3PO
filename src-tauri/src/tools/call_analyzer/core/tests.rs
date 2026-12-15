//! End-to-end tests on small synthetic captures built in memory. Only
//! documentation addresses (and one RFC 1918 address for the NAT check),
//! example.com and fake +1555555 numbers.

use super::*;
use etherparse::{EtherType, Ethernet2Header, IpFragOffset, IpNumber, Ipv4Header, PacketBuilder};
use std::io::Cursor;

const CALLER: [u8; 4] = [192, 0, 2, 10];
const CALLEE: [u8; 4] = [198, 51, 100, 20];
const MAC_A: [u8; 6] = [2, 0, 0, 0, 0, 1];
const MAC_B: [u8; 6] = [2, 0, 0, 0, 0, 2];
const SEC: i64 = 1_000_000_000;
const MS: i64 = 1_000_000;
/// 2026-11-14 00:00:00 UTC.
const T0: i64 = 1_794_614_400 * SEC;

/// Legacy pcap (nanosecond magic) with explicit timestamps.
fn pcap(frames: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&0xa1b2_3c4du32.to_le_bytes());
    o.extend_from_slice(&2u16.to_le_bytes());
    o.extend_from_slice(&4u16.to_le_bytes());
    o.extend_from_slice(&[0u8; 8]);
    o.extend_from_slice(&65535u32.to_le_bytes());
    o.extend_from_slice(&1u32.to_le_bytes());
    for (ts, f) in frames {
        o.extend_from_slice(&((ts / SEC) as u32).to_le_bytes());
        o.extend_from_slice(&((ts % SEC) as u32).to_le_bytes());
        o.extend_from_slice(&(f.len() as u32).to_le_bytes());
        o.extend_from_slice(&(f.len() as u32).to_le_bytes());
        o.extend_from_slice(f);
    }
    o
}

fn udp(src: [u8; 4], sp: u16, dst: [u8; 4], dp: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    PacketBuilder::ethernet2(MAC_A, MAC_B)
        .ipv4(src, dst, 64)
        .udp(sp, dp)
        .write(&mut out, payload)
        .unwrap();
    out
}

fn tcp(src: [u8; 4], sp: u16, dst: [u8; 4], dp: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    PacketBuilder::ethernet2(MAC_A, MAC_B)
        .ipv4(src, dst, 64)
        .tcp(sp, dp, seq, 64240)
        .write(&mut out, payload)
        .unwrap();
    out
}

/// An IPv4 fragment carrying `chunk` of a UDP datagram at byte `off`.
fn fragment(src: [u8; 4], dst: [u8; 4], id: u16, off: usize, more: bool, chunk: &[u8]) -> Vec<u8> {
    let mut ip = Ipv4Header::new(chunk.len() as u16, 64, IpNumber::UDP, src, dst).unwrap();
    ip.identification = id;
    ip.dont_fragment = false;
    ip.more_fragments = more;
    ip.fragment_offset = IpFragOffset::try_new((off / 8) as u16).unwrap();
    ip.header_checksum = ip.calc_header_checksum();
    let mut out = Vec::new();
    Ethernet2Header {
        source: MAC_A,
        destination: MAC_B,
        ether_type: EtherType::IPV4,
    }
    .write(&mut out)
    .unwrap();
    ip.write(&mut out).unwrap();
    out.extend_from_slice(chunk);
    out
}

struct Sip<'a> {
    start: String,
    call_id: &'a str,
    cseq: String,
    branch: &'a str,
    via: String,
    from_tag: &'a str,
    to_tag: Option<&'a str>,
    contact: String,
    extra: Vec<String>,
    sdp: Option<String>,
    compact: bool,
}

impl<'a> Sip<'a> {
    fn new(start: &str, call_id: &'a str, cseq: &str, from: [u8; 4]) -> Self {
        let host = std::net::Ipv4Addr::from(from);
        Sip {
            start: start.into(),
            call_id,
            cseq: cseq.into(),
            branch: "z9hG4bK-1",
            via: format!("{host}:5060"),
            from_tag: "f1",
            to_tag: None,
            contact: format!("{host}:5060"),
            extra: Vec::new(),
            sdp: None,
            compact: false,
        }
    }

    fn build(&self) -> Vec<u8> {
        let body = self.sdp.clone().unwrap_or_default();
        let to_tag = self.to_tag.map(|t| format!(";tag={t}")).unwrap_or_default();
        let (v, f, t, i, m, l, c) = if self.compact {
            ("v", "f", "t", "i", "m", "l", "c")
        } else {
            (
                "Via",
                "From",
                "To",
                "Call-ID",
                "Contact",
                "Content-Length",
                "Content-Type",
            )
        };
        let mut s = format!(
            "{}\r\n{v}: SIP/2.0/UDP {};branch={}\r\n{f}: \"Caller\" <sip:+15555550100@example.com>;tag={}\r\n{t}: <sip:+15555550101@example.com>{to_tag}\r\n{i}: {}\r\nCSeq: {}\r\n{m}: <sip:+15555550100@{}>\r\n",
            self.start, self.via, self.branch, self.from_tag, self.call_id, self.cseq, self.contact
        );
        for e in &self.extra {
            s.push_str(e);
            s.push_str("\r\n");
        }
        if !body.is_empty() {
            s.push_str(&format!("{c}: application/sdp\r\n"));
        }
        s.push_str(&format!("{l}: {}\r\n\r\n{body}", body.len()));
        s.into_bytes()
    }
}

fn sdp(ip: [u8; 4], port: u16, pts: &str, extra: &str) -> String {
    let host = std::net::Ipv4Addr::from(ip);
    format!(
        "v=0\r\no=- 1 1 IN IP4 {host}\r\ns=-\r\nc=IN IP4 {host}\r\nt=0 0\r\nm=audio {port} RTP/AVP {pts}\r\na=rtpmap:101 telephone-event/8000\r\na=ptime:20\r\n{extra}"
    )
}

/// `count` PCMU packets every 20 ms from `start`, skipping sequence numbers in `drop`.
#[allow(clippy::too_many_arguments)]
fn rtp_run(
    src: [u8; 4],
    sp: u16,
    dst: [u8; 4],
    dp: u16,
    ssrc: u32,
    start: i64,
    count: u16,
    drop: &[u16],
) -> Vec<(i64, Vec<u8>)> {
    (0..count)
        .filter(|i| !drop.contains(i))
        .map(|i| {
            let mut p = vec![0x80, 0];
            p.extend_from_slice(&(1000 + i).to_be_bytes());
            p.extend_from_slice(&(u32::from(i) * 160).to_be_bytes());
            p.extend_from_slice(&ssrc.to_be_bytes());
            p.extend_from_slice(&[0xffu8; 160]);
            (start + i64::from(i) * 20 * MS, udp(src, sp, dst, dp, &p))
        })
        .collect()
}

fn run(frames: &[(i64, Vec<u8>)]) -> Analysis {
    analyze(Cursor::new(pcap(frames)), |_| true).unwrap()
}

fn answered_call() -> Vec<(i64, Vec<u8>)> {
    let cid = "a84b4c76e66710@example.com";
    let mut invite = Sip::new(
        "INVITE sip:+15555550101@example.com SIP/2.0",
        cid,
        "1 INVITE",
        CALLER,
    );
    invite.sdp = Some(sdp(CALLER, 40000, "0 8 101", "a=sendrecv\r\n"));
    let mut trying = Sip::new("SIP/2.0 100 Trying", cid, "1 INVITE", CALLER);
    trying.contact = "198.51.100.20:5060".into();
    let mut ringing = Sip::new("SIP/2.0 180 Ringing", cid, "1 INVITE", CALLER);
    ringing.to_tag = Some("t9");
    ringing.contact = "198.51.100.20:5060".into();
    let mut ok = Sip::new("SIP/2.0 200 OK", cid, "1 INVITE", CALLER);
    ok.to_tag = Some("t9");
    ok.contact = "198.51.100.20:5060".into();
    ok.sdp = Some(sdp(CALLEE, 50000, "0 101", ""));
    let mut ack = Sip::new(
        "ACK sip:+15555550101@198.51.100.20 SIP/2.0",
        cid,
        "1 ACK",
        CALLER,
    );
    ack.branch = "z9hG4bK-2";
    ack.to_tag = Some("t9");
    let mut bye = Sip::new(
        "BYE sip:+15555550100@192.0.2.10 SIP/2.0",
        cid,
        "1 BYE",
        CALLEE,
    );
    bye.branch = "z9hG4bK-b1";
    bye.to_tag = Some("t9");
    let mut bye_ok = Sip::new("SIP/2.0 200 OK", cid, "1 BYE", CALLEE);
    bye_ok.branch = "z9hG4bK-b1";
    bye_ok.to_tag = Some("t9");

    let sig = |s: &Sip, fwd: bool| {
        if fwd {
            udp(CALLER, 5060, CALLEE, 5060, &s.build())
        } else {
            udp(CALLEE, 5060, CALLER, 5060, &s.build())
        }
    };
    let mut f = vec![
        (T0, sig(&invite, true)),
        (T0 + 10 * MS, sig(&trying, false)),
        (T0 + 500 * MS, sig(&ringing, false)),
        (T0 + 3 * SEC, sig(&ok, false)),
        (T0 + 3 * SEC + 20 * MS, sig(&ack, true)),
    ];
    // 100 packets each way; caller to callee loses 2.
    f.extend(rtp_run(
        CALLER,
        40000,
        CALLEE,
        50000,
        0x1111_1111,
        T0 + 3 * SEC + 40 * MS,
        100,
        &[10, 11],
    ));
    f.extend(rtp_run(
        CALLEE,
        50000,
        CALLER,
        40000,
        0x2222_2222,
        T0 + 3 * SEC + 45 * MS,
        100,
        &[],
    ));
    f.push((T0 + 8 * SEC, sig(&bye, false)));
    f.push((T0 + 8 * SEC + 15 * MS, sig(&bye_ok, true)));
    f.sort_by_key(|x| x.0);
    f
}

#[test]
fn answered_call_end_to_end() {
    let a = run(&answered_call());
    assert_eq!(a.calls.len(), 1);
    let c = &a.calls[0];
    let s = &c.summary;
    assert_eq!(s.kind, "call");
    assert_eq!(s.status, "answered", "{}", s.status_text);
    assert_eq!(s.code, Some(200));
    assert_eq!(s.from, "+15555550100");
    assert_eq!(s.to, "+15555550101");
    assert_eq!(s.messages, 7);
    assert_eq!(s.retransmissions, 0);
    assert!((s.duration_ms.unwrap() - 5000.0).abs() < 1e-6);
    assert!((c.ring_ms.unwrap() - 500.0).abs() < 1e-6);
    assert!((c.answer_ms.unwrap() - 3000.0).abs() < 1e-6);
    assert_eq!(c.ended_by.as_deref(), Some("callee (198.51.100.20)"));
    assert_eq!(c.endpoints, ["192.0.2.10:5060", "198.51.100.20:5060"]);
    assert_eq!(c.messages[0].label, "INVITE");
    assert_eq!((c.messages[0].src_col, c.messages[0].dst_col), (0, 1));
    assert_eq!(c.messages[3].class, "2xx");
    assert!(c.messages[3].has_sdp);
    assert_eq!(s.fails, 0, "{:?}", c.flags);

    // Offer and answer agree: no mismatches.
    assert_eq!(c.sdp.len(), 1);
    let p = &c.sdp[0];
    assert_eq!(p.offer_msg, 0);
    assert_eq!(p.answer_msg, Some(3));
    assert!(p.mismatches.is_empty(), "{:?}", p.mismatches);

    // Both RTP directions tied by SDP, with the right loss.
    assert_eq!(c.streams.len(), 2);
    let up = c
        .streams
        .iter()
        .find(|x| x.src == "192.0.2.10:40000")
        .unwrap();
    let down = c
        .streams
        .iter()
        .find(|x| x.src == "198.51.100.20:50000")
        .unwrap();
    assert_eq!(up.matched_by, "sdp");
    assert_eq!(up.direction, "to callee");
    assert_eq!(down.direction, "to caller");
    assert_eq!(up.codec, "PCMU");
    assert_eq!((up.packets, up.expected, up.lost), (98, 100, 2));
    assert!((up.loss_pct - 2.0).abs() < 1e-9);
    assert_eq!(down.lost, 0);
    assert!(down.max_jitter_ms < 1e-6);
    assert!((up.max_delta_ms - 60.0).abs() < 1e-6);
    assert!(up.g711);
    assert!(down.mos.mos > 4.3 && down.mos.mos <= 4.5, "{:?}", down.mos);
    assert!(up.mos.mos < down.mos.mos);
    // 2% random loss on G.711: R = 92.72 - 95 * 2 / 27.1.
    assert!((up.mos.mos - 4.22).abs() < 0.01, "{:?}", up.mos);
    assert_eq!(a.totals.rtp_streams, 2);
    assert!(a.unmatched.is_empty());
    assert_eq!(a.texts[0].len(), 7);
    assert!(a.texts[0][0].as_deref().unwrap().starts_with("INVITE sip:"));

    // Audio export of the clean direction: 100 x 160 samples.
    let id = down.id;
    let key = a.stream_keys[id];
    let wav = stream_wav(Cursor::new(pcap(&answered_call())), key, |_| true).unwrap();
    assert_eq!(&wav[..4], b"RIFF");
    assert_eq!(wav.len(), 44 + 100 * 160 * 2);
}

#[test]
fn missing_ack_and_32_second_bye() {
    let cid = "noack-1@example.com";
    let mut invite = Sip::new(
        "INVITE sip:+15555550101@example.com SIP/2.0",
        cid,
        "1 INVITE",
        CALLER,
    );
    invite.sdp = Some(sdp(CALLER, 40000, "0 101", ""));
    let mut ok = Sip::new("SIP/2.0 200 OK", cid, "1 INVITE", CALLER);
    ok.to_tag = Some("t1");
    ok.sdp = Some(sdp(CALLEE, 50000, "0 101", ""));
    let mut bye = Sip::new(
        "BYE sip:+15555550100@192.0.2.10 SIP/2.0",
        cid,
        "1 BYE",
        CALLEE,
    );
    bye.branch = "z9hG4bK-b";
    bye.to_tag = Some("t1");
    let mut f = vec![(T0, udp(CALLER, 5060, CALLEE, 5060, &invite.build()))];
    // 200 OK at 0.1 s, then retransmitted with T1 doubling up to T2.
    for at in [100, 600, 1600, 3600, 7600, 11600, 15600] {
        f.push((T0 + at * MS, udp(CALLEE, 5060, CALLER, 5060, &ok.build())));
    }
    f.push((
        T0 + 32_100 * MS,
        udp(CALLEE, 5060, CALLER, 5060, &bye.build()),
    ));
    let a = run(&f);
    let c = &a.calls[0];
    assert_eq!(c.summary.retransmissions, 6);
    let texts: Vec<&str> = c.flags.iter().map(|f| f.text.as_str()).collect();
    assert!(
        texts.iter().any(|t| t.contains("never acknowledged")),
        "{texts:?}"
    );
    assert!(
        texts.iter().any(|t| t.contains("32.0 s after the 200 OK")),
        "{texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.contains("6 retransmitted") && t.contains("6 of them 200 OK")),
        "{texts:?}"
    );
    assert_eq!(c.flags[0].severity, "fail");
    assert!(c.messages.iter().filter(|m| m.retransmission).count() == 6);
}

#[test]
fn busy_over_tcp_with_compact_headers_split_segments() {
    let cid = "tcp-1@example.com";
    let mut invite = Sip::new(
        "INVITE sip:+15555550101@example.com SIP/2.0",
        cid,
        "7 INVITE",
        CALLER,
    );
    invite.compact = true;
    invite.sdp = Some(sdp(CALLER, 40000, "0", ""));
    let raw = invite.build();
    let (a, b) = raw.split_at(60);
    let mut busy = Sip::new("SIP/2.0 486 Busy Here", cid, "7 INVITE", CALLER);
    busy.compact = true;
    busy.to_tag = Some("x");
    let busy = busy.build();
    let f = vec![
        (T0, tcp(CALLER, 40123, CALLEE, 5060, 1000, a)),
        // Retransmitted first segment, then the rest.
        (T0 + MS, tcp(CALLER, 40123, CALLEE, 5060, 1000, a)),
        (
            T0 + 2 * MS,
            tcp(CALLER, 40123, CALLEE, 5060, 1000 + a.len() as u32, b),
        ),
        (T0 + 100 * MS, tcp(CALLEE, 5060, CALLER, 40123, 9000, &busy)),
    ];
    let an = run(&f);
    assert_eq!(an.totals.sip_messages, 2);
    let c = &an.calls[0];
    assert_eq!(c.summary.status, "busy");
    assert_eq!(c.summary.code, Some(486));
    assert_eq!(c.messages[0].transport, "TCP");
    assert_eq!(c.messages[0].packet, 3);
    assert_eq!(c.summary.from, "+15555550100");
    assert!(an.texts[0][0].as_deref().unwrap().contains("\r\nl: "));
}

#[test]
fn codec_failure_retransmitted_invite_and_grouping() {
    let mut f = Vec::new();
    for (k, cid) in ["c1@example.com", "c2@example.com", "c3@example.com"]
        .iter()
        .enumerate()
    {
        let mut inv = Sip::new(
            "INVITE sip:+15555550101@example.com SIP/2.0",
            cid,
            "1 INVITE",
            CALLER,
        );
        inv.sdp = Some(sdp(CALLER, 40000 + k as u16 * 2, "18", ""));
        let t = T0 + k as i64 * 10 * SEC;
        f.push((t, udp(CALLER, 5060, CALLEE, 5060, &inv.build())));
        if k == 0 {
            // Same INVITE again after 500 ms (Timer A).
            f.push((t + 500 * MS, udp(CALLER, 5060, CALLEE, 5060, &inv.build())));
            let mut r = Sip::new("SIP/2.0 488 Not Acceptable Here", cid, "1 INVITE", CALLER);
            r.to_tag = Some("n");
            r.extra
                .push("Warning: 304 example.com \"Media type not available\"".into());
            f.push((t + 600 * MS, udp(CALLEE, 5060, CALLER, 5060, &r.build())));
        }
        if k == 1 {
            let c = Sip::new(
                "CANCEL sip:+15555550101@example.com SIP/2.0",
                cid,
                "1 CANCEL",
                CALLER,
            );
            f.push((t + SEC, udp(CALLER, 5060, CALLEE, 5060, &c.build())));
            let mut r = Sip::new("SIP/2.0 487 Request Terminated", cid, "1 INVITE", CALLER);
            r.to_tag = Some("n");
            f.push((
                t + SEC + 5 * MS,
                udp(CALLEE, 5060, CALLER, 5060, &r.build()),
            ));
        }
    }
    // A REGISTER dialog with a 401 then 200.
    let reg = Sip::new(
        "REGISTER sip:example.com SIP/2.0",
        "reg@example.com",
        "1 REGISTER",
        CALLER,
    );
    f.push((T0 + 40 * SEC, udp(CALLER, 5060, CALLEE, 5060, &reg.build())));
    let ok = Sip::new("SIP/2.0 200 OK", "reg@example.com", "1 REGISTER", CALLER);
    f.push((
        T0 + 40 * SEC + MS,
        udp(CALLEE, 5060, CALLER, 5060, &ok.build()),
    ));
    let a = run(&f);
    assert_eq!(a.calls.len(), 4);
    let c0 = &a.calls[0];
    assert_eq!(c0.summary.status, "failed");
    assert_eq!(c0.summary.retransmissions, 1);
    assert!(c0.messages[1].retransmission);
    assert!(
        c0.flags.iter().any(|f| f.severity == "fail"
            && f.text.contains("codec or SDP not accepted")
            && f.text.contains("Warning: 304")),
        "{:?}",
        c0.flags
    );
    assert_eq!(a.calls[1].summary.status, "cancelled");
    assert!(a.calls[1].flags.iter().all(|f| !f.text.contains("487")));
    assert_eq!(a.calls[2].summary.status, "no-answer");
    assert_eq!(a.calls[3].summary.kind, "REGISTER");
    assert_eq!(a.calls[3].summary.status, "ok");
}

#[test]
fn nat_hints_and_one_way_audio() {
    let public = [203, 0, 113, 5];
    let private = "10.0.0.5";
    let cid = "nat@example.com";
    let mut inv = Sip::new(
        "INVITE sip:+15555550101@example.com SIP/2.0",
        cid,
        "1 INVITE",
        public,
    );
    inv.via = format!("{private}:5060");
    inv.contact = format!("{private}:5060");
    inv.sdp = Some(sdp([10, 0, 0, 5], 40000, "0", ""));
    let mut ok = Sip::new("SIP/2.0 200 OK", cid, "1 INVITE", public);
    ok.via = format!("{private}:5060");
    ok.to_tag = Some("z");
    ok.contact = "198.51.100.20:5060".into();
    ok.sdp = Some(sdp(CALLEE, 50000, "0", ""));
    let mut ack = Sip::new("ACK sip:x@198.51.100.20 SIP/2.0", cid, "1 ACK", public);
    ack.via = format!("{private}:5060");
    ack.contact = format!("{private}:5060");
    ack.branch = "z9hG4bK-a";
    let mut bye = Sip::new("BYE sip:x@198.51.100.20 SIP/2.0", cid, "2 BYE", public);
    bye.via = format!("{private}:5060");
    bye.contact = format!("{private}:5060");
    bye.branch = "z9hG4bK-bye";
    let mut f = vec![
        (T0, udp(public, 5060, CALLEE, 5060, &inv.build())),
        (T0 + SEC, udp(CALLEE, 5060, public, 5060, &ok.build())),
        (T0 + SEC + MS, udp(public, 5060, CALLEE, 5060, &ack.build())),
    ];
    // RTP only from the NATed caller toward the callee (public source port).
    f.extend(rtp_run(
        public,
        40000,
        CALLEE,
        50000,
        0x3333,
        T0 + SEC + 50 * MS,
        150,
        &[],
    ));
    f.push((T0 + 5 * SEC, udp(public, 5060, CALLEE, 5060, &bye.build())));
    f.sort_by_key(|x| x.0);
    let a = run(&f);
    let c = &a.calls[0];
    let texts: Vec<&str> = c.flags.iter().map(|f| f.text.as_str()).collect();
    assert!(
        texts
            .iter()
            .any(|t| t.starts_with("Via sent-by 10.0.0.5 is private")),
        "{texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.starts_with("Contact 10.0.0.5 is private")),
        "{texts:?}"
    );
    assert!(
        texts
            .iter()
            .any(|t| t.starts_with("SDP c= 10.0.0.5 is private")),
        "{texts:?}"
    );
    assert!(
        texts.iter().any(|t| t.starts_with("One-way audio")),
        "{texts:?}"
    );
    assert_eq!(c.ended_by.as_deref(), Some("caller (203.0.113.5)"));
    assert_eq!(c.streams.len(), 1);
    assert_eq!(c.streams[0].direction, "to callee");
}

#[test]
fn fragmented_invite_is_reassembled() {
    let cid = "frag@example.com";
    let mut inv = Sip::new(
        "INVITE sip:+15555550101@example.com SIP/2.0",
        cid,
        "1 INVITE",
        CALLER,
    );
    let pad: String = (0..60)
        .map(|i| format!("a=x-pad{i}:{}\r\n", "y".repeat(20)))
        .collect();
    inv.sdp = Some(sdp(CALLER, 40000, "0", &pad));
    let payload = inv.build();
    assert!(payload.len() > 1500);
    // UDP header plus payload, split at 1480 bytes.
    let mut dgram = Vec::new();
    dgram.extend_from_slice(&5060u16.to_be_bytes());
    dgram.extend_from_slice(&5060u16.to_be_bytes());
    dgram.extend_from_slice(&((payload.len() + 8) as u16).to_be_bytes());
    dgram.extend_from_slice(&[0, 0]);
    dgram.extend_from_slice(&payload);
    let (a, b) = dgram.split_at(1480);
    let f = vec![
        // Second fragment first: order must not matter.
        (T0, fragment(CALLER, CALLEE, 77, 1480, false, b)),
        (T0 + MS, fragment(CALLER, CALLEE, 77, 0, true, a)),
    ];
    let an = run(&f);
    assert_eq!(an.totals.sip_messages, 1);
    assert_eq!(an.calls[0].sdp.len(), 1);
    assert_eq!(an.calls[0].sdp[0].offer.media[0].port, 40000);
}

#[test]
fn tls_garbage_and_truncation() {
    let mut f = vec![
        (
            T0,
            tcp(
                CALLER,
                40001,
                CALLEE,
                5061,
                1,
                &[0x17, 3, 3, 0, 4, 1, 2, 3, 4],
            ),
        ),
        (
            T0 + MS,
            tcp(CALLEE, 5061, CALLER, 40001, 1, &[0x17, 3, 3, 0, 2, 9, 9]),
        ),
        (
            T0 + 2 * MS,
            udp(
                CALLER,
                5060,
                CALLEE,
                5060,
                b"\x00\x01garbage that is not sip",
            ),
        ),
        (T0 + 3 * MS, udp(CALLER, 5060, CALLEE, 5060, b"\r\n\r\n")),
        (
            T0 + 4 * MS,
            udp(
                CALLER,
                5070,
                CALLEE,
                5070,
                b"OPTIONS sip:x SIP/2.0\r\nbroken\r\n\r\n",
            ),
        ),
        (
            T0 + 5 * MS,
            tcp(
                CALLER,
                40002,
                CALLEE,
                5060,
                1,
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ),
        ),
    ];
    // Random UDP payloads to and from 5060 and RTP-looking ports.
    let mut x: u32 = 0x9e37_79b9;
    for i in 0..300 {
        let p: Vec<u8> = (0..(x % 400))
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x & 0xff) as u8
            })
            .collect();
        let port = if i % 2 == 0 { 5060 } else { 30000 + (i as u16) };
        f.push((T0 + (10 + i) * MS, udp(CALLER, port, CALLEE, port, &p)));
        f.push((
            T0 + (10 + i) * MS,
            tcp(CALLER, 40003, CALLEE, 5060, i as u32 * 400, &p),
        ));
    }
    let a = run(&f);
    assert_eq!(a.totals.tls_packets, 2);
    assert_eq!(a.totals.tls_flows, 1);
    assert!(a.totals.sip_malformed >= 2);
    assert!(a.calls.is_empty());

    // A real call cut at every length never panics.
    let bytes = pcap(&answered_call());
    for n in (0..bytes.len()).step_by(97) {
        let _ = analyze(Cursor::new(bytes[..n].to_vec()), |_| true);
    }
}

#[test]
fn private_ranges() {
    for (ip, p) in [
        ("10.1.2.3", true),
        ("172.16.0.1", true),
        ("192.168.1.1", true),
        ("100.64.0.1", true),
        ("169.254.1.1", true),
        ("fd00::1", true),
        ("fe80::1", true),
        ("203.0.113.5", false),
        ("2001:db8::1", false),
    ] {
        assert_eq!(is_private(&ip.parse().unwrap()), p, "{ip}");
    }
}
