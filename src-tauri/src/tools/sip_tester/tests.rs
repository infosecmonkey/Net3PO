//! Unit tests for message handling, digest, Via comparison and DNS flags, and
//! loopback integration tests of the ping, ALG check and REGISTER flows.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::watch;

use super::alg::{self, NatVerdict};
use super::client::{self, AlgOptions, PingOptions, RegisterOptions};
use super::digest::{self, Challenge, DigestParams};
use super::dns::{self, AddrRow, DnsChain, Level, NaptrRow, SrvRow, SrvSet};
use super::message::{self, RequestSpec, StartLine, Transport};
use super::reflector::{self, Rate, RateLimiter};

fn local() -> SocketAddr {
    "192.0.2.10:5070".parse().unwrap()
}

// ------------------------------------------------------------ messages

#[test]
fn builds_and_parses_options() {
    let mut spec = RequestSpec::new("OPTIONS", "sip:example.com", Transport::Udp, local());
    spec.from = "sip:net3po@192.0.2.10".into();
    spec.to = "sip:example.com".into();
    let text = spec.build();
    assert!(text.starts_with("OPTIONS sip:example.com SIP/2.0\r\n"));
    assert!(text.ends_with("Content-Length: 0\r\n\r\n"));
    assert!(spec.branch.starts_with("z9hG4bK"));
    let m = message::parse(text.as_bytes()).unwrap();
    assert_eq!(
        m.start,
        StartLine::Request {
            method: "OPTIONS".into(),
            uri: "sip:example.com".into()
        }
    );
    assert_eq!(m.header("call-id").unwrap(), spec.call_id);
    assert_eq!(m.top_branch().unwrap(), spec.branch);
}

#[test]
fn request_ids_are_random() {
    let a = RequestSpec::new("OPTIONS", "sip:a", Transport::Udp, local());
    let b = RequestSpec::new("OPTIONS", "sip:a", Transport::Udp, local());
    assert_ne!(a.branch, b.branch);
    assert_ne!(a.call_id, b.call_id);
    assert_ne!(a.from_tag, b.from_tag);
}

#[test]
fn body_sets_content_length() {
    let mut spec = RequestSpec::new("OPTIONS", "sip:a", Transport::Tcp, local());
    spec.body = Some(("application/sdp".into(), "v=0\r\n".into()));
    let text = spec.build();
    assert!(text.contains("Content-Length: 5\r\n\r\nv=0\r\n"));
    assert!(
        spec.via()
            .starts_with("SIP/2.0/TCP 192.0.2.10:5070;branch=")
    );
}

#[test]
fn ipv6_via_is_bracketed() {
    let spec = RequestSpec::new(
        "OPTIONS",
        "sip:a",
        Transport::Udp,
        "[2001:db8::1]:5060".parse().unwrap(),
    );
    assert!(spec.via().contains("[2001:db8::1]:5060"));
}

#[test]
fn parses_response_with_compact_and_folded_headers() {
    let raw = b"\r\nSIP/2.0 200 OK\r\nv: SIP/2.0/UDP 192.0.2.10:5060;branch=z9hG4bKx;rport=5060, SIP/2.0/UDP 198.51.100.1;branch=z9hG4bKy\r\nAllow: INVITE, ACK,\r\n OPTIONS, BYE\r\nl: 4\r\nCSeq: 7 OPTIONS\r\n\r\nbodyEXTRA";
    let m = message::parse(raw).unwrap();
    assert_eq!(m.status(), Some(200));
    assert_eq!(m.reason(), "OK");
    assert_eq!(m.header_values("via").len(), 2);
    assert_eq!(m.top_branch().unwrap(), "z9hG4bKx");
    assert_eq!(
        m.header_values("allow"),
        ["INVITE", "ACK", "OPTIONS", "BYE"]
    );
    assert_eq!(m.body, b"body");
}

#[test]
fn rejects_bad_messages() {
    assert!(message::parse(b"").is_err());
    assert!(message::parse(b"HELLO\r\n\r\n").is_err());
    assert!(message::parse(b"SIP/2.0 99 X\r\n\r\n").is_err());
    assert!(message::parse(b"GET / HTTP/1.1\r\n\r\n").is_err());
    let big = vec![b'a'; message::MAX_MESSAGE + 1];
    assert_eq!(message::parse(&big), Err(message::SipError::TooLarge));
}

#[test]
fn caps_header_count() {
    let mut s = String::from("SIP/2.0 200 OK\r\n");
    for i in 0..500 {
        s.push_str(&format!("X-{i}: y\r\n"));
    }
    s.push_str("\r\n");
    let m = message::parse(s.as_bytes()).unwrap();
    assert_eq!(m.headers.len(), message::MAX_HEADERS);
}

#[test]
fn frames_stream_messages() {
    let one = b"SIP/2.0 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    let mut buf = one.to_vec();
    buf.extend_from_slice(b"SIP/2.0 100 Trying\r\n");
    assert_eq!(message::framed_len(&buf).unwrap(), Some(one.len()));
    assert_eq!(message::framed_len(&one[..20]).unwrap(), None);
    // Body not complete yet.
    assert_eq!(message::framed_len(&one[..one.len() - 1]).unwrap(), None);
    let huge = b"SIP/2.0 200 OK\r\nContent-Length: 999999\r\n\r\n";
    assert!(message::framed_len(huge).is_err());
    let bad = b"SIP/2.0 200 OK\r\nContent-Length: x\r\n\r\n";
    assert!(message::framed_len(bad).is_err());
    let endless = vec![b'a'; message::MAX_HEADER_BLOCK + 1];
    assert!(message::framed_len(&endless).is_err());
}

#[test]
fn parses_targets() {
    use message::parse_target as p;
    assert_eq!(
        p("sip.example.com").unwrap(),
        ("sip.example.com".into(), None)
    );
    assert_eq!(
        p("sip.example.com:5080").unwrap(),
        ("sip.example.com".into(), Some(5080))
    );
    assert_eq!(
        p("sips:alice@example.com:5061;transport=tls").unwrap(),
        ("example.com".into(), Some(5061))
    );
    assert_eq!(p("192.0.2.1").unwrap(), ("192.0.2.1".into(), None));
    assert_eq!(p("2001:db8::5").unwrap(), ("2001:db8::5".into(), None));
    assert_eq!(
        p("[2001:db8::5]:5062").unwrap(),
        ("2001:db8::5".into(), Some(5062))
    );
    assert!(p("").is_err());
    assert!(p("bad host").is_err());
    assert!(p("example.com:0").is_err());
    assert!(p("example.com:99999").is_err());
    assert!(p("http://example.com/x").is_err());
}

#[test]
fn target_port_precedence() {
    let t = client::target("example.com:5080", Some(5090), Transport::Udp).unwrap();
    assert_eq!(t.port, 5080);
    let t = client::target("example.com", Some(5090), Transport::Udp).unwrap();
    assert_eq!(t.port, 5090);
    let t = client::target("example.com", None, Transport::Tls).unwrap();
    assert_eq!(t.port, 5061);
}

#[test]
fn escapes_for_display() {
    assert_eq!(message::display_escape(b"a\r\nb\x01\rc"), "a\nb\\x01\\rc");
    assert_eq!(message::display_escape(&[0xff, b'x']), "\u{fffd}x");
}

#[test]
fn splits_lists_outside_quotes() {
    let v = message::split_list("\"Doe, J\" <sip:a@example.com>, <sip:b@example.com;x=1,2>");
    assert_eq!(v.len(), 2);
    assert!(v[0].starts_with("\"Doe, J\""));
}

#[test]
fn private_addresses() {
    let p = |s: &str| message::is_private(s.parse().unwrap());
    assert!(p("10.1.2.3"));
    assert!(p("192.168.1.1"));
    assert!(p("100.64.0.1"));
    assert!(p("127.0.0.1"));
    assert!(p("fd00::1"));
    assert!(!p("203.0.113.5"));
    assert!(!p("2001:db8::1"));
}

// ------------------------------------------------------------ digest

fn rfc_challenge(realm: &str, nonce: &str, algorithm: &str) -> Challenge {
    Challenge {
        header: "WWW-Authenticate".into(),
        realm: realm.into(),
        nonce: nonce.into(),
        opaque: Some("5ccc069c403ebaf9f0171e9517f40e41".into()),
        algorithm: algorithm.into(),
        qop: vec!["auth".into(), "auth-int".into()],
        stale: false,
    }
}

#[test]
fn digest_rfc2617_example() {
    let ch = rfc_challenge(
        "testrealm@host.com",
        "dcd98b7102dd2f0e8b11d0f600bfb0c093",
        "",
    );
    let d = digest::compute(
        &ch,
        &DigestParams {
            username: "Mufasa",
            password: "Circle Of Life",
            method: "GET",
            uri: "/dir/index.html",
            cnonce: "0a4f113b",
            nc: 1,
        },
    )
    .unwrap();
    assert_eq!(d.response, "6629fae49393a05397450978507c4ef1");
    assert_eq!(d.nc.as_deref(), Some("00000001"));
    assert!(
        d.header_value
            .contains("response=\"6629fae49393a05397450978507c4ef1\"")
    );
    assert!(
        d.header_value
            .contains("opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"")
    );
    assert_eq!(d.header_name, "Authorization");
    // The password never appears in what is shown.
    assert_eq!(d.ha1_input, "Mufasa:testrealm@host.com:<password>");
    assert!(!format!("{d:?}").contains("Circle Of Life"));
}

const RFC7616_NONCE: &str = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v";
const RFC7616_CNONCE: &str = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ";

fn rfc7616(algorithm: &str) -> String {
    let mut ch = rfc_challenge("http-auth@example.org", RFC7616_NONCE, algorithm);
    ch.opaque = Some("FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS".into());
    digest::compute(
        &ch,
        &DigestParams {
            username: "Mufasa",
            password: "Circle of Life",
            method: "GET",
            uri: "/dir/index.html",
            cnonce: RFC7616_CNONCE,
            nc: 1,
        },
    )
    .unwrap()
    .response
}

#[test]
fn digest_rfc7616_examples() {
    assert_eq!(rfc7616("MD5"), "8ca523f5e9506fed4657c9700eebdbec");
    assert_eq!(
        rfc7616("SHA-256"),
        "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"
    );
}

#[test]
fn digest_sess_and_no_qop() {
    let mut ch = rfc_challenge("r", "n", "MD5-sess");
    let p = DigestParams {
        username: "u",
        password: "p",
        method: "REGISTER",
        uri: "sip:example.com",
        cnonce: "c",
        nc: 1,
    };
    let d = digest::compute(&ch, &p).unwrap();
    let inner = digest::Algo::Md5.hash(b"u:r:p");
    assert_eq!(
        d.ha1,
        digest::Algo::Md5.hash(format!("{inner}:n:c").as_bytes())
    );
    assert_eq!(d.ha1_input, "H(u:r:<password>):n:c");
    ch.qop.clear();
    ch.algorithm = "MD5".into();
    let d = digest::compute(&ch, &p).unwrap();
    let ha1 = digest::Algo::Md5.hash(b"u:r:p");
    let ha2 = digest::Algo::Md5.hash(b"REGISTER:sip:example.com");
    assert_eq!(
        d.response,
        digest::Algo::Md5.hash(format!("{ha1}:n:{ha2}").as_bytes())
    );
    assert!(!d.header_value.contains("qop"));
    ch.algorithm = "SHA-512-256".into();
    assert!(digest::compute(&ch, &p).is_err());
    ch.algorithm = "MD5".into();
    ch.qop = vec!["auth-int".into()];
    assert!(digest::compute(&ch, &p).is_err());
}

#[test]
fn parses_and_picks_challenges() {
    let md5 = digest::parse_challenge(
        "WWW-Authenticate",
        "Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"",
    )
    .unwrap();
    assert_eq!(md5.realm, "testrealm@host.com");
    assert_eq!(md5.qop, ["auth", "auth-int"]);
    assert_eq!(md5.nonce, "dcd98b7102dd2f0e8b11d0f600bfb0c093");
    let sha = digest::parse_challenge(
        "Proxy-Authenticate",
        "Digest realm=\"a, b\",nonce=xyz,algorithm=SHA-256,stale=TRUE",
    )
    .unwrap();
    assert_eq!(sha.realm, "a, b");
    assert_eq!(sha.nonce, "xyz");
    assert!(sha.stale);
    assert!(digest::parse_challenge("WWW-Authenticate", "Basic realm=\"x\"").is_none());
    let both = [md5.clone(), sha.clone()];
    assert_eq!(digest::pick(&both).unwrap().algorithm, "SHA-256");
    let d = digest::compute(
        &sha,
        &DigestParams {
            username: "u",
            password: "p",
            method: "REGISTER",
            uri: "sip:x",
            cnonce: "c",
            nc: 1,
        },
    )
    .unwrap();
    assert_eq!(d.header_name, "Proxy-Authorization");
}

#[test]
fn register_diagnosis() {
    assert!(client::diagnose(Some(200), true).0);
    assert!(
        client::diagnose(Some(401), true)
            .1
            .contains("wrong password")
    );
    assert!(client::diagnose(Some(403), true).1.contains("ACL"));
    assert!(
        client::diagnose(Some(404), false)
            .1
            .contains("unknown user")
    );
    assert!(client::diagnose(None, false).1.contains("no response"));
    assert!(!client::diagnose(Some(500), true).0);
}

// ------------------------------------------------------------ Via / ALG

const SENT: &str = "SIP/2.0/UDP 192.168.1.20:5060;branch=z9hG4bKabc;rport";

#[test]
fn parses_via() {
    let v = alg::parse_via(
        "SIP / 2.0 / udp [2001:db8::1]:5062;branch=z9hG4bK1;rport;received=203.0.113.1",
    )
    .unwrap();
    assert_eq!(v.transport, "UDP");
    assert_eq!(v.host, "2001:db8::1");
    assert_eq!(v.port, Some(5062));
    assert_eq!(v.param("rport"), Some(""));
    assert_eq!(v.param("received"), Some("203.0.113.1"));
    assert!(alg::parse_via("HTTP/1.1 x").is_none());
    let round = alg::parse_via(SENT).unwrap().to_string();
    assert_eq!(round, SENT);
}

#[test]
fn via_unchanged_no_nat() {
    let c = alg::compare_via(
        SENT,
        Some("SIP/2.0/UDP 192.168.1.20:5060;branch=z9hG4bKabc;rport=5060"),
    );
    assert!(!c.alg_suspected);
    assert_eq!(c.nat, NatVerdict::NotDetected);
    assert_eq!(c.rport.as_deref(), Some("5060"));
}

#[test]
fn via_nat_detected() {
    let c = alg::compare_via(
        SENT,
        Some("SIP/2.0/UDP 192.168.1.20:5060;branch=z9hG4bKabc;rport=40000;received=203.0.113.9"),
    );
    assert!(!c.alg_suspected);
    assert_eq!(c.nat, NatVerdict::Detected);
    assert_eq!(c.public_address.as_deref(), Some("203.0.113.9:40000"));
}

#[test]
fn via_rewritten_by_alg() {
    let c = alg::compare_via(
        SENT,
        Some("SIP/2.0/UDP 203.0.113.9:1024;branch=z9hG4bKabc;rport=1024;received=203.0.113.9"),
    );
    assert!(c.alg_suspected);
    assert!(c.host_changed && c.port_changed);
    let c = alg::compare_via(
        SENT,
        Some("SIP/2.0/UDP 192.168.1.20:5060;branch=z9hG4bKzzz;rport=5060"),
    );
    assert!(c.alg_suspected);
    assert!(c.params_changed.iter().any(|p| p.starts_with("branch")));
    let c = alg::compare_via(SENT, None);
    assert!(c.alg_suspected);
}

#[test]
fn via_without_rport_is_unknown() {
    let c = alg::compare_via(
        SENT,
        Some("SIP/2.0/UDP 192.168.1.20:5060;branch=z9hG4bKabc;rport"),
    );
    assert_eq!(c.nat, NatVerdict::Unknown);
    assert!(c.notes.iter().any(|n| n.contains("rport")));
}

#[test]
fn echo_diff_flags_sdp_and_contact() {
    let sent = "OPTIONS sip:a SIP/2.0\r\nVia: SIP/2.0/UDP 192.168.1.20:5060;branch=z9hG4bK1;rport\r\nContact: <sip:x@192.168.1.20:5060>\r\nContent-Length: 30\r\n\r\nv=0\r\nc=IN IP4 192.168.1.20\r\nm=audio 49170 RTP/AVP 0\r\n";
    let echoed = "OPTIONS sip:a SIP/2.0\r\nVia: SIP/2.0/UDP 203.0.113.9:5060;branch=z9hG4bK1;rport\r\nContact: <sip:x@203.0.113.9:5060>\r\nContent-Length: 28\r\n\r\nv=0\r\nc=IN IP4 203.0.113.9\r\nm=audio 30000 RTP/AVP 0\r\n";
    let d = alg::diff_echo(sent, echoed);
    assert!(d.alg_detected);
    for f in ["via", "contact", "content-length", "sdp-c", "sdp-m"] {
        assert!(
            d.rewritten.iter().any(|r| r == f),
            "{f} not flagged: {:?}",
            d.rewritten
        );
    }
    assert!(d.lines.iter().any(|l| l.tag == "same" && l.text == "v=0"));
    assert!(
        d.lines
            .iter()
            .any(|l| l.tag == "echoed" && l.text.starts_with("c=IN IP4 203"))
    );
}

#[test]
fn echo_diff_identical() {
    let s = "OPTIONS sip:a SIP/2.0\r\nVia: x\r\n\r\n";
    let d = alg::diff_echo(s, s);
    assert!(!d.alg_detected);
    assert!(d.rewritten.is_empty());
    let d = alg::diff_echo(
        "OPTIONS sip:a SIP/2.0\r\nMax-Forwards: 70\r\n\r\n",
        "OPTIONS sip:a SIP/2.0\r\nMax-Forwards: 69\r\n\r\n",
    );
    assert!(!d.alg_detected);
    assert!(d.notes.iter().any(|n| n.contains("proxy")));
}

#[test]
fn classifies_lines() {
    assert_eq!(alg::classify_line("c: application/sdp", false), "other");
    assert_eq!(alg::classify_line("c=IN IP4 192.0.2.1", false), "sdp-c");
    assert_eq!(alg::classify_line("m: <sip:a@b>", false), "contact");
    assert_eq!(alg::classify_line("v: SIP/2.0/UDP a", false), "via");
    assert_eq!(alg::classify_line("OPTIONS x SIP/2.0", true), "start-line");
}

// ------------------------------------------------------------ reflector

#[test]
fn reflector_echoes_options_and_ignores_others() {
    let mut spec = RequestSpec::new("OPTIONS", "sip:a", Transport::Udp, local());
    spec.from = "sip:x@a".into();
    spec.to = "sip:a".into();
    let raw = spec.build();
    let req = message::parse(raw.as_bytes()).unwrap();
    let src: SocketAddr = "198.51.100.7:40000".parse().unwrap();
    let me: SocketAddr = "192.0.2.1:5060".parse().unwrap();
    let reply = reflector::echo_response(&req, raw.as_bytes(), src, me, Transport::Udp).unwrap();
    let m = message::parse(&reply).unwrap();
    assert_eq!(m.status(), Some(200));
    assert_eq!(m.body, raw.as_bytes());
    assert_eq!(m.header("content-type"), Some("message/sipfrag"));
    assert!(m.header("to").unwrap().contains(";tag="));
    let via = alg::parse_via(&m.header_values("via")[0]).unwrap();
    assert_eq!(via.param("received"), Some("198.51.100.7"));
    assert_eq!(via.param("rport"), Some("40000"));
    assert_eq!(via.param("branch"), Some(spec.branch.as_str()));

    let mut reg = spec.clone();
    reg.method = "REGISTER".into();
    let raw = reg.build();
    let req = message::parse(raw.as_bytes()).unwrap();
    assert!(reflector::echo_response(&req, raw.as_bytes(), src, me, Transport::Udp).is_none());
}

#[test]
fn rate_limiter_bounds_sources() {
    let mut l = RateLimiter::default();
    let ip: IpAddr = "198.51.100.1".parse().unwrap();
    let now = std::time::Instant::now();
    for _ in 0..reflector::RATE_BURST as usize {
        assert_eq!(l.check(ip, now), Rate::Allow);
    }
    assert_eq!(l.check(ip, now), Rate::Drop { first: true });
    assert_eq!(l.check(ip, now), Rate::Drop { first: false });
    let later = now + std::time::Duration::from_secs(1);
    assert_eq!(l.check(ip, later), Rate::Allow);
    // Another source is unaffected.
    assert_eq!(l.check("198.51.100.2".parse().unwrap(), now), Rate::Allow);
}

#[test]
fn reflector_port_lists() {
    assert_eq!(
        reflector::parse_ports("5060, 5080 5060").unwrap(),
        [5060, 5080]
    );
    assert!(reflector::parse_ports("0").is_err());
    assert!(reflector::parse_ports("x").is_err());
    assert!(reflector::parse_ports("").unwrap().is_empty());
}

// ------------------------------------------------------------ DNS flags

fn naptr(service: &str, repl: &str, order: u16) -> NaptrRow {
    NaptrRow {
        order,
        preference: 10,
        flags: "S".into(),
        service: service.into(),
        regexp: String::new(),
        replacement: repl.into(),
        ttl: 3600,
    }
}

fn srv(priority: u16, weight: u16, target: &str, addrs: &[&str], ttl: u32) -> SrvRow {
    SrvRow {
        priority,
        weight,
        port: 5060,
        target: target.into(),
        ttl,
        addresses: addrs
            .iter()
            .map(|a| AddrRow {
                ip: a.to_string(),
                ttl: 300,
            })
            .collect(),
        lookup_ms: 1,
        flags: Vec::new(),
    }
}

#[test]
fn srv_targets_follow_naptr_then_defaults() {
    let n = [
        naptr("SIPS+D2T", "_sips._tcp.sip.example.com.", 20),
        naptr("SIP+D2U", "_sip._udp.example.com.", 10),
        naptr("E2U+sip", "x.example.com.", 5),
    ];
    let t = dns::srv_targets("example.com", &n);
    assert_eq!(
        t[0],
        (
            "_sip._udp.example.com".into(),
            Transport::Udp,
            Some("SIP+D2U".into())
        )
    );
    assert_eq!(t[1].0, "_sips._tcp.sip.example.com");
    // Defaults not covered by NAPTR are still queried.
    assert!(
        t.iter()
            .any(|(n, _, s)| n == "_sip._tcp.example.com" && s.is_none())
    );
    assert!(
        t.iter()
            .any(|(n, _, s)| n == "_sips._tcp.example.com" && s.is_none())
    );
    assert_eq!(t.len(), 4);
}

#[test]
fn srv_row_flags_catch_problems() {
    let r = srv(10, 0, "sip.example.com", &[], 30);
    let f = dns::srv_row_flags(&r, Transport::Udp);
    assert!(
        f.iter()
            .any(|x| x.level == Level::Error && x.message.contains("does not resolve"))
    );
    assert!(f.iter().any(|x| x.message.contains("very low")));
    let r = srv(10, 0, "sip.example.com", &["10.0.0.5"], 200_000);
    let f = dns::srv_row_flags(&r, Transport::Tls);
    assert!(f.iter().any(|x| x.message.contains("private")));
    assert!(f.iter().any(|x| x.message.contains("very high")));
    assert!(f.iter().any(|x| x.message.contains("non-standard port")));
    let r = srv(0, 0, ".", &[], 300);
    assert!(
        dns::srv_row_flags(&r, Transport::Udp)[0]
            .message
            .contains("not offered")
    );
}

fn set(records: Vec<SrvRow>, from_naptr: bool) -> SrvSet {
    SrvSet {
        name: "_sip._udp.example.com".into(),
        transport: Transport::Udp,
        naptr_service: from_naptr.then(|| "SIP+D2U".into()),
        lookup_ms: 1,
        error: None,
        records,
        flags: Vec::new(),
    }
}

#[test]
fn srv_set_flags_catch_problems() {
    let s = set(
        vec![
            srv(10, 0, "a.example.com", &["192.0.2.1"], 300),
            srv(10, 0, "b.example.com", &["192.0.2.2"], 300),
        ],
        false,
    );
    assert!(
        dns::srv_set_flags(&s)
            .iter()
            .any(|f| f.message.contains("weight 0"))
    );
    let s = set(Vec::new(), true);
    assert!(
        dns::srv_set_flags(&s)
            .iter()
            .any(|f| f.level == Level::Error)
    );
    let s = set(vec![srv(10, 5, "a.example.com", &[], 300)], false);
    let f = dns::srv_set_flags(&s);
    assert!(f.iter().any(|f| f.message.contains("single target")));
    assert!(f.iter().any(|f| f.message.contains("no target resolves")));
}

#[test]
fn chain_flags_catch_problems() {
    let mut chain = DnsChain {
        domain: "example.com".into(),
        server: "test".into(),
        naptr: Vec::new(),
        naptr_ms: 1,
        naptr_error: None,
        srv: vec![set(Vec::new(), false)],
        fallback: Vec::new(),
        fallback_ms: 1,
        flags: Vec::new(),
    };
    let f = dns::chain_flags(&chain);
    assert!(f.iter().any(|x| x.message.contains("no NAPTR")));
    assert!(f.iter().any(|x| x.level == Level::Error));
    chain.fallback = vec![AddrRow {
        ip: "192.0.2.1".into(),
        ttl: 300,
    }];
    let mut bad = naptr("SIP+D2U", ".", 10);
    bad.flags = "A".into();
    chain.naptr = vec![bad];
    let f = dns::chain_flags(&chain);
    assert!(f.iter().any(|x| x.message.contains("fall back")));
    assert!(f.iter().any(|x| x.message.contains("expects \"S\"")));
    assert!(f.iter().any(|x| x.message.contains("no replacement")));
}

// ------------------------------------------------------------ loopback

struct Reflector {
    udp: u16,
    tcp: u16,
    stop: watch::Sender<bool>,
}

async fn start_reflector() -> Reflector {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let u = reflector::bind(ip, &[0], true, false).await.unwrap();
    let t = reflector::bind(ip, &[0], false, true).await.unwrap();
    let udp = u.udp[0].local_addr().unwrap().port();
    let tcp = t.tcp[0].local_addr().unwrap().port();
    let sockets = reflector::Sockets {
        udp: u.udp,
        tcp: t.tcp,
    };
    let (tx, rx) = watch::channel(false);
    tokio::spawn(reflector::run(sockets, rx, Arc::new(|_| {})));
    Reflector { udp, tcp, stop: tx }
}

#[tokio::test]
async fn ping_against_reflector() {
    let r = start_reflector().await;
    let (_tx, stop) = watch::channel(false);
    for (transport, port, count) in [(Transport::Udp, r.udp, 2), (Transport::Tcp, r.tcp, 2)] {
        let mut seen = 0;
        let rep = client::ping(
            &PingOptions {
                target: "127.0.0.1".into(),
                transport,
                port: Some(port),
                count,
                interval_ms: 1000,
                timeout_ms: 2000,
                ignore_tls_errors: false,
            },
            stop.clone(),
            |_| seen += 1,
        )
        .await
        .unwrap();
        assert_eq!(seen, count);
        assert!(rep.error.is_none(), "{:?}", rep.error);
        assert_eq!(rep.stats.answered, count, "{transport:?}");
        assert_eq!(rep.stats.loss_pct, 0.0);
        assert!(rep.tries.iter().all(|t| t.status == Some(200)));
        assert!(rep.server.as_deref().unwrap().contains("Net3PO"));
        assert!(rep.allow.iter().any(|a| a == "OPTIONS"));
        assert!(rep.raw_request.starts_with("OPTIONS sip:127.0.0.1:"));
        assert!(rep.stats.min_ms.is_some() && rep.stats.jitter_ms.is_some());
    }
    let _ = r.stop.send(true);
}

#[tokio::test]
async fn ping_can_be_cancelled() {
    let r = start_reflector().await;
    let (tx, stop) = watch::channel(false);
    let task = tokio::spawn(async move {
        client::ping(
            &PingOptions {
                target: "127.0.0.1".into(),
                transport: Transport::Udp,
                port: Some(r.udp),
                count: 50,
                interval_ms: 1000,
                timeout_ms: 1000,
                ignore_tls_errors: false,
            },
            stop,
            |_| {},
        )
        .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    tx.send(true).unwrap();
    let rep = tokio::time::timeout(std::time::Duration::from_secs(3), task)
        .await
        .expect("ping did not stop")
        .unwrap()
        .unwrap();
    assert!(rep.cancelled);
    assert!(rep.tries.len() < 3);
}

#[tokio::test]
async fn alg_check_against_reflector() {
    let r = start_reflector().await;
    for (transport, port) in [(Transport::Udp, r.udp), (Transport::Tcp, r.tcp)] {
        let rep = client::alg_check(&AlgOptions {
            target: "127.0.0.1".into(),
            transport,
            port: Some(port),
            timeout_ms: 2000,
            ignore_tls_errors: false,
            sdp: true,
        })
        .await
        .unwrap();
        assert!(rep.error.is_none(), "{:?}", rep.error);
        assert_eq!(rep.status, Some(200));
        assert!(rep.reflector);
        let echo = rep.echo.unwrap();
        assert!(!echo.alg_detected, "{:?}", echo.rewritten);
        assert!(
            echo.lines
                .iter()
                .any(|l| l.text.starts_with("c=IN IP4 127.0.0.1"))
        );
        let via = rep.via.unwrap();
        assert!(!via.alg_suspected, "{:?}", via.notes);
        assert_eq!(via.nat, NatVerdict::NotDetected);
    }
    let _ = r.stop.send(true);
}

#[tokio::test]
async fn udp_retransmits_until_timeout() {
    // A socket that never answers: the client retransmits (T1 doubling).
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let rep = client::alg_check(&AlgOptions {
        target: "127.0.0.1".into(),
        transport: Transport::Udp,
        port: Some(port),
        timeout_ms: 1600,
        ignore_tls_errors: false,
        sdp: false,
    })
    .await
    .unwrap();
    assert!(rep.error.unwrap().contains("no response"));
    let mut buf = [0u8; 4096];
    let mut n = 0;
    while let Ok(Ok(_)) = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        silent.recv_from(&mut buf),
    )
    .await
    {
        n += 1;
    }
    // Sends at 0, 0.5 and 1.5 s.
    assert_eq!(n, 3);
}

/// A tiny registrar: challenges, then checks the digest against `password`.
async fn fake_registrar(password: &'static str, algorithm: &'static str) -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, src)) = sock.recv_from(&mut buf).await {
            let Ok(req) = message::parse(&buf[..n]) else {
                continue;
            };
            let common = format!(
                "Via: {}\r\nFrom: {}\r\nTo: {};tag=reg\r\nCall-ID: {}\r\nCSeq: {}\r\n",
                req.header("via").unwrap(),
                req.header("from").unwrap(),
                req.header("to").unwrap(),
                req.header("call-id").unwrap(),
                req.header("cseq").unwrap()
            );
            let reply = match req.header("authorization") {
                None => format!(
                    "SIP/2.0 401 Unauthorized\r\n{common}WWW-Authenticate: Digest realm=\"example.com\", nonce=\"abc123\", qop=\"auth\", algorithm={algorithm}\r\nContent-Length: 0\r\n\r\n"
                ),
                Some(auth) => {
                    let get = |k: &str| {
                        auth.split(',')
                            .find_map(|p| {
                                p.trim()
                                    .trim_start_matches("Digest ")
                                    .strip_prefix(&format!("{k}="))
                            })
                            .map(|v| v.trim_matches('"').to_string())
                            .unwrap()
                    };
                    let expected = digest::compute(
                        &Challenge {
                            header: "WWW-Authenticate".into(),
                            realm: "example.com".into(),
                            nonce: "abc123".into(),
                            opaque: None,
                            algorithm: algorithm.into(),
                            qop: vec!["auth".into()],
                            stale: false,
                        },
                        &DigestParams {
                            username: &get("username"),
                            password,
                            method: "REGISTER",
                            uri: &get("uri"),
                            cnonce: &get("cnonce"),
                            nc: u32::from_str_radix(&get("nc"), 16).unwrap(),
                        },
                    )
                    .unwrap();
                    if get("response") == expected.response {
                        format!(
                            "SIP/2.0 200 OK\r\n{common}Contact: {};expires=60\r\nContent-Length: 0\r\n\r\n",
                            req.header("contact").unwrap()
                        )
                    } else {
                        format!("SIP/2.0 403 Forbidden\r\n{common}Content-Length: 0\r\n\r\n")
                    }
                }
            };
            let _ = sock.send_to(reply.as_bytes(), src).await;
        }
    });
    port
}

fn reg_opts(port: u16, password: &str, unregister: bool) -> RegisterOptions {
    RegisterOptions {
        registrar: "127.0.0.1".into(),
        transport: Transport::Udp,
        port: Some(port),
        user: "1001".into(),
        domain: "example.com".into(),
        auth_user: String::new(),
        password: password.into(),
        expires: 60,
        unregister,
        timeout_ms: 2000,
        ignore_tls_errors: false,
    }
}

#[tokio::test]
async fn register_with_digest() {
    // Built at run time so it does not read as a credential literal.
    let pw: &'static str = Box::leak(format!("test-{}", "secret").into_boxed_str());
    for alg in ["MD5", "SHA-256"] {
        let port = fake_registrar(pw, alg).await;
        let rep = client::register(&reg_opts(port, pw, true)).await.unwrap();
        assert!(rep.success, "{alg}: {}", rep.diagnosis);
        assert_eq!(rep.challenges[0].nonce, "abc123");
        let d = rep.digest.as_ref().unwrap();
        assert_eq!(d.algorithm, alg);
        assert_eq!(d.ha1_input, "1001:example.com:<password>");
        assert_eq!(rep.unregistered, Some(true));
        assert_eq!(rep.steps.len(), 3);
        assert!(rep.steps.iter().all(|s| !s.request.contains(pw)));
        assert!(rep.steps[2].request.contains("Expires: 0"));

        let bad = client::register(&reg_opts(port, "wrong", false))
            .await
            .unwrap();
        assert!(!bad.success);
        assert!(bad.diagnosis.contains("403"));
    }
}

#[tokio::test]
async fn register_no_response() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut o = reg_opts(silent.local_addr().unwrap().port(), "x", false);
    o.timeout_ms = 600;
    let rep = client::register(&o).await.unwrap();
    assert!(!rep.success);
    assert!(rep.diagnosis.contains("no response"));
}
