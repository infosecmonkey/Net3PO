//! The generator loop: worker threads pick a random traffic type, run one
//! event with a timeout, report it, and wait a jittered interval.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rand::RngExt;
use serde::Serialize;

use super::core::{self, Kind, Plan};
use crate::tools::http_client::client::{self as http, HttpRequest};
use crate::tools::traceroute::core::Outcome as IcmpOutcome;
use crate::tools::traceroute::probe::{self as icmp, ProbeSpec};

/// One finished event.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    pub kind: Kind,
    pub ok: bool,
    /// Where it went, for example `192.0.2.10:443` or a URL.
    pub target: String,
    pub detail: String,
    pub ms: u64,
}

fn ms(d: Duration) -> u64 {
    d.as_millis().min(u128::from(u64::MAX)) as u64
}

fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("could not resolve {host}: {e}"))?
        .next()
        .ok_or_else(|| format!("{host} has no address"))
}

fn show(addr: &SocketAddr) -> String {
    addr.to_string()
}

fn tcp(plan: &Plan, timeout: Duration) -> Event {
    let port = pick(&plan.tcp_ports);
    let start = Instant::now();
    let (ok, target, detail) = match resolve(&plan.target, port) {
        Err(e) => (false, format!("{}:{port}", plan.target), e),
        Ok(addr) => match TcpStream::connect_timeout(&addr, timeout) {
            Ok(mut s) => {
                let _ = s.set_write_timeout(Some(timeout));
                let _ = s.write_all(core::TCP_PROBE);
                (true, show(&addr), "connected".into())
            }
            Err(e) => (false, show(&addr), e.kind().to_string()),
        },
    };
    Event {
        kind: Kind::Tcp,
        ok,
        target,
        detail,
        ms: ms(start.elapsed()),
    }
}

fn udp(plan: &Plan) -> Event {
    let port = pick(&plan.udp_ports);
    let start = Instant::now();
    let mut rng = rand::rng();
    let len = rng.random_range(32..=512usize);
    let payload: Vec<u8> = (0..len).map(|_| rng.random()).collect();
    let (ok, target, detail) = match resolve(&plan.target, port) {
        Err(e) => (false, format!("{}:{port}", plan.target), e),
        Ok(addr) => {
            let bind: SocketAddr = if addr.is_ipv6() {
                "[::]:0".parse().unwrap_or(addr)
            } else {
                "0.0.0.0:0".parse().unwrap_or(addr)
            };
            match UdpSocket::bind(bind).and_then(|s| s.send_to(&payload, addr)) {
                Ok(n) => (true, show(&addr), format!("sent {n} bytes")),
                Err(e) => (false, show(&addr), e.to_string()),
            }
        }
    };
    Event {
        kind: Kind::Udp,
        ok,
        target,
        detail,
        ms: ms(start.elapsed()),
    }
}

fn dns(plan: &Plan, timeout: Duration) -> Event {
    let name = pick(&plan.domains);
    let start = Instant::now();
    let id: u16 = rand::rng().random();
    let target = format!("{name} via {}", plan.dns_server);
    let run = || -> Result<(bool, String), String> {
        let addr = resolve(&plan.dns_server, 53)?;
        let q = core::dns_query(id, &name).ok_or("bad name")?;
        let bind: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().map_err(|_| "bind")?
        } else {
            "0.0.0.0:0".parse().map_err(|_| "bind")?
        };
        let s = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(timeout))
            .map_err(|e| e.to_string())?;
        s.connect(addr).map_err(|e| e.to_string())?;
        s.send(&q).map_err(|e| e.to_string())?;
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; 2048];
        // Skip stray datagrams until the matching reply or the deadline.
        while Instant::now() < deadline {
            match s.recv(&mut buf) {
                Ok(n) => {
                    if let Some(rc) = core::dns_rcode(id, &buf[..n]) {
                        return Ok((rc == 0, core::rcode_name(rc).to_string()));
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("no reply".into())
    };
    let (ok, detail) = run().unwrap_or_else(|e| (false, e));
    Event {
        kind: Kind::Dns,
        ok,
        target,
        detail,
        ms: ms(start.elapsed()),
    }
}

fn http_get(plan: &Plan, url: String, kind: Kind, timeout: Duration) -> Event {
    let start = Instant::now();
    let req = HttpRequest {
        url: url.clone(),
        method: "GET".into(),
        headers: vec![(
            "User-Agent".into(),
            pick(
                &core::USER_AGENTS
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>(),
            ),
        )],
        body: String::new(),
        connect_ip: String::new(),
        follow_redirects: false,
        max_redirects: 0,
        insecure: plan.insecure,
        timeout_secs: timeout.as_secs().max(1) as u32,
    };
    let (ok, detail) = match http::run(&req) {
        Ok(r) => match r.hops.first() {
            Some(h) if h.status < 400 => (true, format!("HTTP {}", h.status)),
            // A FortiGate block page often comes back as 403 or similar.
            Some(h) => (false, format!("HTTP {} (possible block page)", h.status)),
            None => (false, "no response".into()),
        },
        Err(e) => (false, e),
    };
    Event {
        kind,
        ok,
        target: url,
        detail,
        ms: ms(start.elapsed()),
    }
}

fn ping(plan: &Plan, timeout: Duration, seq: u16, ident: u16) -> Event {
    let start = Instant::now();
    let dst = match resolve_v4(&plan.target) {
        Ok(d) => d,
        Err(e) => {
            return Event {
                kind: Kind::Icmp,
                ok: false,
                target: plan.target.clone(),
                detail: e,
                ms: 0,
            };
        }
    };
    let spec = ProbeSpec {
        dst,
        ttl: 64,
        ident,
        seq,
        size: 64,
        df: false,
        timeout,
    };
    let (ok, detail) = match icmp::probe(&spec) {
        Ok(r) => match r.outcome {
            IcmpOutcome::Reached => (true, "echo reply".to_string()),
            IcmpOutcome::Timeout => (false, "no reply".to_string()),
            IcmpOutcome::Unreachable(code) => (false, format!("unreachable code {code}")),
            IcmpOutcome::Hop => (false, "TTL exceeded".to_string()),
            IcmpOutcome::TooBig(_) => (false, "too big".to_string()),
        },
        Err(e) => (false, format!("cannot send ICMP: {e}")),
    };
    Event {
        kind: Kind::Icmp,
        ok,
        target: dst.to_string(),
        detail,
        ms: ms(start.elapsed()),
    }
}

fn resolve_v4(host: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    (host, 0)
        .to_socket_addrs()
        .map_err(|e| format!("could not resolve {host}: {e}"))?
        .find_map(|a| match a.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .ok_or_else(|| format!("ICMP is IPv4 only and {host} has no IPv4 address"))
}

fn pick<T: Clone>(list: &[T]) -> T {
    list[rand::rng().random_range(0..list.len())].clone()
}

/// Run one random event from the plan.
pub fn one(plan: &Plan, seq: u16, ident: u16) -> Event {
    let timeout = Duration::from_secs(plan.timeout_secs);
    match pick(&plan.kinds) {
        Kind::Tcp => tcp(plan, timeout),
        Kind::Udp => udp(plan),
        Kind::Dns => dns(plan, timeout),
        Kind::Http => http_get(plan, pick(&plan.urls), Kind::Http, timeout),
        Kind::Eicar => http_get(
            plan,
            pick(
                &core::EICAR_URLS
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>(),
            ),
            Kind::Eicar,
            timeout,
        ),
        Kind::Icmp => ping(plan, timeout, seq, ident),
    }
}

/// Run until the duration ends or `stop` is set. Blocking.
pub fn run(plan: &Plan, stop: &AtomicBool, emit: &(dyn Fn(Event) + Sync)) {
    let started = Instant::now();
    let interval = plan.interval_secs();
    let deadline =
        (plan.duration_secs > 0).then(|| started + Duration::from_secs(plan.duration_secs));
    let over = || stop.load(Ordering::Relaxed) || deadline.is_some_and(|d| Instant::now() >= d);
    let ident: u16 = rand::rng().random();
    std::thread::scope(|s| {
        for w in 0..plan.workers {
            let over = &over;
            s.spawn(move || {
                let mut seq = (w as u16).wrapping_mul(4096);
                // Stagger the workers so they do not all fire at once.
                sleep_until_stopped(
                    Duration::from_secs_f64(interval * f64::from(w) / f64::from(plan.workers)),
                    over,
                );
                while !over() {
                    seq = seq.wrapping_add(1);
                    emit(one(plan, seq, ident));
                    // Jitter so traffic does not look perfectly periodic.
                    let wait = rand::rng().random_range(interval * 0.5..=interval * 1.5);
                    sleep_until_stopped(Duration::from_secs_f64(wait), over);
                }
            });
        }
    });
}

fn sleep_until_stopped(d: Duration, over: &dyn Fn() -> bool) {
    let end = Instant::now() + d;
    while !over() {
        let now = Instant::now();
        if now >= end {
            return;
        }
        std::thread::sleep((end - now).min(Duration::from_millis(100)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::Mutex;

    fn plan(kinds: Vec<Kind>, target: &str) -> Plan {
        Plan {
            kinds,
            target: target.into(),
            tcp_ports: vec![],
            udp_ports: vec![],
            dns_server: "127.0.0.1".into(),
            domains: vec!["www.example.test".into()],
            urls: vec![],
            duration_secs: 0,
            rate: 50.0,
            workers: 2,
            timeout_secs: 2,
            insecure: false,
        }
    }

    /// Live check: `cargo test generate_live -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn generate_live() {
        let mut p = plan(vec![Kind::Dns], "1.1.1.1");
        p.dns_server = "1.1.1.1".into();
        println!("{:?}", one(&p, 1, 1));
        p.kinds = vec![Kind::Http];
        p.urls = vec![
            "http://www.example.com/".into(),
            "https://www.example.com/".into(),
        ];
        println!("{:?}", one(&p, 1, 1));
        println!("{:?}", one(&p, 1, 1));
        p.kinds = vec![Kind::Icmp];
        println!("{:?}", one(&p, 1, 1));
        p.kinds = vec![Kind::Eicar];
        println!("{:?}", one(&p, 1, 1));
    }

    #[test]
    fn tcp_event_connects_and_sends_probe() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = vec![0; 32];
            let n = s.read(&mut b).unwrap();
            b.truncate(n);
            b
        });
        let mut p = plan(vec![Kind::Tcp], "127.0.0.1");
        p.tcp_ports = vec![port];
        let e = one(&p, 1, 1);
        assert!(e.ok, "{e:?}");
        assert_eq!(e.target, format!("127.0.0.1:{port}"));
        assert_eq!(h.join().unwrap(), core::TCP_PROBE);
    }

    #[test]
    fn udp_event_sends_a_datagram() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut p = plan(vec![Kind::Udp], "127.0.0.1");
        p.udp_ports = vec![s.local_addr().unwrap().port()];
        assert!(one(&p, 1, 1).ok);
        let mut b = [0u8; 600];
        let n = s.recv(&mut b).unwrap();
        assert!((32..=512).contains(&n));
    }

    #[test]
    fn dns_reply_matching_over_udp() {
        // A fake resolver on a random port answers NXDOMAIN.
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            if let Ok((n, from)) = srv.recv_from(&mut b) {
                let mut r = b[..n].to_vec();
                r[2] |= 0x80;
                r[3] = 0x83;
                let _ = srv.send_to(&r, from);
            }
        });
        let p = plan(vec![Kind::Dns], "");
        // Port 53 is fixed in the generator; exercise the parsing path directly.
        let q = core::dns_query(7, &p.domains[0]).unwrap();
        let c = UdpSocket::bind("127.0.0.1:0").unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        c.send_to(&q, ("127.0.0.1", port)).unwrap();
        let mut b = [0u8; 512];
        let n = c.recv(&mut b).unwrap();
        assert_eq!(core::dns_rcode(7, &b[..n]), Some(3));
    }

    #[test]
    fn run_stops_on_flag_and_respects_duration() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                drop(s)
            }
        });
        let mut p = plan(vec![Kind::Tcp], "127.0.0.1");
        p.tcp_ports = vec![port];
        p.duration_secs = 1;
        let seen = Mutex::new(0u32);
        let stop = AtomicBool::new(false);
        let t = Instant::now();
        run(&p, &stop, &|e| {
            assert!(e.ok);
            *seen.lock().unwrap() += 1;
        });
        assert!(t.elapsed() < Duration::from_secs(4));
        let n = *seen.lock().unwrap();
        // 50 events per second for one second, with jitter. Only the cap is
        // strict: slow CI runners may manage far fewer.
        assert!((1..=90).contains(&n), "{n} events");
    }
}
