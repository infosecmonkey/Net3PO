//! Session replay: re-send the client side of captured flows over real
//! sockets, so the firewall sees new sessions that hit its policies, UTM
//! profiles and logs. Server replies are read and counted, not checked.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::flows::{Dir, Flow, Proto, endpoint};

/// Most selected flows per run.
pub const MAX_SELECTED: usize = 5000;
/// Most loops.
pub const MAX_LOOPS: u32 = 100;
/// Most flows replayed at once.
pub const MAX_PARALLEL: u32 = 16;
/// Speed factor bounds.
pub const MIN_SPEED: f64 = 0.1;
pub const MAX_SPEED: f64 = 100.0;
/// Longest per-socket timeout, seconds.
pub const MAX_TIMEOUT_SECS: u64 = 30;

/// How chunks are spaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Timing {
    /// The captured gaps, divided by the speed factor.
    Original,
    /// As fast as the server allows.
    Fast,
}

/// Replay settings from the panel.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplayConfig {
    pub flows: Vec<usize>,
    /// Send every flow here instead of its captured server address.
    #[serde(default)]
    pub target_ip: String,
    /// Use this port instead of the captured one.
    #[serde(default)]
    pub target_port: Option<u16>,
    pub timing: Timing,
    pub speed: f64,
    /// Longest pause between chunks in milliseconds (0 = keep captured gaps).
    pub max_gap_ms: u64,
    /// Wait for the server's bytes where the capture had a reply.
    pub wait_replies: bool,
    pub loops: u32,
    pub parallel: u32,
    pub timeout_secs: u64,
}

/// Checked settings.
#[derive(Debug, Clone)]
pub struct ReplayPlan {
    pub flows: Vec<usize>,
    pub target_ip: Option<IpAddr>,
    pub target_port: Option<u16>,
    pub timing: Timing,
    pub speed: f64,
    pub max_gap: Option<Duration>,
    pub wait_replies: bool,
    pub loops: u32,
    pub parallel: u32,
    pub timeout: Duration,
}

/// Validate settings against a capture with `count` flows.
pub fn plan(cfg: &ReplayConfig, count: usize) -> Result<ReplayPlan, String> {
    let mut flows = Vec::new();
    for &f in &cfg.flows {
        if f >= count {
            return Err("a selected flow is not in the loaded capture; open it again".into());
        }
        if !flows.contains(&f) {
            flows.push(f);
        }
    }
    if flows.is_empty() {
        return Err("select at least one flow".into());
    }
    if flows.len() > MAX_SELECTED {
        return Err(format!("select at most {MAX_SELECTED} flows"));
    }
    let ip = cfg
        .target_ip
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let target_ip = if ip.is_empty() {
        None
    } else {
        Some(
            ip.parse::<IpAddr>()
                .map_err(|_| "the target must be an IP address".to_string())?,
        )
    };
    if cfg.target_port == Some(0) {
        return Err("port must be between 1 and 65535".into());
    }
    if !cfg.speed.is_finite() || cfg.speed < MIN_SPEED || cfg.speed > MAX_SPEED {
        return Err(format!(
            "speed must be between {MIN_SPEED}x and {MAX_SPEED}x"
        ));
    }
    if cfg.loops == 0 || cfg.loops > MAX_LOOPS {
        return Err(format!("loops must be between 1 and {MAX_LOOPS}"));
    }
    if cfg.parallel == 0 || cfg.parallel > MAX_PARALLEL {
        return Err(format!(
            "parallel flows must be between 1 and {MAX_PARALLEL}"
        ));
    }
    Ok(ReplayPlan {
        flows,
        target_ip,
        target_port: cfg.target_port,
        timing: cfg.timing,
        speed: cfg.speed,
        max_gap: (cfg.max_gap_ms > 0).then(|| Duration::from_millis(cfg.max_gap_ms.min(3_600_000))),
        wait_replies: cfg.wait_replies,
        loops: cfg.loops,
        parallel: cfg.parallel,
        timeout: Duration::from_secs(cfg.timeout_secs.clamp(1, MAX_TIMEOUT_SECS)),
    })
}

/// Progress for the panel.
#[derive(Debug, Clone, Serialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum ReplayEvent {
    Started {
        jobs: u32,
    },
    FlowDone {
        flow: usize,
        round: u32,
        target: String,
        ok: bool,
        sent: u64,
        received: u64,
        ms: u64,
        detail: String,
    },
    Done {
        ok: u32,
        failed: u32,
        sent: u64,
        received: u64,
        elapsed_ms: u64,
        cancelled: bool,
    },
}

/// Where a flow goes.
pub fn destination(f: &Flow, p: &ReplayPlan) -> SocketAddr {
    SocketAddr::new(
        p.target_ip.unwrap_or(f.server.0),
        p.target_port.unwrap_or(f.server.1),
    )
}

/// The pause before each step, after the speed factor and the gap cap.
pub fn delays(f: &Flow, p: &ReplayPlan) -> Vec<Duration> {
    let mut prev = 0i64;
    f.steps
        .iter()
        .map(|s| {
            let gap = (s.at_ns - prev).max(0) as f64;
            prev = s.at_ns;
            if p.timing == Timing::Fast {
                return Duration::ZERO;
            }
            let d = Duration::from_nanos((gap / p.speed) as u64);
            p.max_gap.map_or(d, |cap| d.min(cap))
        })
        .collect()
}

struct Tally {
    sent: u64,
    received: u64,
}

/// Sleep, waking every 100 ms to check for Stop. False when stopped.
fn pause(d: Duration, stop: &AtomicBool) -> bool {
    let end = Instant::now() + d;
    loop {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let now = Instant::now();
        if now >= end {
            return true;
        }
        std::thread::sleep((end - now).min(Duration::from_millis(100)));
    }
}

fn would_block(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

fn replay_tcp(
    f: &Flow,
    p: &ReplayPlan,
    to: SocketAddr,
    stop: &AtomicBool,
    t: &mut Tally,
) -> Result<String, String> {
    let mut s = TcpStream::connect_timeout(&to, p.timeout).map_err(|e| format!("connect: {e}"))?;
    let _ = s.set_nodelay(true);
    s.set_write_timeout(Some(p.timeout))
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 64 * 1024];
    // Read what the server sent, up to `want` bytes or until `wait` passes.
    let mut read_some =
        |s: &mut TcpStream, want: usize, wait: Duration, t: &mut Tally| -> Result<bool, String> {
            let end = Instant::now() + wait;
            let mut got = 0usize;
            while got < want.max(1) {
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() || stop.load(Ordering::Relaxed) {
                    break;
                }
                s.set_read_timeout(Some(left.min(Duration::from_millis(200))))
                    .map_err(|e| e.to_string())?;
                match s.read(&mut buf) {
                    Ok(0) => return Ok(false),
                    Ok(n) => {
                        got += n;
                        t.received += n as u64;
                    }
                    Err(e) if would_block(&e) => continue,
                    Err(e) => return Err(format!("read: {e}")),
                }
            }
            Ok(true)
        };
    let mut open = true;
    for (step, d) in f.steps.iter().zip(delays(f, p)) {
        if !pause(d, stop) {
            return Ok("stopped".into());
        }
        match step.dir {
            Dir::ToServer => {
                s.write_all(&step.data)
                    .map_err(|e| format!("send after {} bytes: {e}", t.sent))?;
                t.sent += step.data.len() as u64;
            }
            Dir::ToClient if p.wait_replies && open => {
                open = read_some(&mut s, step.data.len(), p.timeout, t)?;
            }
            Dir::ToClient => {
                if open {
                    open = read_some(&mut s, 0, Duration::from_millis(1), t)?;
                }
            }
        }
    }
    let _ = s.shutdown(Shutdown::Write);
    if open {
        // Count whatever the server still sends, briefly.
        let _ = read_some(
            &mut s,
            usize::MAX,
            Duration::from_millis(if p.wait_replies { 1500 } else { 200 }),
            t,
        );
    }
    Ok(if t.received > 0 {
        "server answered".into()
    } else {
        "no reply data".into()
    })
}

fn replay_udp(
    f: &Flow,
    p: &ReplayPlan,
    to: SocketAddr,
    stop: &AtomicBool,
    t: &mut Tally,
) -> Result<String, String> {
    let bind: SocketAddr = if to.is_ipv6() {
        SocketAddr::from(([0u16; 8], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let s = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    s.connect(to).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 65536];
    let mut recv = |wait: Duration, t: &mut Tally| {
        if s.set_read_timeout(Some(wait.max(Duration::from_millis(1))))
            .is_ok()
            && let Ok(n) = s.recv(&mut buf)
        {
            t.received += n as u64;
        }
    };
    for (step, d) in f.steps.iter().zip(delays(f, p)) {
        if !pause(d, stop) {
            return Ok("stopped".into());
        }
        match step.dir {
            Dir::ToServer => {
                s.send(&step.data).map_err(|e| format!("send: {e}"))?;
                t.sent += step.data.len() as u64;
            }
            Dir::ToClient if p.wait_replies => recv(p.timeout, t),
            Dir::ToClient => recv(Duration::from_millis(1), t),
        }
    }
    if p.wait_replies {
        recv(Duration::from_millis(300), t);
    }
    Ok(if t.received > 0 {
        "replies received".into()
    } else {
        "sent (no replies seen)".into()
    })
}

/// Replay one flow once.
pub fn one(f: &Flow, p: &ReplayPlan, stop: &AtomicBool) -> (bool, u64, u64, String) {
    let to = destination(f, p);
    let mut t = Tally {
        sent: 0,
        received: 0,
    };
    let res = match f.proto {
        Proto::Tcp => replay_tcp(f, p, to, stop, &mut t),
        Proto::Udp => replay_udp(f, p, to, stop, &mut t),
    };
    match res {
        Ok(d) => (true, t.sent, t.received, d),
        Err(e) => (false, t.sent, t.received, e),
    }
}

/// Run the whole replay. Blocking.
pub fn run(flows: &[Flow], p: &ReplayPlan, stop: &AtomicBool, emit: &(dyn Fn(ReplayEvent) + Sync)) {
    let started = Instant::now();
    let jobs: Vec<(u32, usize)> = (0..p.loops)
        .flat_map(|r| p.flows.iter().map(move |&f| (r, f)))
        .collect();
    emit(ReplayEvent::Started {
        jobs: jobs.len() as u32,
    });
    let next = AtomicUsize::new(0);
    let totals = std::sync::Mutex::new((0u32, 0u32, 0u64, 0u64));
    std::thread::scope(|s| {
        for _ in 0..p.parallel.min(jobs.len() as u32) {
            s.spawn(|| {
                loop {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(round, fi)) = jobs.get(i) else {
                        return;
                    };
                    let f = &flows[fi];
                    let t0 = Instant::now();
                    let (ok, sent, received, detail) = one(f, p, stop);
                    {
                        let mut tot = totals.lock().unwrap_or_else(|e| e.into_inner());
                        if ok {
                            tot.0 += 1
                        } else {
                            tot.1 += 1
                        }
                        tot.2 += sent;
                        tot.3 += received;
                    }
                    emit(ReplayEvent::FlowDone {
                        flow: fi,
                        round: round + 1,
                        target: endpoint(&{
                            let d = destination(f, p);
                            (d.ip(), d.port())
                        }),
                        ok,
                        sent,
                        received,
                        ms: t0.elapsed().as_millis() as u64,
                        detail,
                    });
                }
            });
        }
    });
    let (ok, failed, sent, received) = *totals.lock().unwrap_or_else(|e| e.into_inner());
    emit(ReplayEvent::Done {
        ok,
        failed,
        sent,
        received,
        elapsed_ms: started.elapsed().as_millis() as u64,
        cancelled: stop.load(Ordering::Relaxed),
    });
}

#[cfg(test)]
mod tests {
    use super::super::flows::Step;
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::Mutex;

    fn cfg(flows: Vec<usize>) -> ReplayConfig {
        ReplayConfig {
            flows,
            target_ip: String::new(),
            target_port: None,
            timing: Timing::Original,
            speed: 1.0,
            max_gap_ms: 0,
            wait_replies: true,
            loops: 1,
            parallel: 2,
            timeout_secs: 2,
        }
    }

    fn flow(proto: Proto, port: u16, steps: Vec<(i64, Dir, &[u8])>) -> Flow {
        Flow {
            proto,
            client: (IpAddr::V4(Ipv4Addr::new(10, 1, 1, 10)), 50000),
            server: (IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            steps: steps
                .into_iter()
                .map(|(at_ns, dir, d)| Step {
                    at_ns,
                    dir,
                    data: d.to_vec(),
                })
                .collect(),
            saw_syn: true,
            incomplete: false,
        }
    }

    #[test]
    fn plan_checks_and_overrides() {
        assert!(plan(&cfg(vec![]), 3).is_err());
        assert!(plan(&cfg(vec![5]), 3).is_err());
        let mut c = cfg(vec![0, 0, 1]);
        c.target_ip = "192.0.2.50".into();
        c.target_port = Some(8080);
        let p = plan(&c, 3).unwrap();
        assert_eq!(p.flows, vec![0, 1]);
        let f = flow(Proto::Tcp, 80, vec![]);
        assert_eq!(destination(&f, &p).to_string(), "192.0.2.50:8080");
        let mut c = cfg(vec![0]);
        c.target_ip = "fw01".into();
        assert!(plan(&c, 1).is_err(), "IP only");
        let mut c = cfg(vec![0]);
        c.speed = 0.0;
        assert!(plan(&c, 1).is_err());
        let mut c = cfg(vec![0]);
        c.loops = 0;
        assert!(plan(&c, 1).is_err());
    }

    #[test]
    fn delays_follow_speed_and_cap() {
        let f = flow(
            Proto::Tcp,
            80,
            vec![
                (0, Dir::ToServer, b"a"),
                (2_000_000_000, Dir::ToClient, b"b"),
                (2_500_000_000, Dir::ToServer, b"c"),
            ],
        );
        let mut c = cfg(vec![0]);
        c.speed = 2.0;
        let p = plan(&c, 1).unwrap();
        assert_eq!(
            delays(&f, &p),
            vec![
                Duration::ZERO,
                Duration::from_secs(1),
                Duration::from_millis(250)
            ]
        );
        c.max_gap_ms = 500;
        let p = plan(&c, 1).unwrap();
        assert_eq!(delays(&f, &p)[1], Duration::from_millis(500));
        c.timing = Timing::Fast;
        let p = plan(&c, 1).unwrap();
        assert!(delays(&f, &p).iter().all(|d| d.is_zero()));
    }

    #[test]
    fn tcp_flow_is_replayed_to_a_live_server() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let got = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut first = [0u8; 5];
            s.read_exact(&mut first).unwrap();
            s.write_all(b"pong!").unwrap();
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).unwrap();
            [first.to_vec(), rest].concat()
        });
        let f = flow(
            Proto::Tcp,
            port,
            vec![
                (0, Dir::ToServer, b"ping:"),
                (1_000, Dir::ToClient, b"pong!"),
                (2_000, Dir::ToServer, b"bye"),
            ],
        );
        let p = plan(&cfg(vec![0]), 1).unwrap();
        let stop = AtomicBool::new(false);
        let (ok, sent, received, detail) = one(&f, &p, &stop);
        assert!(ok, "{detail}");
        assert_eq!((sent, received), (8, 5));
        assert_eq!(got.join().unwrap(), b"ping:bye");
    }

    #[test]
    fn udp_flow_counts_replies() {
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut b = [0u8; 64];
            for _ in 0..2 {
                if let Ok((n, from)) = srv.recv_from(&mut b) {
                    let _ = srv.send_to(&b[..n], from);
                }
            }
        });
        let f = flow(
            Proto::Udp,
            port,
            vec![
                (0, Dir::ToServer, b"q1"),
                (10, Dir::ToClient, b"a1"),
                (20, Dir::ToServer, b"q2"),
                (30, Dir::ToClient, b"a2"),
            ],
        );
        let p = plan(&cfg(vec![0]), 1).unwrap();
        let (ok, sent, received, _) = one(&f, &p, &AtomicBool::new(false));
        assert!(ok);
        assert_eq!((sent, received), (4, 4));
    }

    #[test]
    fn refused_connection_fails_and_run_reports_totals() {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let flows = vec![flow(Proto::Tcp, port, vec![(0, Dir::ToServer, b"x")])];
        let mut c = cfg(vec![0]);
        c.loops = 3;
        let p = plan(&c, 1).unwrap();
        let events = Mutex::new(Vec::new());
        run(&flows, &p, &AtomicBool::new(false), &|e| {
            events.lock().unwrap().push(e)
        });
        let ev = events.into_inner().unwrap();
        assert!(matches!(ev[0], ReplayEvent::Started { jobs: 3 }));
        match ev.last().unwrap() {
            ReplayEvent::Done {
                ok,
                failed,
                cancelled,
                ..
            } => assert_eq!((*ok, *failed, *cancelled), (0, 3, false)),
            other => panic!("{other:?}"),
        }
        assert!(ev.iter().any(|e| matches!(e, ReplayEvent::FlowDone { ok: false, detail, .. } if detail.starts_with("connect:"))));
    }
}
