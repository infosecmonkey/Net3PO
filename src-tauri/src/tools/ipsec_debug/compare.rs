//! Two-sided analysis: the head end's and the remote site's debugs are
//! analyzed separately, then matched by IKE SPI (IKEv1 cookie). Clocks on
//! two FortiGates rarely agree, so time is not used to pair exchanges.
//!
//! From the pairing: packets one side sent that the other never received
//! (and in which direction), which side rejected the exchange, and each
//! side's own proposal compared with the other side's.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::core::{self, DiffRow, Finding, Origin, Proposal, Severity, SideResult};
use super::parse::{Dir, Packet};

/// Result for one or two sides.
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Analysis {
    pub a: SideResult,
    pub b: Option<SideResult>,
    /// Conclusions that need both debugs.
    pub cross: Vec<Finding>,
    /// Side A's configured proposals against side B's, per paired tunnel.
    pub diff: Vec<DiffRow>,
    /// Tunnel pairs (side A name, side B name) matched by SPI or address.
    pub pairs: Vec<(String, String)>,
    /// IKE SPIs seen in both debugs.
    pub shared_exchanges: usize,
    pub headline: String,
}

#[derive(Default)]
struct Flow {
    sent: usize,
    received: usize,
    first_sent: Option<usize>,
    kinds: BTreeSet<String>,
    ports: BTreeSet<u16>,
    gw: Option<String>,
}

/// Per SPI: what this side sent and received.
fn flows(ps: &[Packet]) -> BTreeMap<String, Flow> {
    let mut m: BTreeMap<String, Flow> = BTreeMap::new();
    for p in ps {
        let Some(spi) = p.ispi.clone() else { continue };
        let f = m.entry(spi).or_default();
        match p.dir {
            Dir::Sent => {
                f.sent += 1;
                f.first_sent.get_or_insert(p.line);
                f.ports.insert(p.dport);
                if !p.kind.is_empty() {
                    f.kinds.insert(p.kind.clone());
                }
            }
            Dir::Received => f.received += 1,
        }
        if f.gw.is_none() {
            f.gw = p.gw.clone();
        }
    }
    m
}

fn label(side: &str) -> &'static str {
    if side == "a" { "Side A" } else { "Side B" }
}

fn lost(from: &str, to: &str, spi: &str, f: &Flow, reply: bool) -> Finding {
    let ports: Vec<String> = f.ports.iter().map(|p| format!("UDP {p}")).collect();
    let what = if reply { "replies" } else { "IKE packets" };
    Finding {
        rule: if reply { "path-return" } else { "path-forward" },
        severity: Severity::Error,
        title: format!("{}'s {what} never reached {}", label(from), label(to)),
        detail: format!(
            "{} sent {} message(s) for exchange {spi} ({}) on {}. {} received none of them, although its debug was running (it logged other IKE traffic or this exchange in the other direction). Something between the two drops them: an ISP or upstream firewall, a NAT device, or a wrong peer address.",
            label(from),
            f.sent,
            f.kinds.iter().cloned().collect::<Vec<_>>().join(", "),
            ports.join(" and "),
            label(to),
        ),
        fix: format!(
            "Capture on {}'s WAN while the tunnel retries: diagnose sniffer packet any 'udp port 500 or udp port 4500' 4. If nothing arrives, check every device in the path for UDP 500 and 4500 (and ESP if NAT-T is off).",
            label(to)
        ),
        cli: None,
        tunnel: f.gw.clone(),
        side: Some(if from == "a" { "a" } else { "b" }),
        lines: f.first_sent.into_iter().collect(),
        count: f.sent,
    }
}

fn ours<'a>(s: &'a SideResult, tunnel: &str, phase: u8) -> Vec<&'a Proposal> {
    s.tunnels
        .iter()
        .filter(|t| t.name == tunnel)
        .flat_map(|t| t.proposals.iter())
        .filter(|p| p.phase == phase && p.origin == Origin::Ours)
        .collect()
}

/// If the other side received our packets, "the peer never answered" is
/// explained by the other side's own findings.
fn soften(side: &mut SideResult, other_error: Option<&str>, other: &BTreeMap<String, Flow>) {
    let packets = side.packets.clone();
    for f in side.findings.iter_mut().filter(|f| f.rule == "no-reply") {
        let reached = packets
            .iter()
            .filter(|p| p.dir == Dir::Sent && p.gw == f.tunnel)
            .filter_map(|p| p.ispi.as_ref())
            .any(|s| other.get(s).is_some_and(|x| x.received > 0));
        if reached {
            f.severity = Severity::Info;
            f.title = "The peer received these packets but did not answer".into();
            f.detail = match other_error {
                Some(e) => format!("The other side's debug shows the packets arriving and gives the reason: {e}."),
                None => "The other side's debug shows the packets arriving; its findings say why it did not answer.".into(),
            };
        }
    }
    side.findings.sort_by_key(|f| f.severity);
}

/// Analyze one side, or both when `b` is given.
pub fn analyze(a: &str, b: Option<&str>) -> Analysis {
    let mut sa = core::analyze(a);
    for f in &mut sa.findings {
        f.side = Some("a");
    }
    let Some(b) = b.filter(|t| !t.trim().is_empty()) else {
        let headline = sa.headline.clone();
        return Analysis {
            a: sa,
            headline,
            ..Default::default()
        };
    };
    let mut sb = core::analyze(b);
    for f in &mut sb.findings {
        f.side = Some("b");
    }
    let fa = flows(&sa.packets);
    let fb = flows(&sb.packets);
    let shared: BTreeSet<&String> = fa.keys().filter(|k| fb.contains_key(*k)).collect();
    let mut cross = Vec::new();

    // Pair tunnels: by a shared SPI first, then by addresses.
    let mut pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for k in &shared {
        if let (Some(ga), Some(gb)) = (&fa[*k].gw, &fb[*k].gw) {
            pairs.insert((ga.clone(), gb.clone()));
        }
    }
    for ta in &sa.tunnels {
        for tb in &sb.tunnels {
            let addr = ta.remote.is_some() && (ta.remote == tb.local || ta.local == tb.remote);
            if addr && !pairs.iter().any(|(x, y)| x == &ta.name || y == &tb.name) {
                pairs.insert((ta.name.clone(), tb.name.clone()));
            }
        }
    }

    let a_has = !sa.packets.is_empty();
    let b_has = !sb.packets.is_empty();
    if a_has && b_has && shared.is_empty() {
        cross.push(Finding {
            rule: "no-overlap",
            severity: Severity::Warning,
            title: "The two debugs share no IKE exchange".into(),
            detail: "No IKE SPI appears in both debugs, so they were probably not captured during the same attempt, or each side filtered on a different peer. The path checks below are not reliable.".into(),
            fix: "Start the debug on both FortiGates, then bring the tunnel up once, and paste both captures.".into(),
            cli: None,
            tunnel: None,
            side: None,
            lines: Vec::new(),
            count: 0,
        });
    }
    // Packets one side sent for an exchange the other side never saw at all.
    // Only judged when the receiving side logged IKE traffic.
    let check = |from: &str,
                 to: &str,
                 mine: &BTreeMap<String, Flow>,
                 theirs: &BTreeMap<String, Flow>,
                 to_has: bool,
                 out: &mut Vec<Finding>| {
        if !to_has || shared.is_empty() && !theirs.is_empty() {
            return;
        }
        for (spi, f) in mine {
            if f.sent == 0 {
                continue;
            }
            match theirs.get(spi) {
                None if f.received == 0 => out.push(lost(from, to, spi, f, false)),
                // They saw the exchange and answered, we never got it.
                Some(t) if t.sent > 0 && f.received == 0 && t.received > 0 => {
                    out.push(lost(to, from, spi, t, true))
                }
                _ => {}
            }
        }
    };
    check("a", "b", &fa, &fb, b_has, &mut cross);
    check("b", "a", &fb, &fa, a_has, &mut cross);
    // Replies lost: reported once from the answering side's point of view.
    cross.dedup_by(|x, y| x.rule == y.rule && x.title == y.title && x.detail == y.detail);

    // If the other side received our packets, "the peer never answered" is
    // explained by the other side's own findings.
    let first_error = |s: &SideResult| {
        s.findings
            .iter()
            .find(|f| f.severity == Severity::Error && f.rule != "no-reply")
            .map(|f| f.title.clone())
    };
    let (ea, eb) = (first_error(&sa), first_error(&sb));
    soften(&mut sa, eb.as_deref(), &fb);
    soften(&mut sb, ea.as_deref(), &fa);

    // Each side's own proposal against the other's.
    let mut diff = Vec::new();
    for (ta, tb) in &pairs {
        for phase in [1u8, 2] {
            let l = ours(&sa, ta, phase);
            let r = ours(&sb, tb, phase);
            if !l.is_empty() && !r.is_empty() {
                let name = if ta == tb {
                    ta.clone()
                } else {
                    format!("{ta} / {tb}")
                };
                diff.extend(core::diff_sets(&name, phase, &l, &r));
            }
        }
    }
    if diff.iter().any(|d| !d.matches) {
        let cats: Vec<String> = diff
            .iter()
            .filter(|d| !d.matches)
            .map(|d| format!("{} (phase {})", d.category, d.phase))
            .collect();
        cross.push(Finding {
            rule: "proposal-diff",
            severity: Severity::Error,
            title: "The two sides' proposals differ".into(),
            detail: format!("No common value in: {}.", cats.join(", ")),
            fix: "Pick one set for both sides; the comparison table shows each side's values."
                .into(),
            cli: None,
            tunnel: pairs.iter().next().map(|(a, _)| a.clone()),
            side: None,
            lines: Vec::new(),
            count: cats.len(),
        });
    }

    let headline = {
        let first = cross
            .iter()
            .find(|f| f.severity == Severity::Error)
            .map(|f| f.title.clone());
        match first {
            Some(t) => t,
            None => format!("Side A: {} | Side B: {}", sa.headline, sb.headline),
        }
    };
    Analysis {
        a: sa,
        b: Some(sb),
        cross,
        diff,
        pairs: pairs.into_iter().collect(),
        shared_exchanges: shared.len(),
        headline,
    }
}

#[cfg(test)]
mod tests {
    use super::super::core::fixtures::*;
    use super::*;

    #[test]
    fn one_side_only() {
        let r = analyze(PSK, None);
        assert!(r.b.is_none());
        assert_eq!(r.a.findings[0].side, Some("a"));
        assert_eq!(r.headline, r.a.headline);
    }

    #[test]
    fn mismatch_from_both_sides() {
        // Side A initiates, side B (responder) logs the reason.
        let r = analyze(P1_MISMATCH_INITIATOR, Some(P1_MISMATCH_RESPONDER));
        assert_eq!(r.shared_exchanges, 1);
        assert_eq!(
            r.pairs,
            vec![("to-branch".to_string(), "to-hq".to_string())]
        );
        assert!(
            r.cross.iter().all(|f| !f.rule.starts_with("path")),
            "{:?}",
            r.cross
        );
        assert!(
            r.b.as_ref()
                .unwrap()
                .findings
                .iter()
                .any(|f| f.rule == "no-proposal")
        );
    }

    #[test]
    fn forward_path_loss() {
        // A retries SA_INIT; B logged other traffic and never saw it.
        let b = "\
ike 0:to-other:2: sent IKE msg (SA_INIT): 203.0.113.30:500->192.0.2.50:500, len=532, vrf=0, id=9999888877776666/0000000000000000
ike 0: comes 192.0.2.50:500->203.0.113.30:500,ifindex=3,vrf=0....
ike 0: IKEv2 exchange=SA_INIT_RESPONSE id=9999888877776666/1212121212121212 len=456
";
        let r = analyze(NO_REPLY, Some(b));
        // No shared exchange: flagged, and the path check stays quiet.
        assert!(r.cross.iter().any(|f| f.rule == "no-overlap"));
        assert!(!r.cross.iter().any(|f| f.rule == "path-forward"));
        // With a shared exchange that B answered but A never received.
        let a = "\
ike 0:to-dc:1: sent IKE msg (SA_INIT): 198.51.100.10:500->203.0.113.30:500, len=532, vrf=0, id=aaaabbbbccccdddd/0000000000000000
ike 0:to-dc:1: sent IKE msg (RETRANSMIT_SA_INIT): 198.51.100.10:500->203.0.113.30:500, len=532, vrf=0, id=aaaabbbbccccdddd/0000000000000000
";
        let b = "\
ike 0: comes 198.51.100.10:500->203.0.113.30:500,ifindex=3,vrf=0....
ike 0: IKEv2 exchange=SA_INIT id=aaaabbbbccccdddd/0000000000000000 len=532
ike 0:to-branch:8: responder received SA_INIT msg
ike 0:to-branch:8: sent IKE msg (SA_INIT_RESPONSE): 203.0.113.30:500->198.51.100.10:500, len=456, vrf=0, id=aaaabbbbccccdddd/abababababababab
";
        let r = analyze(a, Some(b));
        assert_eq!(r.shared_exchanges, 1);
        let p: Vec<&Finding> = r.cross.iter().filter(|f| f.rule == "path-return").collect();
        assert_eq!(p.len(), 1, "{:?}", r.cross);
        assert_eq!(p[0].title, "Side B's replies never reached Side A");
        assert!(r.headline.contains("replies never reached"));
        // A's own "never answered" is softened: B got the packets.
        let f = r.a.findings.iter().find(|f| f.rule == "no-reply").unwrap();
        assert_eq!(f.severity, Severity::Info);
    }

    #[test]
    fn proposal_diff_across_sides() {
        let a = "\
ike 0:to-b:1: my proposal, gw to-b:
ike 0:to-b:1: proposal id = 1:
ike 0:to-b:1:         type=OAKLEY_ENCRYPT_ALG, val=AES_CBC, key-len=256
ike 0:to-b:1:         type=OAKLEY_GROUP, val=MODP2048.
ike 0:to-b:1: sent IKE msg (ident_i1send): 198.51.100.10:500->203.0.113.20:500, len=548, vrf=0, id=5555555555555555/0000000000000000
";
        let b = "\
ike 0: comes 198.51.100.10:500->203.0.113.20:500,ifindex=5,vrf=0....
ike 0: IKEv1 exchange=Identity Protection id=5555555555555555/0000000000000000 len=548
ike 0:to-a:4: my proposal, gw to-a:
ike 0:to-a:4: proposal id = 1:
ike 0:to-a:4:         type=OAKLEY_ENCRYPT_ALG, val=AES_CBC, key-len=256
ike 0:to-a:4:         type=OAKLEY_GROUP, val=MODP1024.
";
        let r = analyze(a, Some(b));
        assert_eq!(r.pairs, vec![("to-b".to_string(), "to-a".to_string())]);
        let bad: Vec<&DiffRow> = r.diff.iter().filter(|d| !d.matches).collect();
        assert_eq!(bad.len(), 1);
        assert_eq!(bad[0].category, "DH group");
        assert_eq!(bad[0].left, vec!["MODP2048"]);
        assert!(r.cross.iter().any(|f| f.rule == "proposal-diff"));
    }
}
