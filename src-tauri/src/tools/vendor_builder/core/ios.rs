//! Cisco IOS / IOS-XE troubleshooting command builders. Platform variants:
//! IOS-XE routers (QFP), Catalyst 9000 switches, and classic IOS 15.x.

use std::net::IpAddr;

use serde::Deserialize;

use super::{
    BuildResult, Out, opt_ifname, opt_int, opt_ip_or_ifname, opt_ipv4, opt_name, opt_prefix_v4,
    opt_target, required,
};

/// Which IOS family the commands are for.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Platform {
    /// IOS-XE routers with QFP (ISR 1000/4000, Catalyst 8000, ASR 1000).
    #[default]
    Xe,
    /// Catalyst 9000 switches (IOS-XE).
    Cat9k,
    /// Classic IOS 15.x.
    Classic,
}

/// Capture / trace direction.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Direction {
    #[default]
    Both,
    In,
    Out,
}

impl Direction {
    fn capture(self) -> &'static str {
        match self {
            Direction::Both => "both",
            Direction::In => "in",
            Direction::Out => "out",
        }
    }

    fn condition(self) -> &'static str {
        match self {
            Direction::Both => "both",
            Direction::In => "ingress",
            Direction::Out => "egress",
        }
    }
}

fn vrf_part(vrf: &Option<String>) -> String {
    vrf.as_ref()
        .map(|v| format!(" vrf {v}"))
        .unwrap_or_default()
}

/// ACL lines matching traffic between `a` and `b` (either may be absent),
/// in both directions. `prefix` is the text before `permit`.
fn acl_pair(prefix: &str, a: Option<IpAddr>, b: Option<IpAddr>) -> Vec<String> {
    let h = |ip: Option<IpAddr>| ip.map(|i| format!("host {i}")).unwrap_or("any".into());
    vec![
        format!("{prefix}permit ip {} {}", h(a), h(b)),
        format!("{prefix}permit ip {} {}", h(b), h(a)),
    ]
}

fn classic_acl_number(s: &str) -> BuildResult<u64> {
    let n = opt_int("aclNumber", s, 100, 2699)?.unwrap_or(199);
    if (200..2000).contains(&n) {
        return Err(super::BuildError {
            field: "aclNumber".into(),
            message: "extended ACL numbers are 100 to 199 or 2000 to 2699".into(),
        });
    }
    Ok(n)
}

// ---------------------------------------------------------------- Session

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SessionInput {
    pub platform: Platform,
    pub src: String,
    pub inside_global: String,
    pub vrf: String,
    pub monitor: String,
    pub nat: bool,
    pub nat_verbose: bool,
    pub nat_stats: bool,
    pub zbfw: bool,
    pub zbfw_stats: bool,
    pub netflow: bool,
    pub clear_one: bool,
    pub clear_all_nat: bool,
    pub clear_zbfw: bool,
}

pub fn session(i: &SessionInput) -> BuildResult<String> {
    let src = opt_ipv4("src", &i.src)?;
    let global = opt_ipv4("insideGlobal", &i.inside_global)?;
    let vrf = vrf_part(&opt_name("vrf", &i.vrf, 32)?);
    let monitor = opt_name("monitor", &i.monitor, 64)?;
    let mut o = Out::new();
    if i.nat || i.nat_verbose || i.nat_stats {
        o.section("NAT translations");
        if i.nat {
            match src {
                Some(s) => o.line(format!("show ip nat translations{vrf} | include {s}")),
                None => o.line(format!("show ip nat translations{vrf}")),
            }
        }
        if i.nat_verbose {
            o.line(format!("show ip nat translations{vrf} verbose"));
        }
        if i.nat_stats {
            o.line("show ip nat statistics");
        }
    }
    if i.zbfw || (i.zbfw_stats && i.platform != Platform::Classic) {
        o.section("Zone-Based Firewall sessions");
        if i.zbfw {
            if i.platform == Platform::Classic {
                o.line("show policy-map type inspect zone-pair sessions");
            } else {
                match src {
                    Some(s) => o.line(format!(
                        "show policy-firewall sessions platform source-address {s}"
                    )),
                    None => o.line("show policy-firewall sessions platform"),
                }
            }
        }
        if i.zbfw_stats && i.platform != Platform::Classic {
            o.line("show policy-firewall stats zone-pair");
        }
    }
    if i.netflow {
        let m = required("monitor", monitor, "enter the flow monitor name")?;
        o.section("Flexible NetFlow cache");
        match src {
            Some(s) => o.line(format!(
                "show flow monitor {m} cache filter ipv4 source address {s}"
            )),
            None => o.line(format!("show flow monitor {m} cache")),
        }
    }
    if i.clear_one {
        let s = required("src", src, "enter the inside local address to clear")?;
        let g = required(
            "insideGlobal",
            global,
            "enter the inside global address to clear",
        )?;
        o.caution(
            "removes this translation; flows using it break",
            vec![format!("clear ip nat translation inside {g} {s}")],
        );
    }
    if i.clear_all_nat {
        o.caution(
            "clears every NAT translation, affects every user",
            vec!["clear ip nat translation *".into()],
        );
    }
    if i.clear_zbfw {
        o.caution(
            "drops every inspected session",
            vec!["clear zone-pair inspect sessions".into()],
        );
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Debug flow

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FlowInput {
    pub platform: Platform,
    /// IOS-XE: host or prefix to trace.
    pub prefix: String,
    pub direction: Direction,
    pub interface: String,
    pub packets: String,
    pub fia: bool,
    pub reset_first: bool,
    pub cleanup: bool,
    /// Classic: source and destination for the ACL.
    pub src: String,
    pub dst: String,
    pub acl_number: String,
    pub detail: bool,
}

pub fn flow(i: &FlowInput) -> BuildResult<String> {
    let mut o = Out::new();
    match i.platform {
        Platform::Cat9k => {
            o.line("# Catalyst 9000 switches do not use the QFP packet trace.");
            o.line("# This draft has no validated Cat9k flow workflow yet.");
            o.line("# Use the Capture tab (Embedded Packet Capture) instead.");
        }
        Platform::Xe => {
            let prefix = required(
                "prefix",
                opt_prefix_v4("prefix", &i.prefix)?,
                "enter a host or prefix to trace",
            )?;
            let iface = opt_ifname("interface", &i.interface)?;
            let packets = opt_int("packets", &i.packets, 16, 8192)?.unwrap_or(128);
            if i.reset_first {
                o.line("clear platform condition all");
            }
            let dir = i.direction.condition();
            match iface {
                Some(f) => o.line(format!(
                    "debug platform condition interface {f} ipv4 {prefix} {dir}"
                )),
                None => o.line(format!("debug platform condition ipv4 {prefix} {dir}")),
            }
            let fia = if i.fia { " fia-trace" } else { "" };
            o.line(format!("debug platform packet-trace packet {packets}{fia}"));
            o.line("debug platform condition start");
            const W: &str = "stop the trace and read the results";
            o.stop(W, "debug platform condition stop");
            o.stop(W, "show platform packet-trace summary");
            o.stop(W, "show platform packet-trace packet 0");
            o.stop(W, "show platform packet-trace statistics");
            o.stop(W, "show platform hardware qfp active statistics drop");
            if i.cleanup {
                o.stop(W, "clear platform condition all");
                o.stop(W, "clear platform packet-trace statistics");
            }
        }
        Platform::Classic => {
            let src = required(
                "src",
                opt_ipv4("src", &i.src)?,
                "enter the source address for the ACL",
            )?;
            let dst = opt_ipv4("dst", &i.dst)?;
            let n = classic_acl_number(&i.acl_number)?;
            o.line("configure terminal");
            for l in acl_pair(
                &format!("access-list {n} "),
                Some(src.into()),
                dst.map(Into::into),
            ) {
                o.line(l);
            }
            o.line("end");
            o.line("terminal monitor");
            let detail = if i.detail { " detail" } else { "" };
            o.caution(
                "debug ip packet sees process-switched packets only and can load the CPU",
                vec![format!("debug ip packet {n}{detail}")],
            );
            const W: &str = "stop the debug";
            o.stop(W, "undebug all");
            if i.cleanup {
                o.stop(W, "configure terminal");
                o.stop(W, format!("no access-list {n}"));
                o.stop(W, "end");
            }
        }
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Capture

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MatchMode {
    /// Bidirectional, via an ACL.
    #[default]
    Acl,
    /// Inline `match ipv4`, one direction.
    Inline,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CaptureInput {
    pub platform: Platform,
    pub name: String,
    pub interface: String,
    pub control_plane: bool,
    pub direction: Direction,
    pub src: String,
    pub dst: String,
    pub match_mode: MatchMode,
    pub acl_name: String,
    pub acl_number: String,
    pub buffer_mb: String,
    pub buffer_kb: String,
    pub circular: bool,
    pub detailed: bool,
    pub export: bool,
    pub tftp: String,
    pub cleanup: bool,
}

pub fn capture(i: &CaptureInput) -> BuildResult<String> {
    let name = required(
        "name",
        opt_name("name", &i.name, 32)?,
        "enter a capture name",
    )?;
    let src: Option<IpAddr> = opt_ipv4("src", &i.src)?.map(Into::into);
    let dst: Option<IpAddr> = opt_ipv4("dst", &i.dst)?.map(Into::into);
    let iface = opt_ifname("interface", &i.interface)?;
    let tftp = opt_ipv4("tftp", &i.tftp)?;
    let dir = i.direction.capture();
    let mut o = Out::new();
    const W: &str = "stop the capture and review";

    if i.platform == Platform::Classic {
        if i.control_plane {
            return Err(super::BuildError {
                field: "controlPlane".into(),
                message: "classic IOS capture points need an interface".into(),
            });
        }
        let f = required("interface", iface, "enter the interface to capture on")?;
        let kb = opt_int("bufferKb", &i.buffer_kb, 256, 102_400)?.unwrap_or(2048);
        let point = format!("{name}-PT");
        let acl = if src.is_some() || dst.is_some() {
            let n = classic_acl_number(&i.acl_number)?;
            o.line("configure terminal");
            for l in acl_pair(&format!("access-list {n} "), src, dst) {
                o.line(l);
            }
            o.line("end");
            Some(n)
        } else {
            None
        };
        let circ = if i.circular { " circular" } else { "" };
        o.line(format!(
            "monitor capture buffer {name} size {kb} max-size 1518{circ}"
        ));
        if let Some(n) = acl {
            o.line(format!(
                "monitor capture buffer {name} filter access-list {n}"
            ));
        }
        o.line(format!("monitor capture point ip cef {point} {f} {dir}"));
        o.line(format!("monitor capture point associate {point} {name}"));
        o.line(format!("monitor capture point start {point}"));
        o.stop(W, format!("monitor capture point stop {point}"));
        o.stop(W, format!("show monitor capture buffer {name} dump"));
        if let Some(t) = tftp {
            o.stop(
                W,
                format!("monitor capture buffer {name} export tftp://{t}/{name}.pcap"),
            );
        }
        if i.cleanup
            && let Some(n) = acl
        {
            o.stop(W, "configure terminal");
            o.stop(W, format!("no access-list {n}"));
            o.stop(W, "end");
        }
        return Ok(o.finish());
    }

    // IOS-XE routers and Catalyst 9000: Embedded Packet Capture.
    let attach = if i.control_plane {
        format!("monitor capture {name} control-plane {dir}")
    } else {
        let f = required(
            "interface",
            iface,
            "enter the interface to capture on (or use control-plane)",
        )?;
        format!("monitor capture {name} interface {f} {dir}")
    };
    let mut acl_used = None;
    let match_line = if src.is_none() && dst.is_none() {
        format!("monitor capture {name} match any")
    } else if i.match_mode == MatchMode::Acl {
        let acl = required(
            "aclName",
            opt_name("aclName", &i.acl_name, 64)?,
            "enter an ACL name",
        )?;
        o.line("configure terminal");
        o.line(format!("ip access-list extended {acl}"));
        for l in acl_pair(" ", src, dst) {
            o.line(l);
        }
        o.line("end");
        acl_used = Some(acl.clone());
        format!("monitor capture {name} access-list {acl}")
    } else {
        let h = |ip: Option<IpAddr>| ip.map(|i| format!("host {i}")).unwrap_or("any".into());
        format!("monitor capture {name} match ipv4 {} {}", h(src), h(dst))
    };
    o.line(attach);
    o.line(match_line);
    let file = match i.platform {
        Platform::Cat9k => "flash",
        _ => "bootflash",
    };
    if i.platform == Platform::Cat9k {
        if i.export {
            o.line(format!(
                "monitor capture {name} file location flash:{name}.pcap"
            ));
        }
    } else {
        let mb = opt_int("bufferMb", &i.buffer_mb, 1, 100)?.unwrap_or(10);
        let circ = if i.circular { " circular" } else { "" };
        o.line(format!("monitor capture {name} buffer size {mb}{circ}"));
    }
    o.line(format!("monitor capture {name} start"));
    o.stop(W, format!("monitor capture {name} stop"));
    if i.platform == Platform::Cat9k && i.export {
        let d = if i.detailed { " detailed" } else { "" };
        o.stop(W, format!("show monitor capture file flash:{name}.pcap{d}"));
    } else {
        o.stop(W, format!("show monitor capture {name} buffer brief"));
        if i.detailed {
            o.stop(W, format!("show monitor capture {name} buffer detailed"));
        }
        if i.export {
            o.stop(
                W,
                format!("monitor capture {name} export {file}:{name}.pcap"),
            );
        }
    }
    if let Some(t) = tftp {
        if !i.export {
            return Err(super::BuildError {
                field: "tftp".into(),
                message: "turn on Export to .pcap to copy the file".into(),
            });
        }
        o.stop(W, format!("copy {file}:{name}.pcap tftp://{t}/{name}.pcap"));
    }
    if i.cleanup {
        o.stop(W, format!("no monitor capture {name}"));
        if let Some(acl) = acl_used {
            o.stop(W, "configure terminal");
            o.stop(W, format!("no ip access-list extended {acl}"));
            o.stop(W, "end");
        }
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Ping

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PingInput {
    pub target: String,
    pub source: String,
    pub vrf: String,
    pub repeat: String,
    pub size: String,
    pub timeout: String,
    pub df_bit: bool,
    pub ping: bool,
    pub traceroute: bool,
    pub numeric: bool,
}

pub fn ping(i: &PingInput) -> BuildResult<String> {
    let target = opt_target("target", &i.target)?;
    let source = opt_ip_or_ifname("source", &i.source)?;
    let vrf = vrf_part(&opt_name("vrf", &i.vrf, 32)?);
    let repeat = opt_int("repeat", &i.repeat, 1, 100_000)?;
    let size = opt_int("size", &i.size, 36, 18_024)?;
    let timeout = opt_int("timeout", &i.timeout, 0, 3600)?;
    if !i.ping && !i.traceroute {
        return Ok(String::new());
    }
    let t = required("target", target, "enter a destination")?;
    if i.df_bit && t.contains(':') {
        return Err(super::BuildError {
            field: "dfBit".into(),
            message: "df-bit applies to IPv4 only".into(),
        });
    }
    let src = source.map(|s| format!(" source {s}")).unwrap_or_default();
    let mut o = Out::new();
    if i.ping {
        let mut l = format!("ping{vrf} {t}{src}");
        if let Some(n) = repeat {
            l.push_str(&format!(" repeat {n}"));
        }
        if let Some(n) = size {
            l.push_str(&format!(" size {n}"));
        }
        if let Some(n) = timeout {
            l.push_str(&format!(" timeout {n}"));
        }
        if i.df_bit {
            l.push_str(" df-bit");
        }
        o.line(l);
    }
    if i.traceroute {
        let num = if i.numeric { " numeric" } else { "" };
        o.line(format!("traceroute{vrf} {t}{src}{num}"));
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- VPN

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Ike {
    #[default]
    Ikev2,
    Ikev1,
    Both,
}

impl Ike {
    fn v2(self) -> bool {
        matches!(self, Ike::Ikev2 | Ike::Both)
    }
    fn v1(self) -> bool {
        matches!(self, Ike::Ikev1 | Ike::Both)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VpnInput {
    pub peer: String,
    pub ike: Ike,
    pub tunnel_if: String,
    pub status: bool,
    pub phase1: bool,
    pub phase1_detail: bool,
    pub phase2: bool,
    pub config: bool,
    pub debug: bool,
    pub reset: bool,
}

pub fn vpn(i: &VpnInput) -> BuildResult<String> {
    let peer = opt_ipv4("peer", &i.peer)?;
    let tun = opt_ifname("tunnelIf", &i.tunnel_if)?;
    let mut o = Out::new();
    if i.status {
        o.section("Overall status");
        o.line("show crypto session");
        match peer {
            Some(p) => o.line(format!("show crypto session remote {p} detail")),
            None => o.line("show crypto session detail"),
        }
    }
    if i.phase1 {
        o.section("Phase 1");
        let d = if i.phase1_detail { " detail" } else { "" };
        if i.ike.v2() {
            o.line(format!("show crypto ikev2 sa{d}"));
        }
        if i.ike.v1() {
            o.line(format!("show crypto isakmp sa{d}"));
        }
    }
    if i.phase2 {
        o.section("Phase 2 (encaps / decaps counters)");
        match peer {
            Some(p) => o.line(format!("show crypto ipsec sa peer {p}")),
            None => o.line("show crypto ipsec sa | include peer|pkts|local ident|remote ident"),
        }
    }
    if i.config || tun.is_some() {
        o.section("Configuration");
        if i.config {
            o.line("show crypto map");
            if i.ike.v2() {
                o.line("show crypto ikev2 profile");
            }
            o.line("show crypto ipsec profile");
        }
        if let Some(t) = &tun {
            o.line(format!("show interface {t}"));
        }
    }
    if i.reset {
        let p = required("peer", peer, "enter the peer address to scope the reset")?;
        o.caution(
            "tears down the tunnel to this peer",
            vec![
                format!("clear crypto session remote {p}"),
                format!("clear crypto sa peer {p}"),
            ],
        );
    }
    if i.debug {
        let mut cmds = Vec::new();
        if let Some(p) = peer {
            cmds.push(format!("debug crypto condition peer ipv4 {p}"));
        }
        if i.ike.v2() {
            cmds.push("debug crypto ikev2".into());
            cmds.push("debug crypto ikev2 error".into());
        }
        if i.ike.v1() {
            cmds.push("debug crypto isakmp".into());
        }
        cmds.push("debug crypto ipsec".into());
        cmds.push("terminal monitor".into());
        if peer.is_some() {
            o.section("Conditional crypto debug (this peer only)");
            for c in cmds {
                o.line(c);
            }
        } else {
            o.caution(
                "unfiltered crypto debug shows every peer and can load the CPU",
                cmds,
            );
        }
        o.stop("stop the debug", "undebug all");
        if peer.is_some() {
            o.stop("stop the debug", "debug crypto condition reset");
        }
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- HA

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HaInput {
    pub platform: Platform,
    pub interface: String,
    pub group: String,
    pub hsrp: bool,
    pub vrrp: bool,
    pub fhrp_debug: bool,
    pub rg_all: bool,
    pub rg_group: bool,
    pub rg_control: bool,
    pub rg_data: bool,
    pub rg_faults: bool,
    pub rg_reload: bool,
    pub redundancy: bool,
    pub redundancy_states: bool,
    pub switchover_history: bool,
    pub stack: bool,
    pub svl: bool,
}

pub fn ha(i: &HaInput) -> BuildResult<String> {
    let iface = opt_ifname("interface", &i.interface)?;
    let g = opt_int("group", &i.group, 1, 2)?.unwrap_or(1);
    let mut o = Out::new();
    if i.hsrp || i.vrrp {
        o.section("First-hop redundancy");
        if i.hsrp {
            o.line("show standby brief");
            if let Some(f) = &iface {
                o.line(format!("show standby {f}"));
            }
        }
        if i.vrrp {
            o.line("show vrrp brief");
            o.line("show vrrp");
        }
    }
    let rg_any = i.rg_all || i.rg_group || i.rg_control || i.rg_data || i.rg_faults;
    if rg_any && i.platform != Platform::Classic {
        o.section("Redundancy groups (stateful NAT / ZBFW)");
        if i.rg_all {
            o.line("show redundancy application group all");
        }
        if i.rg_group {
            o.line(format!("show redundancy application group {g}"));
        }
        if i.rg_control {
            o.line(format!(
                "show redundancy application control-interface group {g}"
            ));
        }
        if i.rg_data {
            o.line(format!(
                "show redundancy application data-interface group {g}"
            ));
        }
        if i.rg_faults {
            o.line(format!("show redundancy application faults group {g}"));
        }
    }
    let chassis = i.redundancy || i.redundancy_states || i.switchover_history || i.stack;
    if chassis || (i.svl && i.platform == Platform::Cat9k) {
        o.section("Chassis, supervisor and stack");
        if i.redundancy {
            o.line("show redundancy");
        }
        if i.redundancy_states {
            o.line("show redundancy states");
        }
        if i.switchover_history {
            o.line("show redundancy switchover history");
        }
        if i.stack {
            o.line("show switch");
        }
        if i.svl && i.platform == Platform::Cat9k {
            o.line("show stackwise-virtual");
        }
    }
    if i.rg_reload && i.platform != Platform::Classic {
        o.caution(
            "forces a redundancy group role change (syntax pending validation)",
            vec![format!("redundancy application reload group {g} self")],
        );
    }
    if i.fhrp_debug && (i.hsrp || i.vrrp) {
        o.section("FHRP event debug");
        o.line("terminal monitor");
        if i.hsrp {
            o.line("debug standby events");
        }
        if i.vrrp {
            o.line("debug vrrp events");
        }
        o.stop("stop the debug", "undebug all");
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Routing

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RoutingInput {
    pub vrf: String,
    pub dest: String,
    pub src: String,
    pub neighbor: String,
    pub rib: bool,
    pub route_lookup: bool,
    pub summary: bool,
    pub cef: bool,
    pub exact_route: bool,
    pub bgp_summary: bool,
    pub bgp_neighbor: bool,
    pub bgp_advertised: bool,
    pub bgp_received: bool,
    pub bgp_routes: bool,
    pub bgp_prefix: bool,
    pub ospf_neighbor: bool,
    pub ospf_interface: bool,
    pub ospf_database: bool,
    pub pbr: bool,
    pub debug_routing: bool,
    pub debug_bgp: bool,
    pub debug_ospf: bool,
}

pub fn routing(i: &RoutingInput) -> BuildResult<String> {
    let vrf = vrf_part(&opt_name("vrf", &i.vrf, 32)?);
    let dest = opt_ipv4("dest", &i.dest)?;
    let src = opt_ipv4("src", &i.src)?;
    let nbr = opt_ipv4("neighbor", &i.neighbor)?;
    let need_dest = || required("dest", dest, "enter a destination address");
    let need_nbr = || required("neighbor", nbr, "enter the BGP neighbor address");
    let mut o = Out::new();

    if i.rib || i.route_lookup || i.summary {
        o.section("RIB");
        if i.rib {
            o.line(format!("show ip route{vrf}"));
        }
        if i.route_lookup {
            o.line(format!("show ip route{vrf} {}", need_dest()?));
        }
        if i.summary {
            o.line(format!("show ip route{vrf} summary"));
        }
    }
    if i.cef || i.exact_route {
        o.section("FIB (what forwarding uses)");
        if i.cef {
            o.line(format!("show ip cef{vrf} {} detail", need_dest()?));
        }
        if i.exact_route {
            let s = required("src", src, "enter a source address for exact-route")?;
            o.line(format!("show ip cef{vrf} exact-route {s} {}", need_dest()?));
        }
    }
    let bgp_nbr = i.bgp_neighbor || i.bgp_advertised || i.bgp_received || i.bgp_routes;
    if i.bgp_summary || bgp_nbr || i.bgp_prefix {
        o.section("BGP");
        if i.bgp_summary {
            o.line("show ip bgp summary");
            o.line("show bgp ipv4 unicast summary");
        }
        if bgp_nbr {
            let n = need_nbr()?;
            if i.bgp_neighbor {
                o.line(format!("show ip bgp neighbors {n}"));
            }
            if i.bgp_advertised {
                o.line(format!("show ip bgp neighbors {n} advertised-routes"));
            }
            if i.bgp_received {
                o.line(format!("show ip bgp neighbors {n} received-routes"));
            }
            if i.bgp_routes {
                o.line(format!("show ip bgp neighbors {n} routes"));
            }
        }
        if i.bgp_prefix {
            o.line(format!("show ip bgp {}", need_dest()?));
        }
    }
    if i.ospf_neighbor || i.ospf_interface || i.ospf_database {
        o.section("OSPF");
        if i.ospf_neighbor {
            o.line("show ip ospf neighbor");
        }
        if i.ospf_interface {
            o.line("show ip ospf interface brief");
        }
        if i.ospf_database {
            o.line("show ip ospf database");
        }
    }
    if i.pbr {
        o.section("Policy routing");
        o.line("show route-map");
        o.line("show ip policy");
    }
    if i.debug_routing || i.debug_bgp || i.debug_ospf {
        o.section("Debug");
        o.line("terminal monitor");
        if i.debug_bgp {
            o.line(format!("debug ip bgp {} updates", need_nbr()?));
        }
        if i.debug_ospf {
            o.line("debug ip ospf adj");
        }
        if i.debug_routing {
            o.caution(
                "debug ip routing prints every RIB change; heavy on a large or unstable table",
                vec!["debug ip routing".into()],
            );
        }
        o.stop("stop the debug", "undebug all");
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Performance

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PerfInput {
    pub platform: Platform,
    pub interface: String,
    pub cpu_sorted: bool,
    pub cpu_nonzero: bool,
    pub cpu_history: bool,
    pub mem_sorted: bool,
    pub mem_stats: bool,
    pub platform_resources: bool,
    pub cp_brief: bool,
    pub qfp_util: bool,
    pub qfp_drops: bool,
    pub qfp_queue: bool,
    pub iface_detail: bool,
    pub iface_summary: bool,
    pub iface_errors: bool,
    pub controllers: bool,
    pub buffers: bool,
}

pub fn perf(i: &PerfInput) -> BuildResult<String> {
    let iface = opt_ifname("interface", &i.interface)?;
    let xe_family = i.platform != Platform::Classic;
    let xe = i.platform == Platform::Xe;
    let mut o = Out::new();
    if i.cpu_sorted || i.cpu_nonzero || i.cpu_history {
        o.section("Control plane CPU");
        if i.cpu_sorted {
            o.line("show processes cpu sorted");
        }
        if i.cpu_nonzero {
            o.line("show processes cpu sorted 5sec | exclude 0.00");
        }
        if i.cpu_history {
            o.line("show processes cpu history");
        }
    }
    let mem = i.mem_sorted || i.mem_stats || (xe_family && (i.platform_resources || i.cp_brief));
    if mem {
        o.section("Memory and platform health");
        if i.mem_sorted {
            o.line("show processes memory sorted");
        }
        if i.mem_stats {
            o.line("show memory statistics");
        }
        if xe_family && i.platform_resources {
            o.line("show platform resources");
        }
        if xe_family && i.cp_brief {
            o.line("show platform software status control-processor brief");
        }
    }
    if xe && (i.qfp_util || i.qfp_drops || i.qfp_queue) {
        o.section("Dataplane (QFP)");
        if i.qfp_util {
            o.line("show platform hardware qfp active datapath utilization summary");
        }
        if i.qfp_drops {
            o.line("show platform hardware qfp active statistics drop");
        }
        if i.qfp_queue {
            o.line("show platform hardware qfp active infrastructure bqs queue output default all");
        }
    }
    let errs = i.iface_errors && !xe;
    if i.iface_detail || i.iface_summary || errs || i.controllers {
        o.section("Interfaces");
        let need = || required("interface", iface.clone(), "enter an interface name");
        if i.iface_detail {
            o.line(format!("show interfaces {}", need()?));
        }
        if i.iface_summary {
            o.line("show interfaces | include line protocol|rate|drops|errors|CRC");
        }
        if errs {
            o.line("show interfaces counters errors");
        }
        if i.controllers {
            o.line(format!("show controllers {}", need()?));
        }
    }
    if i.buffers && i.platform == Platform::Classic {
        o.section("Buffers");
        o.line("show buffers");
    }
    Ok(o.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_nat_zbfw_and_clears() {
        let i = SessionInput {
            src: "10.1.1.10".into(),
            inside_global: "203.0.113.5".into(),
            nat: true,
            nat_stats: true,
            zbfw: true,
            clear_one: true,
            clear_all_nat: true,
            ..Default::default()
        };
        assert_eq!(
            session(&i).unwrap(),
            "# NAT translations\n\
             show ip nat translations | include 10.1.1.10\n\
             show ip nat statistics\n\n\
             # Zone-Based Firewall sessions\n\
             show policy-firewall sessions platform source-address 10.1.1.10\n\n\
             # Caution: removes this translation; flows using it break\n\
             clear ip nat translation inside 203.0.113.5 10.1.1.10\n\n\
             # Caution: clears every NAT translation, affects every user\n\
             clear ip nat translation *"
        );
    }

    #[test]
    fn session_classic_zbfw_vrf_and_netflow() {
        let i = SessionInput {
            platform: Platform::Classic,
            vrf: "CUST-A".into(),
            monitor: "FNF-MON".into(),
            nat: true,
            zbfw: true,
            zbfw_stats: true,
            netflow: true,
            ..Default::default()
        };
        let out = session(&i).unwrap();
        assert!(out.contains("show ip nat translations vrf CUST-A\n"));
        assert!(out.contains("show policy-map type inspect zone-pair sessions"));
        assert!(!out.contains("stats zone-pair"));
        assert!(out.contains("show flow monitor FNF-MON cache"));
    }

    #[test]
    fn session_requires_fields_for_clear_and_netflow() {
        let i = SessionInput {
            clear_one: true,
            src: "10.1.1.10".into(),
            ..Default::default()
        };
        assert_eq!(session(&i).unwrap_err().field, "insideGlobal");
        let i = SessionInput {
            netflow: true,
            ..Default::default()
        };
        assert_eq!(session(&i).unwrap_err().field, "monitor");
        let i = SessionInput {
            src: "10.1.1.10;reload".into(),
            ..Default::default()
        };
        assert_eq!(session(&i).unwrap_err().field, "src");
        let i = SessionInput {
            vrf: "A\nreload".into(),
            ..Default::default()
        };
        assert_eq!(session(&i).unwrap_err().field, "vrf");
    }

    #[test]
    fn flow_xe_packet_trace() {
        let i = FlowInput {
            prefix: "10.1.1.10".into(),
            fia: true,
            reset_first: true,
            cleanup: true,
            ..Default::default()
        };
        assert_eq!(
            flow(&i).unwrap(),
            "clear platform condition all\n\
             debug platform condition ipv4 10.1.1.10/32 both\n\
             debug platform packet-trace packet 128 fia-trace\n\
             debug platform condition start\n\n\
             # When finished, stop the trace and read the results:\n\
             debug platform condition stop\n\
             show platform packet-trace summary\n\
             show platform packet-trace packet 0\n\
             show platform packet-trace statistics\n\
             show platform hardware qfp active statistics drop\n\
             clear platform condition all\n\
             clear platform packet-trace statistics"
        );
        let i = FlowInput {
            prefix: "10.1.1.0/24".into(),
            interface: "GigabitEthernet0/0/1".into(),
            direction: Direction::In,
            packets: "1024".into(),
            ..Default::default()
        };
        let out = flow(&i).unwrap();
        assert!(out.starts_with(
            "debug platform condition interface GigabitEthernet0/0/1 ipv4 10.1.1.0/24 ingress\n\
             debug platform packet-trace packet 1024\n"
        ));
    }

    #[test]
    fn flow_validation() {
        assert_eq!(flow(&FlowInput::default()).unwrap_err().field, "prefix");
        let i = FlowInput {
            prefix: "10.1.1.10".into(),
            packets: "9000".into(),
            ..Default::default()
        };
        assert_eq!(flow(&i).unwrap_err().field, "packets");
        let i = FlowInput {
            platform: Platform::Classic,
            src: "10.1.1.10".into(),
            acl_number: "150 ; x".into(),
            ..Default::default()
        };
        assert_eq!(flow(&i).unwrap_err().field, "aclNumber");
        let i = FlowInput {
            platform: Platform::Classic,
            src: "10.1.1.10".into(),
            acl_number: "1500".into(),
            ..Default::default()
        };
        assert_eq!(flow(&i).unwrap_err().field, "aclNumber");
    }

    #[test]
    fn flow_classic_acl_debug() {
        let i = FlowInput {
            platform: Platform::Classic,
            src: "10.1.1.10".into(),
            dst: "192.0.2.80".into(),
            detail: true,
            cleanup: true,
            ..Default::default()
        };
        assert_eq!(
            flow(&i).unwrap(),
            "configure terminal\n\
             access-list 199 permit ip host 10.1.1.10 host 192.0.2.80\n\
             access-list 199 permit ip host 192.0.2.80 host 10.1.1.10\n\
             end\n\
             terminal monitor\n\n\
             # Caution: debug ip packet sees process-switched packets only and can load the CPU\n\
             debug ip packet 199 detail\n\n\
             # When finished, stop the debug:\n\
             undebug all\n\
             configure terminal\n\
             no access-list 199\n\
             end"
        );
    }

    #[test]
    fn flow_cat9k_is_notes_only() {
        let i = FlowInput {
            platform: Platform::Cat9k,
            ..Default::default()
        };
        assert!(flow(&i).unwrap().lines().all(|l| l.starts_with('#')));
    }

    #[test]
    fn capture_xe_acl() {
        let i = CaptureInput {
            name: "CAP".into(),
            interface: "GigabitEthernet0/0/1".into(),
            src: "10.1.1.10".into(),
            dst: "192.0.2.80".into(),
            acl_name: "CAP-ACL".into(),
            buffer_mb: "10".into(),
            circular: true,
            export: true,
            tftp: "192.0.2.50".into(),
            cleanup: true,
            ..Default::default()
        };
        assert_eq!(
            capture(&i).unwrap(),
            "configure terminal\n\
             ip access-list extended CAP-ACL\n \
             permit ip host 10.1.1.10 host 192.0.2.80\n \
             permit ip host 192.0.2.80 host 10.1.1.10\n\
             end\n\
             monitor capture CAP interface GigabitEthernet0/0/1 both\n\
             monitor capture CAP access-list CAP-ACL\n\
             monitor capture CAP buffer size 10 circular\n\
             monitor capture CAP start\n\n\
             # When finished, stop the capture and review:\n\
             monitor capture CAP stop\n\
             show monitor capture CAP buffer brief\n\
             monitor capture CAP export bootflash:CAP.pcap\n\
             copy bootflash:CAP.pcap tftp://192.0.2.50/CAP.pcap\n\
             no monitor capture CAP\n\
             configure terminal\n\
             no ip access-list extended CAP-ACL\n\
             end"
        );
    }

    #[test]
    fn capture_inline_control_plane_and_any() {
        let i = CaptureInput {
            name: "CAP".into(),
            control_plane: true,
            src: "10.1.1.10".into(),
            match_mode: MatchMode::Inline,
            ..Default::default()
        };
        let out = capture(&i).unwrap();
        assert!(out.contains("monitor capture CAP control-plane both\n"));
        assert!(out.contains("monitor capture CAP match ipv4 host 10.1.1.10 any\n"));
        let i = CaptureInput {
            name: "CAP".into(),
            interface: "Gi0/0/0".into(),
            ..Default::default()
        };
        assert!(
            capture(&i)
                .unwrap()
                .contains("monitor capture CAP match any\n")
        );
    }

    #[test]
    fn capture_cat9k_file() {
        let i = CaptureInput {
            platform: Platform::Cat9k,
            name: "CAP".into(),
            interface: "GigabitEthernet1/0/1".into(),
            src: "10.1.1.10".into(),
            match_mode: MatchMode::Inline,
            export: true,
            ..Default::default()
        };
        assert_eq!(
            capture(&i).unwrap(),
            "monitor capture CAP interface GigabitEthernet1/0/1 both\n\
             monitor capture CAP match ipv4 host 10.1.1.10 any\n\
             monitor capture CAP file location flash:CAP.pcap\n\
             monitor capture CAP start\n\n\
             # When finished, stop the capture and review:\n\
             monitor capture CAP stop\n\
             show monitor capture file flash:CAP.pcap"
        );
    }

    #[test]
    fn capture_classic() {
        let i = CaptureInput {
            platform: Platform::Classic,
            name: "BUF".into(),
            interface: "GigabitEthernet0/1".into(),
            src: "10.1.1.10".into(),
            circular: true,
            tftp: "192.0.2.50".into(),
            ..Default::default()
        };
        assert_eq!(
            capture(&i).unwrap(),
            "configure terminal\n\
             access-list 199 permit ip host 10.1.1.10 any\n\
             access-list 199 permit ip any host 10.1.1.10\n\
             end\n\
             monitor capture buffer BUF size 2048 max-size 1518 circular\n\
             monitor capture buffer BUF filter access-list 199\n\
             monitor capture point ip cef BUF-PT GigabitEthernet0/1 both\n\
             monitor capture point associate BUF-PT BUF\n\
             monitor capture point start BUF-PT\n\n\
             # When finished, stop the capture and review:\n\
             monitor capture point stop BUF-PT\n\
             show monitor capture buffer BUF dump\n\
             monitor capture buffer BUF export tftp://192.0.2.50/BUF.pcap"
        );
    }

    #[test]
    fn capture_validation() {
        assert_eq!(capture(&CaptureInput::default()).unwrap_err().field, "name");
        let i = CaptureInput {
            name: "CAP".into(),
            ..Default::default()
        };
        assert_eq!(capture(&i).unwrap_err().field, "interface");
        let i = CaptureInput {
            name: "CAP".into(),
            interface: "Gi0/0/0 both\nreload".into(),
            ..Default::default()
        };
        assert_eq!(capture(&i).unwrap_err().field, "interface");
        let i = CaptureInput {
            name: "CAP".into(),
            interface: "Gi0/0/0".into(),
            tftp: "192.0.2.50".into(),
            ..Default::default()
        };
        assert_eq!(capture(&i).unwrap_err().field, "tftp");
    }

    #[test]
    fn ping_and_traceroute() {
        let i = PingInput {
            target: "192.0.2.1".into(),
            source: "Loopback0".into(),
            vrf: "CUST-A".into(),
            repeat: "100".into(),
            size: "1400".into(),
            df_bit: true,
            ping: true,
            traceroute: true,
            numeric: true,
            ..Default::default()
        };
        assert_eq!(
            ping(&i).unwrap(),
            "ping vrf CUST-A 192.0.2.1 source Loopback0 repeat 100 size 1400 df-bit\n\
             traceroute vrf CUST-A 192.0.2.1 source Loopback0 numeric"
        );
        let i = PingInput {
            ping: true,
            ..Default::default()
        };
        assert_eq!(ping(&i).unwrap_err().field, "target");
        let i = PingInput {
            target: "2001:db8::1".into(),
            df_bit: true,
            ping: true,
            ..Default::default()
        };
        assert_eq!(ping(&i).unwrap_err().field, "dfBit");
        let i = PingInput {
            target: "192.0.2.1\nreload".into(),
            ping: true,
            ..Default::default()
        };
        assert_eq!(ping(&i).unwrap_err().field, "target");
    }

    #[test]
    fn vpn_full() {
        let i = VpnInput {
            peer: "203.0.113.2".into(),
            ike: Ike::Ikev2,
            status: true,
            phase1: true,
            phase2: true,
            reset: true,
            debug: true,
            ..Default::default()
        };
        assert_eq!(
            vpn(&i).unwrap(),
            "# Overall status\n\
             show crypto session\n\
             show crypto session remote 203.0.113.2 detail\n\n\
             # Phase 1\n\
             show crypto ikev2 sa\n\n\
             # Phase 2 (encaps / decaps counters)\n\
             show crypto ipsec sa peer 203.0.113.2\n\n\
             # Caution: tears down the tunnel to this peer\n\
             clear crypto session remote 203.0.113.2\n\
             clear crypto sa peer 203.0.113.2\n\n\
             # Conditional crypto debug (this peer only)\n\
             debug crypto condition peer ipv4 203.0.113.2\n\
             debug crypto ikev2\n\
             debug crypto ikev2 error\n\
             debug crypto ipsec\n\
             terminal monitor\n\n\
             # When finished, stop the debug:\n\
             undebug all\n\
             debug crypto condition reset"
        );
    }

    #[test]
    fn vpn_unscoped_debug_is_caution_and_reset_needs_peer() {
        let i = VpnInput {
            ike: Ike::Ikev1,
            debug: true,
            ..Default::default()
        };
        let out = vpn(&i).unwrap();
        assert!(out.starts_with("# Caution: unfiltered crypto debug"));
        assert!(out.contains("debug crypto isakmp"));
        assert!(!out.contains("condition reset"));
        let i = VpnInput {
            reset: true,
            ..Default::default()
        };
        assert_eq!(vpn(&i).unwrap_err().field, "peer");
    }

    #[test]
    fn ha_sections() {
        let i = HaInput {
            platform: Platform::Cat9k,
            interface: "Vlan10".into(),
            hsrp: true,
            rg_group: true,
            rg_reload: true,
            stack: true,
            svl: true,
            fhrp_debug: true,
            ..Default::default()
        };
        let out = ha(&i).unwrap();
        assert!(out.contains("show standby Vlan10"));
        assert!(out.contains("show redundancy application group 1"));
        assert!(out.contains("show stackwise-virtual"));
        assert!(out.contains("# Caution: forces a redundancy group role change"));
        assert!(out.ends_with("# When finished, stop the debug:\nundebug all"));
        let i = HaInput {
            group: "3".into(),
            ..Default::default()
        };
        assert_eq!(ha(&i).unwrap_err().field, "group");
    }

    #[test]
    fn routing_lookups_and_bgp() {
        let i = RoutingInput {
            vrf: "CUST-A".into(),
            dest: "192.0.2.80".into(),
            src: "10.1.1.10".into(),
            neighbor: "203.0.113.2".into(),
            route_lookup: true,
            exact_route: true,
            bgp_advertised: true,
            debug_bgp: true,
            ..Default::default()
        };
        assert_eq!(
            routing(&i).unwrap(),
            "# RIB\n\
             show ip route vrf CUST-A 192.0.2.80\n\n\
             # FIB (what forwarding uses)\n\
             show ip cef vrf CUST-A exact-route 10.1.1.10 192.0.2.80\n\n\
             # BGP\n\
             show ip bgp neighbors 203.0.113.2 advertised-routes\n\n\
             # Debug\n\
             terminal monitor\n\
             debug ip bgp 203.0.113.2 updates\n\n\
             # When finished, stop the debug:\n\
             undebug all"
        );
        let i = RoutingInput {
            bgp_received: true,
            ..Default::default()
        };
        assert_eq!(routing(&i).unwrap_err().field, "neighbor");
        let i = RoutingInput {
            cef: true,
            ..Default::default()
        };
        assert_eq!(routing(&i).unwrap_err().field, "dest");
        let i = RoutingInput {
            exact_route: true,
            dest: "192.0.2.1".into(),
            ..Default::default()
        };
        assert_eq!(routing(&i).unwrap_err().field, "src");
    }

    #[test]
    fn perf_platform_gating() {
        let all = PerfInput {
            interface: "GigabitEthernet0/0/0".into(),
            cpu_sorted: true,
            platform_resources: true,
            qfp_util: true,
            iface_detail: true,
            iface_errors: true,
            buffers: true,
            ..Default::default()
        };
        let xe = perf(&all).unwrap();
        assert!(xe.contains("show platform resources"));
        assert!(xe.contains("qfp active datapath utilization summary"));
        assert!(!xe.contains("show buffers"));
        assert!(!xe.contains("counters errors"));
        let classic = perf(&PerfInput {
            platform: Platform::Classic,
            ..all.clone()
        })
        .unwrap();
        assert!(!classic.contains("platform resources"));
        assert!(!classic.contains("qfp"));
        assert!(classic.contains("show buffers"));
        assert!(classic.contains("show interfaces GigabitEthernet0/0/0"));
        let cat = perf(&PerfInput {
            platform: Platform::Cat9k,
            ..all
        })
        .unwrap();
        assert!(cat.contains("show interfaces counters errors"));
        assert!(!cat.contains("qfp"));
        let i = PerfInput {
            controllers: true,
            ..Default::default()
        };
        assert_eq!(perf(&i).unwrap_err().field, "interface");
    }
}
