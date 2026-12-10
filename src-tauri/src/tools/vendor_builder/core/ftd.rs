//! Cisco Secure Firewall Threat Defense (FTD) troubleshooting command
//! builders. Most commands run at the FTD CLISH prompt (`>`); the ones that
//! need the Lina CLI (`system support diagnostic-cli`, then `enable`) are
//! preceded by a note rather than typed automatically, because `enable`
//! prompts for a password.

use std::net::Ipv4Addr;

use serde::Deserialize;

use super::{
    BuildError, BuildResult, Out, opt_int, opt_ipv4, opt_name, opt_port, opt_target, required,
};

const DIAG_NOTE: &str = "Run in Lina: system support diagnostic-cli, then enable";

/// An FTD interface logical name (nameif), such as `inside` or `outside`.
fn opt_nameif(field: &str, s: &str) -> BuildResult<Option<String>> {
    opt_name(field, s, 48)
}

fn host(ip: Option<Ipv4Addr>) -> String {
    ip.map(|i| format!("host {i}")).unwrap_or("any".into())
}

// ---------------------------------------------------------------- Session

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SessionInput {
    pub src: String,
    pub dst: String,
    pub port: String,
    pub conn: bool,
    pub detail: bool,
    pub long: bool,
    pub count: bool,
    pub xlate: bool,
    pub xlate_count: bool,
    pub flow_offload: bool,
    pub clear_conn: bool,
    pub clear_xlate: bool,
}

pub fn session(i: &SessionInput) -> BuildResult<String> {
    let src = opt_ipv4("src", &i.src)?;
    let dst = opt_ipv4("dst", &i.dst)?;
    let port = opt_port("port", &i.port)?;
    let mut o = Out::new();
    let mut filter = String::new();
    if let Some(s) = src {
        filter.push_str(&format!(" address {s}"));
    }
    if let Some(d) = dst {
        filter.push_str(&format!(" address {d}"));
    }
    if let Some(p) = port {
        filter.push_str(&format!(" port {p}"));
    }
    if i.conn || i.count {
        o.section("Connections (Lina)");
        if i.conn {
            let mut l = format!("show conn{filter}");
            if i.detail {
                l.push_str(" detail");
            }
            if i.long {
                l.push_str(" long");
            }
            o.line(l);
        }
        if i.count {
            o.line("show conn count");
        }
    }
    if i.xlate || i.xlate_count {
        o.section("NAT translations");
        if i.xlate {
            match src {
                Some(s) => o.line(format!("show xlate local {s}")),
                None => o.line("show xlate"),
            }
        }
        if i.xlate_count {
            o.line("show xlate count");
        }
    }
    if i.flow_offload {
        o.section("Offloaded flows (offload-capable platforms)");
        o.line("show flow-offload flow");
    }
    let mut clears = Vec::new();
    if i.clear_conn {
        let s = required("src", src, "enter a source address to scope clear conn")?;
        match dst {
            Some(d) => clears.push(format!("clear conn address {s} address {d}")),
            None => clears.push(format!("clear conn address {s}")),
        }
    }
    if i.clear_xlate {
        let s = required("src", src, "enter a source address to scope clear xlate")?;
        clears.push(format!("clear xlate local {s}"));
    }
    o.caution("drops the matching connections", clears);
    Ok(o.finish())
}

// ---------------------------------------------------------------- Debug flow

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Proto {
    #[default]
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FlowInput {
    pub interface: String,
    pub src: String,
    pub dst: String,
    pub proto: Proto,
    pub sport: String,
    pub dport: String,
    pub icmp_type: String,
    pub icmp_code: String,
    pub packet_tracer: bool,
    pub detailed: bool,
    pub capture_trace: bool,
    pub capture_name: String,
    pub trace_packet: String,
    pub support_trace: bool,
    pub engine_debug: bool,
    pub asp_drop: bool,
    pub asp_capture: bool,
    pub clear_asp: bool,
    pub cleanup: bool,
}

/// `packet-tracer input ...` line shared by the flow and VPN builders.
fn packet_tracer(
    iface: &str,
    proto: Proto,
    src: Ipv4Addr,
    sport: u16,
    dst: Ipv4Addr,
    dport_or_icmp: (u16, u64, u64),
    detailed: bool,
) -> String {
    let d = if detailed { " detailed" } else { "" };
    match proto {
        Proto::Tcp => format!(
            "packet-tracer input {iface} tcp {src} {sport} {dst} {}{d}",
            dport_or_icmp.0
        ),
        Proto::Udp => format!(
            "packet-tracer input {iface} udp {src} {sport} {dst} {}{d}",
            dport_or_icmp.0
        ),
        Proto::Icmp => format!(
            "packet-tracer input {iface} icmp {src} {} {} {dst}{d}",
            dport_or_icmp.1, dport_or_icmp.2
        ),
    }
}

pub fn flow(i: &FlowInput) -> BuildResult<String> {
    let iface = opt_nameif("interface", &i.interface)?;
    let src = opt_ipv4("src", &i.src)?;
    let dst = opt_ipv4("dst", &i.dst)?;
    let sport = opt_port("sport", &i.sport)?;
    let dport = opt_port("dport", &i.dport)?;
    let itype = opt_int("icmpType", &i.icmp_type, 0, 255)?;
    let icode = opt_int("icmpCode", &i.icmp_code, 0, 255)?;
    let cap = opt_name("captureName", &i.capture_name, 32)?;
    let trace_n = opt_int("tracePacket", &i.trace_packet, 1, 1_000_000)?.unwrap_or(1);
    let mut o = Out::new();

    if i.packet_tracer {
        let f = required(
            "interface",
            iface.clone(),
            "enter the ingress interface (nameif)",
        )?;
        let s = required("src", src, "enter the source address")?;
        let d = required("dst", dst, "enter the destination address")?;
        let (sp, dp) = if i.proto == Proto::Icmp {
            (0, 0)
        } else {
            (
                sport.unwrap_or(12345),
                required("dport", dport, "enter the destination port")?,
            )
        };
        o.section("Synthetic packet (proves policy, not that the real packet arrived)");
        o.line(packet_tracer(
            &f,
            i.proto,
            s,
            sp,
            d,
            (dp, itype.unwrap_or(8), icode.unwrap_or(0)),
            i.detailed,
        ));
    }
    if i.capture_trace {
        let f = required(
            "interface",
            iface,
            "enter the interface (nameif) to capture on",
        )?;
        let n = required("captureName", cap, "enter a capture name")?;
        o.section("Real traffic trace");
        o.line(format!(
            "capture {n} interface {f} trace detail match ip {} {}",
            host(src),
            host(dst)
        ));
        const W: &str = "read the trace";
        o.stop(W, format!("show capture {n}"));
        o.stop(
            W,
            format!("show capture {n} trace packet-number {trace_n} detail"),
        );
        if i.cleanup {
            o.stop(W, format!("no capture {n}"));
        }
    }
    if i.support_trace || i.engine_debug {
        o.section("Lina and Snort verdicts (interactive prompts; Ctrl+C to stop)");
        if i.support_trace {
            o.line("system support trace");
        }
        if i.engine_debug {
            o.line("system support firewall-engine-debug");
        }
    }
    if i.asp_drop || i.asp_capture {
        o.section("Drop reasons");
        if i.asp_drop {
            o.line("show asp drop");
        }
        if i.asp_capture {
            o.line("capture ASPDROP type asp-drop all");
            o.stop("read the drop capture", "show capture ASPDROP");
            if i.cleanup {
                o.stop("read the drop capture", "no capture ASPDROP");
            }
        }
    }
    if i.clear_asp {
        o.caution(
            "resets the ASP drop counters for everyone",
            vec!["clear asp drop".into()],
        );
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Capture

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CaptureInput {
    pub name: String,
    pub interface: String,
    pub egress: String,
    pub src: String,
    pub dst: String,
    pub buffer: String,
    pub circular: bool,
    pub detail: bool,
    pub dump: bool,
    pub export: bool,
    pub snort: bool,
    pub cleanup: bool,
}

pub fn capture(i: &CaptureInput) -> BuildResult<String> {
    let name = opt_name("name", &i.name, 32)?;
    let iface = opt_nameif("interface", &i.interface)?;
    let egress = opt_nameif("egress", &i.egress)?;
    let src = opt_ipv4("src", &i.src)?;
    let dst = opt_ipv4("dst", &i.dst)?;
    let buffer = opt_int("buffer", &i.buffer, 1534, 1_073_741_824)?;
    let mut o = Out::new();
    const W: &str = "review and remove the capture";

    if iface.is_some() || egress.is_some() {
        let n = required("name", name, "enter a capture name")?;
        let f = required("interface", iface, "enter the ingress interface (nameif)")?;
        let mut opts = String::new();
        if let Some(b) = buffer {
            opts.push_str(&format!(" buffer {b}"));
        }
        if i.circular {
            opts.push_str(" circular-buffer");
        }
        o.line(format!(
            "capture {n} interface {f}{opts} match ip {} {}",
            host(src),
            host(dst)
        ));
        let out_name = format!("{n}-OUT");
        if let Some(e) = &egress {
            // Post-NAT the source may change, so the egress side matches on
            // the destination only.
            o.line(format!(
                "capture {out_name} interface {e}{opts} match ip any {}",
                host(dst)
            ));
        }
        o.stop(W, "show capture");
        o.stop(W, format!("show capture {n}"));
        if i.detail {
            o.stop(W, format!("show capture {n} detail"));
        }
        if i.dump {
            o.stop(W, format!("show capture {n} dump"));
        }
        if egress.is_some() {
            o.stop(W, format!("show capture {out_name}"));
        }
        if i.export {
            o.stop_note(W, DIAG_NOTE);
            o.stop(W, format!("copy /pcap capture:{n} disk0:{n}.pcap"));
            o.stop_note(W, "In expert mode the file is under /mnt/disk0/");
        }
        if i.cleanup {
            o.stop(W, format!("no capture {n}"));
            if egress.is_some() {
                o.stop(W, format!("no capture {out_name}"));
            }
        }
    }
    if i.snort {
        o.section("Snort-side capture (prompts for domain and tcpdump options)");
        o.line("capture-traffic");
    }
    if o.is_empty() && (src.is_some() || dst.is_some()) {
        return Err(BuildError {
            field: "interface".into(),
            message: "enter the interface (nameif) to capture on".into(),
        });
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Ping

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PingMode {
    /// ICMP from a data interface.
    #[default]
    Data,
    /// TCP ping to a port.
    Tcp,
    /// From the management interface.
    System,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PingInput {
    pub target: String,
    pub interface: String,
    pub mode: PingMode,
    pub port: String,
    pub repeat: String,
    pub size: String,
    pub timeout: String,
    pub ping: bool,
    pub traceroute: bool,
}

pub fn ping(i: &PingInput) -> BuildResult<String> {
    let target = opt_target("target", &i.target)?;
    let iface = opt_nameif("interface", &i.interface)?;
    let port = opt_port("port", &i.port)?;
    let repeat = opt_int("repeat", &i.repeat, 1, 100_000)?;
    let size = opt_int("size", &i.size, 28, 65_535)?;
    let timeout = opt_int("timeout", &i.timeout, 1, 3600)?;
    if !i.ping && !i.traceroute {
        return Ok(String::new());
    }
    let t = required("target", target, "enter a destination")?;
    let ifpart = iface
        .as_ref()
        .map(|f| format!(" interface {f}"))
        .unwrap_or_default();
    let mut o = Out::new();
    if i.ping {
        let mut l = match i.mode {
            PingMode::Data => format!("ping{ifpart} {t}"),
            PingMode::Tcp => {
                let p = required("port", port, "enter the TCP port for a TCP ping")?;
                format!("ping tcp{ifpart} {t} {p}")
            }
            PingMode::System => format!("ping system {t}"),
        };
        if let Some(n) = repeat {
            l.push_str(&format!(" repeat {n}"));
        }
        if i.mode != PingMode::Tcp
            && let Some(n) = size
        {
            l.push_str(&format!(" size {n}"));
        }
        if let Some(n) = timeout {
            l.push_str(&format!(" timeout {n}"));
        }
        o.line(l);
    }
    if i.traceroute {
        match &iface {
            Some(f) => o.line(format!("traceroute {t} source {f}")),
            None => o.line(format!("traceroute {t}")),
        }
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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VpnInput {
    pub peer: String,
    pub ike: Ike,
    pub summary: bool,
    pub l2l: bool,
    pub ike_sa: bool,
    pub ike_detail: bool,
    pub ipsec_sa: bool,
    pub test_traffic: bool,
    pub test_interface: String,
    pub test_src: String,
    pub test_dst: String,
    pub test_port: String,
    pub reset: bool,
    pub debug: bool,
    pub level: String,
}

pub fn vpn(i: &VpnInput) -> BuildResult<String> {
    let peer = opt_ipv4("peer", &i.peer)?;
    let level = opt_int("level", &i.level, 1, 255)?.unwrap_or(127);
    let v2 = matches!(i.ike, Ike::Ikev2 | Ike::Both);
    let v1 = matches!(i.ike, Ike::Ikev1 | Ike::Both);
    let mut o = Out::new();
    if i.summary || i.l2l {
        o.section("Overall status");
        if i.summary {
            o.line("show vpn-sessiondb summary");
        }
        if i.l2l {
            match peer {
                Some(p) => o.line(format!(
                    "show vpn-sessiondb detail l2l filter ipaddress {p}"
                )),
                None => o.line("show vpn-sessiondb l2l"),
            }
        }
    }
    if i.ike_sa {
        o.section("Phase 1");
        let d = if i.ike_detail { " detail" } else { "" };
        if v2 {
            o.line(format!("show crypto ikev2 sa{d}"));
        }
        if v1 {
            o.line(format!("show crypto ikev1 sa{d}"));
        }
    }
    if i.ipsec_sa {
        o.section("Phase 2 (encrypt / decrypt counters)");
        match peer {
            Some(p) => o.line(format!("show crypto ipsec sa peer {p}")),
            None => o.line("show crypto ipsec sa | include peer|pkts|ident"),
        }
    }
    if i.test_traffic {
        let f = required(
            "testInterface",
            opt_nameif("testInterface", &i.test_interface)?,
            "enter the inside interface (nameif)",
        )?;
        let s = required(
            "testSrc",
            opt_ipv4("testSrc", &i.test_src)?,
            "enter a local protected host",
        )?;
        let d = required(
            "testDst",
            opt_ipv4("testDst", &i.test_dst)?,
            "enter a remote protected host",
        )?;
        let p = opt_port("testPort", &i.test_port)?.unwrap_or(443);
        o.section("Interesting traffic (brings the tunnel up if it is down)");
        o.line(packet_tracer(&f, Proto::Tcp, s, 12345, d, (p, 0, 0), true));
    }
    if i.reset {
        let p = required("peer", peer, "enter the peer address to scope the reset")?;
        o.caution(
            "tears down the tunnel to this peer",
            vec![
                format!("vpn-sessiondb logoff ipaddress {p} noconfirm"),
                format!("clear crypto ipsec sa peer {p}"),
            ],
        );
    }
    if i.debug {
        let mut cmds = vec![format!("# {DIAG_NOTE}")];
        if let Some(p) = peer {
            cmds.push(format!("debug crypto condition peer {p}"));
        }
        if v2 {
            cmds.push(format!("debug crypto ikev2 protocol {level}"));
            cmds.push(format!("debug crypto ikev2 platform {level}"));
        }
        if v1 {
            cmds.push(format!("debug crypto ikev1 {level}"));
        }
        cmds.push(format!("debug crypto ipsec {level}"));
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

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum RoleChange {
    #[default]
    None,
    /// Run on the active unit: it becomes standby.
    MakeStandby,
    /// Run on the standby unit: it becomes active.
    MakeActive,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HaInput {
    pub failover: bool,
    pub state: bool,
    pub history: bool,
    pub interface: bool,
    pub running_config: bool,
    pub ha_config: bool,
    pub debug: bool,
    pub role_change: RoleChange,
    pub cluster_info: bool,
    pub cluster_health: bool,
    pub cluster_history: bool,
    pub cluster_conn: bool,
}

pub fn ha(i: &HaInput) -> BuildResult<String> {
    let mut o = Out::new();
    let fo = i.failover || i.state || i.history || i.interface || i.running_config || i.ha_config;
    if fo {
        o.section("Failover pair");
        if i.failover {
            o.line("show failover");
        }
        if i.state {
            o.line("show failover state");
        }
        if i.history {
            o.line("show failover history");
        }
        if i.interface {
            o.line("show failover interface");
        }
        if i.running_config {
            o.line("show running-config failover");
        }
        if i.ha_config {
            o.line("show high-availability config");
        }
    }
    if i.cluster_info || i.cluster_health || i.cluster_history || i.cluster_conn {
        o.section("Clustering");
        if i.cluster_info {
            o.line("show cluster info");
        }
        if i.cluster_health {
            o.line("show cluster info health");
        }
        if i.cluster_history {
            o.line("show cluster history");
        }
        if i.cluster_conn {
            o.line("show cluster conn count");
        }
    }
    match i.role_change {
        RoleChange::None => {}
        RoleChange::MakeStandby => o.caution(
            "forces a failover; run on the active unit (normally done from FMC)",
            vec![format!("# {DIAG_NOTE}"), "no failover active".into()],
        ),
        RoleChange::MakeActive => o.caution(
            "forces a failover; run on the standby unit (normally done from FMC)",
            vec![format!("# {DIAG_NOTE}"), "failover active".into()],
        ),
    }
    if i.debug {
        o.section(DIAG_NOTE);
        o.line("debug fover fail");
        o.line("debug fover switch");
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
    pub neighbor: String,
    pub route: bool,
    pub route_lookup: bool,
    pub summary: bool,
    pub asp_routing: bool,
    pub bgp_summary: bool,
    pub bgp_neighbor: bool,
    pub bgp_advertised: bool,
    pub bgp_routes: bool,
    pub bgp_prefix: bool,
    pub ospf_neighbor: bool,
    pub ospf_interface: bool,
    pub ospf_database: bool,
    pub policy_route: bool,
    pub debug_bgp: bool,
    pub debug_ospf: bool,
}

pub fn routing(i: &RoutingInput) -> BuildResult<String> {
    let vrf = opt_name("vrf", &i.vrf, 32)?
        .map(|v| format!(" vrf {v}"))
        .unwrap_or_default();
    let dest = opt_ipv4("dest", &i.dest)?;
    let nbr = opt_ipv4("neighbor", &i.neighbor)?;
    let need_dest = || required("dest", dest, "enter a destination address");
    let need_nbr = || required("neighbor", nbr, "enter the BGP neighbor address");
    let mut o = Out::new();
    if i.route || i.route_lookup || i.summary || i.asp_routing {
        o.section("Routing table");
        if i.route {
            o.line(format!("show route{vrf}"));
        }
        if i.route_lookup {
            o.line(format!("show route{vrf} {}", need_dest()?));
        }
        if i.summary {
            o.line(format!("show route{vrf} summary"));
        }
        if i.asp_routing {
            o.line("show asp table routing");
        }
    }
    let nb = i.bgp_neighbor || i.bgp_advertised || i.bgp_routes;
    if i.bgp_summary || nb || i.bgp_prefix {
        o.section("BGP");
        if i.bgp_summary {
            o.line("show bgp summary");
        }
        if nb {
            let n = need_nbr()?;
            if i.bgp_neighbor {
                o.line(format!("show bgp neighbors {n}"));
            }
            if i.bgp_advertised {
                o.line(format!("show bgp neighbors {n} advertised-routes"));
            }
            if i.bgp_routes {
                o.line(format!("show bgp neighbors {n} routes"));
            }
        }
        if i.bgp_prefix {
            o.line(format!("show bgp {}", need_dest()?));
        }
    }
    if i.ospf_neighbor || i.ospf_interface || i.ospf_database {
        o.section("OSPF");
        if i.ospf_neighbor {
            o.line("show ospf neighbor");
        }
        if i.ospf_interface {
            o.line("show ospf interface");
        }
        if i.ospf_database {
            o.line("show ospf database");
        }
    }
    if i.policy_route {
        o.section("Policy-based routing");
        o.line("show policy-route");
    }
    if i.debug_bgp || i.debug_ospf {
        o.section(DIAG_NOTE);
        if i.debug_bgp {
            o.line(format!("debug ip bgp {} events", need_nbr()?));
        }
        if i.debug_ospf {
            o.line("debug ospf adj");
        }
        o.stop("stop the debug", "undebug all");
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Performance

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PerfInput {
    pub interface: String,
    pub cpu_usage: bool,
    pub cpu_detailed: bool,
    pub cpu_system: bool,
    pub memory: bool,
    pub memory_detail: bool,
    pub perfmon: bool,
    pub traffic: bool,
    pub conn_count: bool,
    pub xlate_count: bool,
    pub resource_usage: bool,
    pub iface_detail: bool,
    pub iface_summary: bool,
    pub asp_drop: bool,
    pub blocks: bool,
    pub snort_stats: bool,
    pub snort_dp: bool,
    pub expert_top: bool,
}

pub fn perf(i: &PerfInput) -> BuildResult<String> {
    let iface = opt_nameif("interface", &i.interface)?;
    let mut o = Out::new();
    if i.cpu_usage || i.cpu_detailed || i.cpu_system {
        o.section("CPU (Lina)");
        if i.cpu_usage {
            o.line("show cpu usage");
        }
        if i.cpu_detailed {
            o.line("show cpu detailed");
        }
        if i.cpu_system {
            o.line("show cpu system");
        }
    }
    if i.memory || i.memory_detail {
        o.section("Memory");
        if i.memory {
            o.line("show memory");
        }
        if i.memory_detail {
            o.line("show memory detail");
        }
    }
    let tp = i.perfmon || i.traffic || i.conn_count || i.xlate_count || i.resource_usage;
    if tp {
        o.section("Throughput and connection rate");
        if i.perfmon {
            o.line("show perfmon");
        }
        if i.traffic {
            o.line("show traffic");
        }
        if i.conn_count {
            o.line("show conn count");
        }
        if i.xlate_count {
            o.line("show xlate count");
        }
        if i.resource_usage {
            o.line("show resource usage");
        }
    }
    if i.iface_detail || i.iface_summary || i.asp_drop || i.blocks {
        o.section("Interfaces and drops");
        if i.iface_detail {
            let f = required("interface", iface, "enter an interface (nameif)")?;
            o.line(format!("show interface {f}"));
        }
        if i.iface_summary {
            o.line("show interface | include line protocol|rate|overrun|underrun|no buffer");
        }
        if i.asp_drop {
            o.line("show asp drop");
        }
        if i.blocks {
            o.line("show blocks");
        }
    }
    if i.snort_stats || i.snort_dp {
        o.section("Snort");
        if i.snort_stats {
            o.line("show snort statistics");
        }
        if i.snort_dp {
            o.line("show asp inspect-dp snort");
        }
    }
    if i.expert_top {
        o.section("Linux shell (expert mode): use with care; q exits top");
        o.line("expert");
        o.line("top");
    }
    Ok(o.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_conn_xlate_and_clear() {
        let i = SessionInput {
            src: "10.1.1.10".into(),
            dst: "192.0.2.80".into(),
            conn: true,
            detail: true,
            xlate: true,
            clear_conn: true,
            clear_xlate: true,
            ..Default::default()
        };
        assert_eq!(
            session(&i).unwrap(),
            "# Connections (Lina)\n\
             show conn address 10.1.1.10 address 192.0.2.80 detail\n\n\
             # NAT translations\n\
             show xlate local 10.1.1.10\n\n\
             # Caution: drops the matching connections\n\
             clear conn address 10.1.1.10 address 192.0.2.80\n\
             clear xlate local 10.1.1.10"
        );
        let i = SessionInput {
            port: "443".into(),
            conn: true,
            ..Default::default()
        };
        assert_eq!(
            session(&i).unwrap(),
            "# Connections (Lina)\nshow conn port 443"
        );
    }

    #[test]
    fn session_unscoped_clear_rejected() {
        let i = SessionInput {
            clear_conn: true,
            ..Default::default()
        };
        assert_eq!(session(&i).unwrap_err().field, "src");
        let i = SessionInput {
            port: "443;reload".into(),
            ..Default::default()
        };
        assert_eq!(session(&i).unwrap_err().field, "port");
    }

    #[test]
    fn flow_packet_tracer_variants() {
        let mut i = FlowInput {
            interface: "inside".into(),
            src: "10.1.1.10".into(),
            dst: "192.0.2.80".into(),
            dport: "443".into(),
            packet_tracer: true,
            detailed: true,
            ..Default::default()
        };
        assert_eq!(
            flow(&i).unwrap(),
            "# Synthetic packet (proves policy, not that the real packet arrived)\n\
             packet-tracer input inside tcp 10.1.1.10 12345 192.0.2.80 443 detailed"
        );
        i.proto = Proto::Icmp;
        assert!(
            flow(&i)
                .unwrap()
                .ends_with("packet-tracer input inside icmp 10.1.1.10 8 0 192.0.2.80 detailed")
        );
        i.proto = Proto::Udp;
        i.dport = String::new();
        assert_eq!(flow(&i).unwrap_err().field, "dport");
        i.interface = "inside outside".into();
        assert_eq!(flow(&i).unwrap_err().field, "interface");
    }

    #[test]
    fn flow_capture_trace_and_asp() {
        let i = FlowInput {
            interface: "inside".into(),
            src: "10.1.1.10".into(),
            dst: "192.0.2.80".into(),
            capture_trace: true,
            capture_name: "TRACE".into(),
            asp_drop: true,
            clear_asp: true,
            cleanup: true,
            ..Default::default()
        };
        assert_eq!(
            flow(&i).unwrap(),
            "# Real traffic trace\n\
             capture TRACE interface inside trace detail match ip host 10.1.1.10 host 192.0.2.80\n\n\
             # Drop reasons\n\
             show asp drop\n\n\
             # Caution: resets the ASP drop counters for everyone\n\
             clear asp drop\n\n\
             # When finished, read the trace:\n\
             show capture TRACE\n\
             show capture TRACE trace packet-number 1 detail\n\
             no capture TRACE"
        );
    }

    #[test]
    fn capture_both_sides_and_export() {
        let i = CaptureInput {
            name: "CAP".into(),
            interface: "inside".into(),
            egress: "outside".into(),
            src: "10.1.1.10".into(),
            dst: "192.0.2.80".into(),
            buffer: "33554432".into(),
            circular: true,
            export: true,
            cleanup: true,
            ..Default::default()
        };
        assert_eq!(
            capture(&i).unwrap(),
            "capture CAP interface inside buffer 33554432 circular-buffer match ip host 10.1.1.10 host 192.0.2.80\n\
             capture CAP-OUT interface outside buffer 33554432 circular-buffer match ip any host 192.0.2.80\n\n\
             # When finished, review and remove the capture:\n\
             show capture\n\
             show capture CAP\n\
             show capture CAP-OUT\n\
             # Run in Lina: system support diagnostic-cli, then enable\n\
             copy /pcap capture:CAP disk0:CAP.pcap\n\
             # In expert mode the file is under /mnt/disk0/\n\
             no capture CAP\n\
             no capture CAP-OUT"
        );
    }

    #[test]
    fn capture_validation() {
        let i = CaptureInput {
            src: "10.1.1.10".into(),
            ..Default::default()
        };
        assert_eq!(capture(&i).unwrap_err().field, "interface");
        let i = CaptureInput {
            interface: "inside".into(),
            ..Default::default()
        };
        assert_eq!(capture(&i).unwrap_err().field, "name");
        let i = CaptureInput {
            name: "CAP".into(),
            interface: "inside".into(),
            buffer: "100".into(),
            ..Default::default()
        };
        assert_eq!(capture(&i).unwrap_err().field, "buffer");
    }

    #[test]
    fn ping_modes() {
        let mut i = PingInput {
            target: "192.0.2.1".into(),
            interface: "outside".into(),
            repeat: "10".into(),
            size: "1400".into(),
            ping: true,
            traceroute: true,
            ..Default::default()
        };
        assert_eq!(
            ping(&i).unwrap(),
            "ping interface outside 192.0.2.1 repeat 10 size 1400\n\
             traceroute 192.0.2.1 source outside"
        );
        i.mode = PingMode::Tcp;
        assert_eq!(ping(&i).unwrap_err().field, "port");
        i.port = "443".into();
        assert!(
            ping(&i)
                .unwrap()
                .starts_with("ping tcp interface outside 192.0.2.1 443 repeat 10\n")
        );
        i.mode = PingMode::System;
        assert!(ping(&i).unwrap().starts_with("ping system 192.0.2.1"));
    }

    #[test]
    fn vpn_full() {
        let i = VpnInput {
            peer: "203.0.113.2".into(),
            summary: true,
            l2l: true,
            ike_sa: true,
            ipsec_sa: true,
            reset: true,
            debug: true,
            ..Default::default()
        };
        assert_eq!(
            vpn(&i).unwrap(),
            "# Overall status\n\
             show vpn-sessiondb summary\n\
             show vpn-sessiondb detail l2l filter ipaddress 203.0.113.2\n\n\
             # Phase 1\n\
             show crypto ikev2 sa\n\n\
             # Phase 2 (encrypt / decrypt counters)\n\
             show crypto ipsec sa peer 203.0.113.2\n\n\
             # Caution: tears down the tunnel to this peer\n\
             vpn-sessiondb logoff ipaddress 203.0.113.2 noconfirm\n\
             clear crypto ipsec sa peer 203.0.113.2\n\n\
             # Conditional crypto debug (this peer only)\n\
             # Run in Lina: system support diagnostic-cli, then enable\n\
             debug crypto condition peer 203.0.113.2\n\
             debug crypto ikev2 protocol 127\n\
             debug crypto ikev2 platform 127\n\
             debug crypto ipsec 127\n\n\
             # When finished, stop the debug:\n\
             undebug all\n\
             debug crypto condition reset"
        );
    }

    #[test]
    fn vpn_test_traffic_and_validation() {
        let i = VpnInput {
            test_traffic: true,
            test_interface: "inside".into(),
            test_src: "10.1.1.10".into(),
            test_dst: "192.168.50.10".into(),
            ..Default::default()
        };
        assert!(vpn(&i).unwrap().ends_with(
            "packet-tracer input inside tcp 10.1.1.10 12345 192.168.50.10 443 detailed"
        ));
        let i = VpnInput {
            reset: true,
            ..Default::default()
        };
        assert_eq!(vpn(&i).unwrap_err().field, "peer");
        let i = VpnInput {
            debug: true,
            level: "300".into(),
            ..Default::default()
        };
        assert_eq!(vpn(&i).unwrap_err().field, "level");
    }

    #[test]
    fn ha_role_change_is_caution() {
        let i = HaInput {
            failover: true,
            history: true,
            role_change: RoleChange::MakeStandby,
            ..Default::default()
        };
        assert_eq!(
            ha(&i).unwrap(),
            "# Failover pair\n\
             show failover\n\
             show failover history\n\n\
             # Caution: forces a failover; run on the active unit (normally done from FMC)\n\
             # Run in Lina: system support diagnostic-cli, then enable\n\
             no failover active"
        );
    }

    #[test]
    fn routing_vrf_and_requirements() {
        let i = RoutingInput {
            vrf: "CUST-A".into(),
            dest: "192.0.2.80".into(),
            route_lookup: true,
            bgp_prefix: true,
            ..Default::default()
        };
        assert_eq!(
            routing(&i).unwrap(),
            "# Routing table\nshow route vrf CUST-A 192.0.2.80\n\n# BGP\nshow bgp 192.0.2.80"
        );
        let i = RoutingInput {
            debug_bgp: true,
            ..Default::default()
        };
        assert_eq!(routing(&i).unwrap_err().field, "neighbor");
    }

    #[test]
    fn perf_sections() {
        let i = PerfInput {
            interface: "inside".into(),
            cpu_usage: true,
            iface_detail: true,
            snort_dp: true,
            expert_top: true,
            ..Default::default()
        };
        let out = perf(&i).unwrap();
        assert!(out.contains("show cpu usage"));
        assert!(out.contains("show interface inside"));
        assert!(out.contains("show asp inspect-dp snort"));
        assert!(out.ends_with("expert\ntop"));
        let i = PerfInput {
            iface_detail: true,
            ..Default::default()
        };
        assert_eq!(perf(&i).unwrap_err().field, "interface");
    }
}
