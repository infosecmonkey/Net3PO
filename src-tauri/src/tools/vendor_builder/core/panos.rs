//! Palo Alto Networks PAN-OS troubleshooting command builders. Routing
//! commands cover both the legacy routing engine and the Advanced Routing
//! Engine (ARE).

use std::net::Ipv4Addr;

use serde::Deserialize;

use super::{
    BuildError, BuildResult, Out, opt_file, opt_ifname, opt_int, opt_ipv4, opt_name, opt_port,
    opt_quoted_name, opt_scp_dest, opt_target, required,
};

const PD: &str = "debug dataplane packet-diag";

fn zone(field: &str, s: &str) -> BuildResult<Option<String>> {
    opt_name(field, s, 31)
}

/// `set filter match` lines for packet-diag, forward and optionally reverse.
fn diag_filter(
    src: Option<Ipv4Addr>,
    dst: Option<Ipv4Addr>,
    dport: Option<u16>,
    proto: Option<u64>,
    reverse: bool,
) -> Vec<String> {
    let mut fwd = String::new();
    let mut rev = String::new();
    if let Some(s) = src {
        fwd.push_str(&format!(" source {s}"));
    }
    if let Some(d) = dst {
        fwd.push_str(&format!(" destination {d}"));
        rev.push_str(&format!(" source {d}"));
    }
    if let Some(s) = src {
        rev.push_str(&format!(" destination {s}"));
    }
    if let Some(p) = dport {
        fwd.push_str(&format!(" destination-port {p}"));
        rev.push_str(&format!(" source-port {p}"));
    }
    if let Some(p) = proto {
        fwd.push_str(&format!(" protocol {p}"));
        rev.push_str(&format!(" protocol {p}"));
    }
    if fwd.is_empty() {
        return Vec::new();
    }
    let mut v = vec![format!("{PD} set filter match{fwd}")];
    if reverse {
        v.push(format!("{PD} set filter match{rev}"));
    }
    v.push(format!("{PD} set filter on"));
    v
}

// ---------------------------------------------------------------- Session

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SessionInput {
    pub from_zone: String,
    pub to_zone: String,
    pub src: String,
    pub dst: String,
    pub dport: String,
    pub protocol: String,
    pub application: String,
    pub rule: String,
    pub session_id: String,
    pub list: bool,
    pub detail: bool,
    pub info: bool,
    pub clear_id: bool,
    pub clear_filter: bool,
}

pub fn session(i: &SessionInput) -> BuildResult<String> {
    let mut filter = String::new();
    if let Some(z) = zone("fromZone", &i.from_zone)? {
        filter.push_str(&format!(" from {z}"));
    }
    if let Some(z) = zone("toZone", &i.to_zone)? {
        filter.push_str(&format!(" to {z}"));
    }
    if let Some(s) = opt_ipv4("src", &i.src)? {
        filter.push_str(&format!(" source {s}"));
    }
    if let Some(d) = opt_ipv4("dst", &i.dst)? {
        filter.push_str(&format!(" destination {d}"));
    }
    if let Some(p) = opt_port("dport", &i.dport)? {
        filter.push_str(&format!(" destination-port {p}"));
    }
    if let Some(p) = opt_int("protocol", &i.protocol, 0, 255)? {
        filter.push_str(&format!(" protocol {p}"));
    }
    if let Some(a) = opt_name("application", &i.application, 63)? {
        filter.push_str(&format!(" application {a}"));
    }
    if let Some(r) = opt_quoted_name("rule", &i.rule)? {
        filter.push_str(&format!(" rule {r}"));
    }
    let id = opt_int("sessionId", &i.session_id, 1, u64::from(u32::MAX))?;
    let mut o = Out::new();
    if i.list {
        if filter.is_empty() {
            o.line("show session all");
        } else {
            o.line(format!("show session all filter{filter}"));
        }
    }
    if i.detail {
        let id = required("sessionId", id, "enter a session ID from the list output")?;
        o.line(format!("show session id {id}"));
    }
    if i.info {
        o.line("show session info");
    }
    let mut clears = Vec::new();
    if i.clear_id {
        let id = required("sessionId", id, "enter the session ID to clear")?;
        clears.push(format!("clear session id {id}"));
    }
    if i.clear_filter {
        if filter.is_empty() {
            return Err(BuildError {
                field: "src".into(),
                message: "set at least one filter; an unfiltered clear drops every session".into(),
            });
        }
        clears.push(format!("clear session all filter{filter}"));
    }
    o.caution("drops the matching sessions", clears);
    Ok(o.finish())
}

// ---------------------------------------------------------------- Debug flow

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FlowInput {
    pub src: String,
    pub dst: String,
    pub dport: String,
    pub protocol: String,
    pub from_zone: String,
    pub to_zone: String,
    pub reverse: bool,
    pub clear_first: bool,
    pub flow_log: bool,
    pub counters_global: bool,
    pub counters_filter: bool,
    pub policy_test: bool,
    pub nat_test: bool,
    pub cleanup: bool,
}

pub fn flow(i: &FlowInput) -> BuildResult<String> {
    let src = opt_ipv4("src", &i.src)?;
    let dst = opt_ipv4("dst", &i.dst)?;
    let dport = opt_port("dport", &i.dport)?;
    let proto = opt_int("protocol", &i.protocol, 0, 255)?;
    let from = zone("fromZone", &i.from_zone)?;
    let to = zone("toZone", &i.to_zone)?;
    let mut o = Out::new();

    if i.counters_global {
        o.section("Drop counters (safe in production)");
        o.line("show counter global filter delta yes severity drop");
    }
    if i.policy_test || i.nat_test {
        let mut args = String::new();
        if let Some(z) = &from {
            args.push_str(&format!(" from {z}"));
        }
        if let Some(z) = &to {
            args.push_str(&format!(" to {z}"));
        }
        let s = required("src", src, "enter a source address for the policy test")?;
        let d = required(
            "dst",
            dst,
            "enter a destination address for the policy test",
        )?;
        args.push_str(&format!(" source {s} destination {d}"));
        args.push_str(&format!(" protocol {}", proto.unwrap_or(6)));
        if let Some(p) = dport {
            args.push_str(&format!(" destination-port {p}"));
        }
        o.section("Policy lookup (config only; no traffic sent)");
        if i.policy_test {
            o.line(format!("test security-policy-match{args}"));
        }
        if i.nat_test {
            o.line(format!("test nat-policy-match{args}"));
        }
    }
    if i.flow_log || i.counters_filter {
        let filter = diag_filter(src, dst, dport, proto, i.reverse);
        if filter.is_empty() {
            return Err(BuildError {
                field: "src".into(),
                message:
                    "set a source or destination: packet-diag without a filter loads the dataplane"
                        .into(),
            });
        }
        o.section("Packet-diag filter");
        if i.clear_first {
            o.line(format!("{PD} clear all"));
            if i.flow_log {
                o.line(format!("{PD} clear log log"));
            }
        }
        for l in filter {
            o.line(l);
        }
        o.line(format!("{PD} show setting"));
        if i.flow_log {
            o.caution(
                "flow logging is CPU heavy on the dataplane; keep the filter tight",
                vec![
                    format!("{PD} set log feature flow basic"),
                    format!("{PD} set log on"),
                ],
            );
        }
        if i.counters_filter {
            o.section("Counters for the filtered traffic (run after reproducing)");
            o.line("show counter global filter packet-filter yes delta yes");
        }
        const W: &str = "stop logging and read the log";
        if i.flow_log {
            o.stop(W, format!("{PD} set log off"));
            o.stop(W, format!("{PD} aggregate-logs"));
        }
        if i.cleanup {
            o.stop(W, format!("{PD} clear all"));
        }
        if i.flow_log {
            o.stop_note(W, "less is a pager: q exits");
            o.stop(W, "less mp-log pan_packet_diag.log");
        }
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Capture

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CaptureInput {
    pub src: String,
    pub dst: String,
    pub dport: String,
    pub reverse: bool,
    pub clear_first: bool,
    pub prefix: String,
    pub receive: bool,
    pub firewall: bool,
    pub transmit: bool,
    pub drop: bool,
    pub view: bool,
    pub scp: String,
    /// SSH port of the SCP server, when not 22 (`remote-port`).
    pub scp_port: String,
    pub tftp: String,
    pub cleanup: bool,
    pub mgmt: bool,
    pub mgmt_host: String,
}

pub fn capture(i: &CaptureInput) -> BuildResult<String> {
    let src = opt_ipv4("src", &i.src)?;
    let dst = opt_ipv4("dst", &i.dst)?;
    let dport = opt_port("dport", &i.dport)?;
    let prefix = opt_file("prefix", &i.prefix)?.unwrap_or_default();
    let scp = opt_scp_dest("scp", &i.scp)?;
    // The port field is hidden without a destination; ignore it then.
    let scp_port = opt_port("scpPort", &i.scp_port)?;
    // `scp export <kind> from <file> to <dest> [remote-port <n>]`.
    let scp_export = |kind: &str, file: &str| {
        scp.as_ref().map(|s| {
            let port = scp_port
                .map(|p| format!(" remote-port {p}"))
                .unwrap_or_default();
            format!("scp export {kind} from {file} to {s}{port}")
        })
    };
    let tftp = opt_ipv4("tftp", &i.tftp)?;
    let mgmt_host = opt_ipv4("mgmtHost", &i.mgmt_host)?;
    let stages: Vec<(&str, String)> = [
        (i.receive, "receive", "rx"),
        (i.firewall, "firewall", "fw"),
        (i.transmit, "transmit", "tx"),
        (i.drop, "drop", "drop"),
    ]
    .into_iter()
    .filter(|(on, _, _)| *on)
    .map(|(_, stage, short)| (stage, format!("{prefix}{short}.pcap")))
    .collect();
    let mut o = Out::new();
    const W: &str = "stop the capture and export";

    if !stages.is_empty() {
        let filter = diag_filter(src, dst, dport, None, i.reverse);
        if i.clear_first {
            o.line(format!("{PD} clear all"));
        }
        if filter.is_empty() {
            o.caution(
                "no filter: the capture takes every packet through the dataplane",
                vec![format!("{PD} set filter off")],
            );
        } else {
            for l in filter {
                o.line(l);
            }
        }
        for (stage, file) in &stages {
            o.line(format!("{PD} set capture stage {stage} file {file}"));
        }
        o.line(format!("{PD} set capture on"));
        o.stop(W, format!("{PD} set capture off"));
        let first = &stages[0].1;
        if i.view {
            o.stop(W, format!("view-pcap filter-pcap {first}"));
        }
        for (_, file) in &stages {
            if let Some(t) = tftp {
                o.stop(W, format!("tftp export filter-pcap from {file} to {t}"));
            }
            if let Some(line) = scp_export("filter-pcap", file) {
                o.stop(W, line);
            }
        }
        if i.cleanup {
            o.stop(W, format!("{PD} clear all"));
        }
    } else if src.is_some() || dst.is_some() {
        return Err(BuildError {
            field: "receive".into(),
            message: "pick at least one capture stage".into(),
        });
    }
    if i.mgmt {
        o.section("Management plane capture (Ctrl+C to stop; dataplane traffic is not seen)");
        match mgmt_host {
            Some(h) => o.line(format!("tcpdump filter \"host {h}\"")),
            None => o.line("tcpdump"),
        }
        o.stop(W, "view-pcap mgmt-pcap mgmt.pcap");
        if let Some(t) = tftp {
            o.stop(W, format!("tftp export mgmt-pcap from mgmt.pcap to {t}"));
        }
        if let Some(line) = scp_export("mgmt-pcap", "mgmt.pcap") {
            o.stop(W, line);
        }
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Ping

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PingInput {
    pub source: String,
    pub target: String,
    pub count: String,
    pub size: String,
    pub df: bool,
    pub ping: bool,
    pub traceroute: bool,
}

pub fn ping(i: &PingInput) -> BuildResult<String> {
    let source = opt_ipv4("source", &i.source)?;
    let target = opt_target("target", &i.target)?;
    let count = opt_int("count", &i.count, 1, 100_000)?;
    let size = opt_int("size", &i.size, 0, 65_507)?;
    if !i.ping && !i.traceroute {
        return Ok(String::new());
    }
    let t = required("target", target, "enter a destination")?;
    if t.contains(':') {
        return Err(BuildError {
            field: "target".into(),
            message: "this builder covers IPv4 ping and traceroute only".into(),
        });
    }
    let src = source.map(|s| format!(" source {s}")).unwrap_or_default();
    let mut o = Out::new();
    if source.is_none() {
        o.line("# No source: this goes out the management interface");
    }
    if i.ping {
        let mut l = format!("ping{src}");
        if let Some(n) = count {
            l.push_str(&format!(" count {n}"));
        }
        if let Some(n) = size {
            l.push_str(&format!(" size {n}"));
        }
        if i.df {
            l.push_str(" do-not-fragment");
        }
        l.push_str(&format!(" host {t}"));
        o.line(l);
    }
    if i.traceroute {
        o.line(format!("traceroute{src} host {t}"));
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- VPN

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum LogView {
    #[default]
    None,
    Less,
    Tail,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VpnInput {
    pub gateway: String,
    pub tunnel: String,
    pub tunnel_id: String,
    pub ike_sa: bool,
    pub ipsec_sa: bool,
    pub flow: bool,
    pub gateway_config: bool,
    pub test_ike: bool,
    pub test_ipsec: bool,
    pub clear_ike: bool,
    pub clear_ipsec: bool,
    pub debug: bool,
    pub pcap: bool,
    pub log_view: LogView,
}

pub fn vpn(i: &VpnInput) -> BuildResult<String> {
    let gw = opt_name("gateway", &i.gateway, 63)?;
    let tun = opt_name("tunnel", &i.tunnel, 63)?;
    let tid = opt_int("tunnelId", &i.tunnel_id, 1, 1_000_000)?;
    let need_gw = || required("gateway", gw.clone(), "enter the IKE gateway name");
    let need_tun = || required("tunnel", tun.clone(), "enter the IPsec tunnel name");
    let mut o = Out::new();
    if i.ike_sa || i.ipsec_sa || i.flow || i.gateway_config {
        o.section("Status");
        if i.ike_sa {
            match &gw {
                Some(g) => o.line(format!("show vpn ike-sa gateway {g}")),
                None => o.line("show vpn ike-sa"),
            }
        }
        if i.ipsec_sa {
            match &tun {
                Some(t) => o.line(format!("show vpn ipsec-sa tunnel {t}")),
                None => o.line("show vpn ipsec-sa"),
            }
        }
        if i.flow {
            match tid {
                Some(n) => o.line(format!("show vpn flow tunnel-id {n}")),
                None => o.line("show vpn flow"),
            }
        }
        if i.gateway_config {
            o.line(format!("show vpn gateway name {}", need_gw()?));
        }
    }
    if i.test_ike || i.test_ipsec {
        o.section("Manually initiate (proxy-IDs must be correct)");
        if i.test_ike {
            o.line(format!("test vpn ike-sa gateway {}", need_gw()?));
        }
        if i.test_ipsec {
            o.line(format!("test vpn ipsec-sa tunnel {}", need_tun()?));
        }
    }
    let mut clears = Vec::new();
    if i.clear_ike {
        clears.push(format!("clear vpn ike-sa gateway {}", need_gw()?));
    }
    if i.clear_ipsec {
        clears.push(format!("clear vpn ipsec-sa tunnel {}", need_tun()?));
    }
    o.caution(
        "tears down the SAs; traffic stops until renegotiation",
        clears,
    );
    if i.debug || i.pcap {
        o.section("IKE debug");
        if i.debug {
            o.line("debug ike global on debug");
        }
        if i.pcap {
            o.line("debug ike pcap on");
        }
        const W: &str = "stop the debug";
        if i.debug {
            o.stop(W, "debug ike global on normal");
        }
        if i.pcap {
            o.stop(W, "debug ike pcap off");
            o.stop(
                W,
                "view-pcap no-dns-lookup yes no-port-lookup yes debug-pcap ikemgr.pcap",
            );
        }
    }
    match i.log_view {
        LogView::None => {}
        LogView::Less => {
            o.section("IKE log (pager: q exits)");
            o.line("less mp-log ikemgr.log");
        }
        LogView::Tail => {
            o.section("IKE log (live: Ctrl+C stops)");
            o.line("tail follow yes mp-log ikemgr.log");
        }
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- HA

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HaInput {
    pub state: bool,
    pub all: bool,
    pub state_sync: bool,
    pub link_monitoring: bool,
    pub path_monitoring: bool,
    pub control_link: bool,
    pub system_log: bool,
    pub agent_log: bool,
    pub sync_to_remote: bool,
    pub suspend: bool,
    pub functional: bool,
}

pub fn ha(i: &HaInput) -> BuildResult<String> {
    let mut o = Out::new();
    if i.state || i.all || i.state_sync {
        o.section("Status, role and sync");
        if i.state {
            o.line("show high-availability state");
        }
        if i.all {
            o.line("show high-availability all");
        }
        if i.state_sync {
            o.line("show high-availability state-synchronization");
        }
    }
    if i.link_monitoring || i.path_monitoring || i.control_link {
        o.section("Monitoring");
        if i.link_monitoring {
            o.line("show high-availability link-monitoring");
        }
        if i.path_monitoring {
            o.line("show high-availability path-monitoring");
        }
        if i.control_link {
            o.line("show high-availability control-link statistics");
        }
    }
    if i.system_log {
        o.section("Logs");
        o.line("show log system subtype eq ha");
    }
    let mut changes = Vec::new();
    if i.sync_to_remote {
        changes.push("request high-availability sync-to-remote running-config".to_string());
    }
    if i.suspend {
        changes.push("request high-availability state suspend".to_string());
    }
    if i.functional {
        changes.push("request high-availability state functional".to_string());
    }
    o.caution("changes HA state or overwrites the peer's config", changes);
    if i.agent_log {
        o.section("HA agent log (pager: q exits)");
        o.line("less mp-log ha_agent.log");
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Routing

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Engine {
    #[default]
    Legacy,
    Advanced,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RoutingInput {
    pub engine: Engine,
    pub router: String,
    pub dest: String,
    pub peer_name: String,
    pub route: bool,
    pub route_dest: bool,
    pub static_routes: bool,
    pub fib: bool,
    pub summary: bool,
    pub fib_lookup: bool,
    pub bgp_summary: bool,
    pub bgp_peer: bool,
    pub bgp_routes: bool,
    pub bgp_rib_out: bool,
    pub ospf_neighbor: bool,
    pub ospf_interface: bool,
    pub routed_log: bool,
}

pub fn routing(i: &RoutingInput) -> BuildResult<String> {
    let router = opt_name("router", &i.router, 31)?.unwrap_or_else(|| "default".into());
    let dest = opt_ipv4("dest", &i.dest)?;
    let peer = opt_name("peerName", &i.peer_name, 63)?;
    let need_dest = || required("dest", dest, "enter a destination address");
    let mut o = Out::new();
    match i.engine {
        Engine::Legacy => {
            if i.route || i.route_dest || i.static_routes || i.fib || i.summary || i.fib_lookup {
                o.section("Routing table (legacy engine)");
                if i.route {
                    o.line("show routing route");
                }
                if i.route_dest {
                    o.line(format!("show routing route destination {}", need_dest()?));
                }
                if i.static_routes {
                    o.line("show routing route type static");
                }
                if i.fib {
                    o.line("show routing fib");
                }
                if i.summary {
                    o.line("show routing summary");
                }
                if i.fib_lookup {
                    o.line(format!(
                        "test routing fib-lookup virtual-router {router} ip {}",
                        need_dest()?
                    ));
                }
            }
            if i.bgp_summary || i.bgp_peer || i.bgp_routes || i.bgp_rib_out {
                o.section("BGP");
                if i.bgp_summary {
                    o.line("show routing protocol bgp summary");
                }
                if i.bgp_peer {
                    match &peer {
                        Some(p) => o.line(format!("show routing protocol bgp peer peer-name {p}")),
                        None => o.line("show routing protocol bgp peer"),
                    }
                }
                if i.bgp_routes {
                    o.line("show routing protocol bgp loc-rib");
                }
                if i.bgp_rib_out {
                    o.line("show routing protocol bgp rib-out");
                }
            }
            if i.ospf_neighbor || i.ospf_interface {
                o.section("OSPF");
                if i.ospf_neighbor {
                    o.line("show routing protocol ospf neighbor");
                }
                if i.ospf_interface {
                    o.line("show routing protocol ospf interface");
                }
            }
            if i.routed_log {
                o.section("Routing log (pager: q exits)");
                o.line("less mp-log routed.log");
            }
        }
        Engine::Advanced => {
            let lr = format!("logical-router {router}");
            if i.route || i.fib || i.fib_lookup {
                o.section("Routing table (Advanced Routing Engine)");
                if i.route {
                    o.line("show advanced-routing route");
                    o.line(format!("show advanced-routing route {lr}"));
                }
                if i.fib {
                    o.line(format!("show advanced-routing fib {lr}"));
                }
                if i.fib_lookup {
                    o.line(format!(
                        "test advanced-routing fib-lookup {lr} ip {}",
                        need_dest()?
                    ));
                }
            }
            if i.bgp_peer || i.bgp_summary || i.bgp_routes {
                o.section("BGP");
                if i.bgp_peer || i.bgp_summary {
                    o.line(format!("show advanced-routing bgp peer status {lr}"));
                }
                if i.bgp_routes {
                    o.line(format!("show advanced-routing bgp route {lr}"));
                }
            }
            if i.ospf_neighbor {
                o.section("OSPF");
                o.line(format!("show advanced-routing ospf neighbor {lr}"));
            }
        }
    }
    Ok(o.finish())
}

// ---------------------------------------------------------------- Performance

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PerfInput {
    pub interface: String,
    pub seconds: String,
    pub minutes: String,
    pub resources: bool,
    pub resource_monitor: bool,
    pub rm_seconds: bool,
    pub rm_minutes: bool,
    pub backlogs: bool,
    pub session_info: bool,
    pub drops: bool,
    pub iface_counters: bool,
    pub iface_detail: bool,
    pub pools: bool,
    pub disk: bool,
    pub follow: bool,
}

pub fn perf(i: &PerfInput) -> BuildResult<String> {
    let iface = opt_ifname("interface", &i.interface)?;
    let secs = opt_int("seconds", &i.seconds, 1, 60)?.unwrap_or(30);
    let mins = opt_int("minutes", &i.minutes, 1, 60)?.unwrap_or(15);
    let need_if = || {
        required(
            "interface",
            iface.clone(),
            "enter an interface, e.g. ethernet1/1",
        )
    };
    let mut o = Out::new();
    if i.resources {
        o.section("Management plane");
        o.line("show system resources");
    }
    if i.resource_monitor || i.rm_seconds || i.rm_minutes || i.backlogs {
        o.section("Dataplane");
        if i.resource_monitor {
            o.line("show running resource-monitor");
        }
        if i.rm_seconds {
            o.line(format!("show running resource-monitor second last {secs}"));
        }
        if i.rm_minutes {
            o.line(format!("show running resource-monitor minute last {mins}"));
        }
        if i.backlogs {
            o.line("show running resource-monitor ingress-backlogs");
        }
    }
    if i.session_info {
        o.section("Sessions and throughput");
        o.line("show session info");
    }
    if i.drops || i.iface_counters || i.iface_detail {
        o.section("Drops and errors");
        if i.drops {
            o.line("show counter global filter delta yes severity drop");
        }
        if i.iface_counters {
            o.line(format!("show counter interface {}", need_if()?));
        }
        if i.iface_detail {
            o.line(format!("show interface {}", need_if()?));
        }
    }
    if i.pools || i.disk {
        o.section("Memory pools and disk");
        if i.pools {
            o.line("debug dataplane pool statistics");
        }
        if i.disk {
            o.line("show system disk-space");
        }
    }
    if i.follow {
        o.section("Live view (q exits)");
        o.line("show system resources follow");
    }
    Ok(o.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_filter_and_clear() {
        let i = SessionInput {
            src: "10.1.1.10".into(),
            dst: "192.0.2.80".into(),
            dport: "443".into(),
            rule: "Allow Web".into(),
            list: true,
            clear_filter: true,
            ..Default::default()
        };
        assert_eq!(
            session(&i).unwrap(),
            "show session all filter source 10.1.1.10 destination 192.0.2.80 destination-port 443 rule \"Allow Web\"\n\n\
             # Caution: drops the matching sessions\n\
             clear session all filter source 10.1.1.10 destination 192.0.2.80 destination-port 443 rule \"Allow Web\""
        );
    }

    #[test]
    fn session_validation() {
        let i = SessionInput {
            clear_filter: true,
            ..Default::default()
        };
        assert_eq!(session(&i).unwrap_err().field, "src");
        let i = SessionInput {
            detail: true,
            ..Default::default()
        };
        assert_eq!(session(&i).unwrap_err().field, "sessionId");
        let i = SessionInput {
            rule: "x\" ; clear session all".into(),
            ..Default::default()
        };
        assert_eq!(session(&i).unwrap_err().field, "rule");
        let i = SessionInput {
            application: "ssl\nclear".into(),
            ..Default::default()
        };
        assert_eq!(session(&i).unwrap_err().field, "application");
        let i = SessionInput {
            session_id: "123456".into(),
            detail: true,
            clear_id: true,
            ..Default::default()
        };
        assert_eq!(
            session(&i).unwrap(),
            "show session id 123456\n\n# Caution: drops the matching sessions\nclear session id 123456"
        );
    }

    #[test]
    fn flow_packet_diag() {
        let i = FlowInput {
            src: "10.1.1.10".into(),
            dst: "192.0.2.80".into(),
            reverse: true,
            clear_first: true,
            flow_log: true,
            cleanup: true,
            ..Default::default()
        };
        assert_eq!(
            flow(&i).unwrap(),
            "# Packet-diag filter\n\
             debug dataplane packet-diag clear all\n\
             debug dataplane packet-diag clear log log\n\
             debug dataplane packet-diag set filter match source 10.1.1.10 destination 192.0.2.80\n\
             debug dataplane packet-diag set filter match source 192.0.2.80 destination 10.1.1.10\n\
             debug dataplane packet-diag set filter on\n\
             debug dataplane packet-diag show setting\n\n\
             # Caution: flow logging is CPU heavy on the dataplane; keep the filter tight\n\
             debug dataplane packet-diag set log feature flow basic\n\
             debug dataplane packet-diag set log on\n\n\
             # When finished, stop logging and read the log:\n\
             debug dataplane packet-diag set log off\n\
             debug dataplane packet-diag aggregate-logs\n\
             debug dataplane packet-diag clear all\n\
             # less is a pager: q exits\n\
             less mp-log pan_packet_diag.log"
        );
    }

    #[test]
    fn flow_reverse_ports_and_tests() {
        let i = FlowInput {
            src: "10.1.1.10".into(),
            dst: "192.0.2.80".into(),
            dport: "443".into(),
            protocol: "6".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            reverse: true,
            counters_filter: true,
            policy_test: true,
            nat_test: true,
            ..Default::default()
        };
        let out = flow(&i).unwrap();
        assert!(out.contains(
            "test security-policy-match from trust to untrust source 10.1.1.10 destination 192.0.2.80 protocol 6 destination-port 443"
        ));
        assert!(out.contains("test nat-policy-match from trust"));
        assert!(out.contains(
            "set filter match source 192.0.2.80 destination 10.1.1.10 source-port 443 protocol 6"
        ));
        assert!(out.contains("show counter global filter packet-filter yes delta yes"));
    }

    #[test]
    fn flow_requires_filter() {
        let i = FlowInput {
            flow_log: true,
            ..Default::default()
        };
        assert_eq!(flow(&i).unwrap_err().field, "src");
        let i = FlowInput {
            policy_test: true,
            src: "10.1.1.10".into(),
            ..Default::default()
        };
        assert_eq!(flow(&i).unwrap_err().field, "dst");
        let i = FlowInput {
            from_zone: "trust untrust".into(),
            ..Default::default()
        };
        assert_eq!(flow(&i).unwrap_err().field, "fromZone");
    }

    #[test]
    fn capture_stages_and_export() {
        let i = CaptureInput {
            src: "10.1.1.10".into(),
            dst: "192.0.2.80".into(),
            reverse: true,
            receive: true,
            drop: true,
            view: true,
            tftp: "192.0.2.50".into(),
            cleanup: true,
            ..Default::default()
        };
        assert_eq!(
            capture(&i).unwrap(),
            "debug dataplane packet-diag set filter match source 10.1.1.10 destination 192.0.2.80\n\
             debug dataplane packet-diag set filter match source 192.0.2.80 destination 10.1.1.10\n\
             debug dataplane packet-diag set filter on\n\
             debug dataplane packet-diag set capture stage receive file rx.pcap\n\
             debug dataplane packet-diag set capture stage drop file drop.pcap\n\
             debug dataplane packet-diag set capture on\n\n\
             # When finished, stop the capture and export:\n\
             debug dataplane packet-diag set capture off\n\
             view-pcap filter-pcap rx.pcap\n\
             tftp export filter-pcap from rx.pcap to 192.0.2.50\n\
             tftp export filter-pcap from drop.pcap to 192.0.2.50\n\
             debug dataplane packet-diag clear all"
        );
        let i = CaptureInput {
            prefix: "case1-".into(),
            firewall: true,
            scp: "admin@192.0.2.50:/tmp/".into(),
            ..Default::default()
        };
        let out = capture(&i).unwrap();
        assert!(out.starts_with("# Caution: no filter"));
        assert!(out.contains("set capture stage firewall file case1-fw.pcap"));
        assert!(
            out.contains("scp export filter-pcap from case1-fw.pcap to admin@192.0.2.50:/tmp/")
        );
        assert!(!out.contains("remote-port"));
    }

    #[test]
    fn capture_scp_export_with_port() {
        let i = CaptureInput {
            src: "192.0.2.10".into(),
            receive: true,
            transmit: true,
            scp: "admin@192.0.2.50:/var/tmp/".into(),
            scp_port: "2222".into(),
            mgmt: true,
            ..Default::default()
        };
        let out = capture(&i).unwrap();
        assert!(out.contains(
            "scp export filter-pcap from rx.pcap to admin@192.0.2.50:/var/tmp/ remote-port 2222\n\
             scp export filter-pcap from tx.pcap to admin@192.0.2.50:/var/tmp/ remote-port 2222"
        ));
        assert!(out.ends_with(
            "view-pcap mgmt-pcap mgmt.pcap\n\
             scp export mgmt-pcap from mgmt.pcap to admin@192.0.2.50:/var/tmp/ remote-port 2222"
        ));
        let bad_port = CaptureInput {
            scp_port: "70000".into(),
            ..i.clone()
        };
        assert_eq!(capture(&bad_port).unwrap_err().field, "scpPort");
        let port_only = CaptureInput {
            scp: String::new(),
            ..i.clone()
        };
        assert!(!capture(&port_only).unwrap().contains("scp export"));
        let bad_dest = CaptureInput {
            scp: "192.0.2.50".into(),
            ..i
        };
        assert_eq!(capture(&bad_dest).unwrap_err().field, "scp");
    }

    #[test]
    fn capture_validation_and_mgmt() {
        let i = CaptureInput {
            src: "10.1.1.10".into(),
            ..Default::default()
        };
        assert_eq!(capture(&i).unwrap_err().field, "receive");
        let i = CaptureInput {
            receive: true,
            prefix: "../x".into(),
            ..Default::default()
        };
        assert_eq!(capture(&i).unwrap_err().field, "prefix");
        let i = CaptureInput {
            mgmt: true,
            mgmt_host: "192.0.2.50".into(),
            ..Default::default()
        };
        assert_eq!(
            capture(&i).unwrap(),
            "# Management plane capture (Ctrl+C to stop; dataplane traffic is not seen)\n\
             tcpdump filter \"host 192.0.2.50\"\n\n\
             # When finished, stop the capture and export:\n\
             view-pcap mgmt-pcap mgmt.pcap"
        );
    }

    #[test]
    fn ping_source() {
        let i = PingInput {
            source: "10.1.1.1".into(),
            target: "192.0.2.1".into(),
            count: "5".into(),
            size: "1400".into(),
            df: true,
            ping: true,
            traceroute: true,
        };
        assert_eq!(
            ping(&i).unwrap(),
            "ping source 10.1.1.1 count 5 size 1400 do-not-fragment host 192.0.2.1\n\
             traceroute source 10.1.1.1 host 192.0.2.1"
        );
        let i = PingInput {
            target: "192.0.2.1".into(),
            ping: true,
            ..Default::default()
        };
        assert!(ping(&i).unwrap().starts_with("# No source"));
        let i = PingInput {
            source: "ethernet1/1".into(),
            ..Default::default()
        };
        assert_eq!(ping(&i).unwrap_err().field, "source");
    }

    #[test]
    fn vpn_status_clear_debug() {
        let i = VpnInput {
            gateway: "GW-BRANCH".into(),
            tunnel: "TUN-BRANCH".into(),
            tunnel_id: "1".into(),
            ike_sa: true,
            flow: true,
            clear_ike: true,
            debug: true,
            pcap: true,
            log_view: LogView::Tail,
            ..Default::default()
        };
        assert_eq!(
            vpn(&i).unwrap(),
            "# Status\n\
             show vpn ike-sa gateway GW-BRANCH\n\
             show vpn flow tunnel-id 1\n\n\
             # Caution: tears down the SAs; traffic stops until renegotiation\n\
             clear vpn ike-sa gateway GW-BRANCH\n\n\
             # IKE debug\n\
             debug ike global on debug\n\
             debug ike pcap on\n\n\
             # IKE log (live: Ctrl+C stops)\n\
             tail follow yes mp-log ikemgr.log\n\n\
             # When finished, stop the debug:\n\
             debug ike global on normal\n\
             debug ike pcap off\n\
             view-pcap no-dns-lookup yes no-port-lookup yes debug-pcap ikemgr.pcap"
        );
        let i = VpnInput {
            test_ipsec: true,
            ..Default::default()
        };
        assert_eq!(vpn(&i).unwrap_err().field, "tunnel");
        let i = VpnInput {
            gateway: "GW;x".into(),
            ..Default::default()
        };
        assert_eq!(vpn(&i).unwrap_err().field, "gateway");
    }

    #[test]
    fn ha_changes_are_caution() {
        let i = HaInput {
            all: true,
            suspend: true,
            ..Default::default()
        };
        assert_eq!(
            ha(&i).unwrap(),
            "# Status, role and sync\nshow high-availability all\n\n\
             # Caution: changes HA state or overwrites the peer's config\n\
             request high-availability state suspend"
        );
    }

    #[test]
    fn routing_engines() {
        let i = RoutingInput {
            dest: "192.0.2.80".into(),
            route: true,
            fib_lookup: true,
            bgp_peer: true,
            ..Default::default()
        };
        assert_eq!(
            routing(&i).unwrap(),
            "# Routing table (legacy engine)\n\
             show routing route\n\
             test routing fib-lookup virtual-router default ip 192.0.2.80\n\n\
             # BGP\n\
             show routing protocol bgp peer"
        );
        let i = RoutingInput {
            engine: Engine::Advanced,
            router: "LR1".into(),
            ..i
        };
        assert_eq!(
            routing(&i).unwrap(),
            "# Routing table (Advanced Routing Engine)\n\
             show advanced-routing route\n\
             show advanced-routing route logical-router LR1\n\
             test advanced-routing fib-lookup logical-router LR1 ip 192.0.2.80\n\n\
             # BGP\n\
             show advanced-routing bgp peer status logical-router LR1"
        );
        let i = RoutingInput {
            fib_lookup: true,
            ..Default::default()
        };
        assert_eq!(routing(&i).unwrap_err().field, "dest");
    }

    #[test]
    fn perf_sections() {
        let i = PerfInput {
            interface: "ethernet1/1".into(),
            resources: true,
            rm_seconds: true,
            iface_counters: true,
            follow: true,
            ..Default::default()
        };
        let out = perf(&i).unwrap();
        assert!(out.contains("show running resource-monitor second last 30"));
        assert!(out.contains("show counter interface ethernet1/1"));
        assert!(out.ends_with("show system resources follow"));
        let i = PerfInput {
            iface_detail: true,
            ..Default::default()
        };
        assert_eq!(perf(&i).unwrap_err().field, "interface");
        let i = PerfInput {
            interface: "ethernet1/1 | x".into(),
            ..Default::default()
        };
        assert_eq!(perf(&i).unwrap_err().field, "interface");
    }
}
