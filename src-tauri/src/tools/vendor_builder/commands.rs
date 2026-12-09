//! Tauri commands for the Cisco IOS, Cisco FTD and PAN-OS command builders.
//! All command text comes from the validated builders in `core`.

use serde::Deserialize;

use super::core::{BuildError, ftd, ios, panos};

/// Cisco IOS / IOS-XE builder input, by area.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum IosInput {
    Session(ios::SessionInput),
    Flow(ios::FlowInput),
    Capture(ios::CaptureInput),
    Ping(ios::PingInput),
    Vpn(ios::VpnInput),
    Ha(ios::HaInput),
    Routing(ios::RoutingInput),
    Perf(ios::PerfInput),
}

/// Cisco FTD builder input, by area.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum FtdInput {
    Session(ftd::SessionInput),
    Flow(ftd::FlowInput),
    Capture(ftd::CaptureInput),
    Ping(ftd::PingInput),
    Vpn(ftd::VpnInput),
    Ha(ftd::HaInput),
    Routing(ftd::RoutingInput),
    Perf(ftd::PerfInput),
}

/// PAN-OS builder input, by area.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PanosInput {
    Session(panos::SessionInput),
    Flow(panos::FlowInput),
    Capture(panos::CaptureInput),
    Ping(panos::PingInput),
    Vpn(panos::VpnInput),
    Ha(panos::HaInput),
    Routing(panos::RoutingInput),
    Perf(panos::PerfInput),
}

/// Build Cisco IOS / IOS-XE CLI text.
#[tauri::command]
pub fn cisco_ios_build(input: IosInput) -> Result<String, BuildError> {
    match input {
        IosInput::Session(i) => ios::session(&i),
        IosInput::Flow(i) => ios::flow(&i),
        IosInput::Capture(i) => ios::capture(&i),
        IosInput::Ping(i) => ios::ping(&i),
        IosInput::Vpn(i) => ios::vpn(&i),
        IosInput::Ha(i) => ios::ha(&i),
        IosInput::Routing(i) => ios::routing(&i),
        IosInput::Perf(i) => ios::perf(&i),
    }
}

/// Build Cisco FTD CLI text.
#[tauri::command]
pub fn cisco_ftd_build(input: FtdInput) -> Result<String, BuildError> {
    match input {
        FtdInput::Session(i) => ftd::session(&i),
        FtdInput::Flow(i) => ftd::flow(&i),
        FtdInput::Capture(i) => ftd::capture(&i),
        FtdInput::Ping(i) => ftd::ping(&i),
        FtdInput::Vpn(i) => ftd::vpn(&i),
        FtdInput::Ha(i) => ftd::ha(&i),
        FtdInput::Routing(i) => ftd::routing(&i),
        FtdInput::Perf(i) => ftd::perf(&i),
    }
}

/// Build PAN-OS CLI text.
#[tauri::command]
pub fn panos_build(input: PanosInput) -> Result<String, BuildError> {
    match input {
        PanosInput::Session(i) => panos::session(&i),
        PanosInput::Flow(i) => panos::flow(&i),
        PanosInput::Capture(i) => panos::capture(&i),
        PanosInput::Ping(i) => panos::ping(&i),
        PanosInput::Vpn(i) => panos::vpn(&i),
        PanosInput::Ha(i) => panos::ha(&i),
        PanosInput::Routing(i) => panos::routing(&i),
        PanosInput::Perf(i) => panos::perf(&i),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The shapes the Svelte forms send: every value is a string or bool,
    /// selects are camelCase enum names, and `platform` rides along.
    #[test]
    fn ui_payloads_deserialize() {
        let i: IosInput = serde_json::from_value(json!({
            "kind": "flow", "platform": "xe", "prefix": "10.1.1.10", "direction": "both",
            "interface": "", "packets": "128", "fia": true, "resetFirst": false, "cleanup": false,
            "src": "", "dst": "", "aclNumber": "199", "detail": true
        }))
        .unwrap();
        assert!(
            cisco_ios_build(i)
                .unwrap()
                .contains("ipv4 10.1.1.10/32 both")
        );

        let i: IosInput = serde_json::from_value(json!({
            "kind": "capture", "platform": "cat9k", "name": "CAP", "interface": "Gi1/0/1",
            "matchMode": "inline", "direction": "in", "export": true
        }))
        .unwrap();
        assert!(cisco_ios_build(i).unwrap().contains("interface Gi1/0/1 in"));

        let f: FtdInput = serde_json::from_value(json!({
            "kind": "ping", "target": "192.0.2.1", "interface": "outside", "mode": "tcp",
            "port": "443", "ping": true, "traceroute": false
        }))
        .unwrap();
        assert_eq!(
            cisco_ftd_build(f).unwrap(),
            "ping tcp interface outside 192.0.2.1 443"
        );

        let f: FtdInput = serde_json::from_value(json!({
            "kind": "ha", "roleChange": "makeActive"
        }))
        .unwrap();
        assert!(cisco_ftd_build(f).unwrap().ends_with("\nfailover active"));

        let p: PanosInput = serde_json::from_value(json!({
            "kind": "routing", "engine": "advanced", "router": "default", "dest": "192.0.2.1",
            "fibLookup": true
        }))
        .unwrap();
        assert!(
            panos_build(p)
                .unwrap()
                .contains("test advanced-routing fib-lookup logical-router default ip 192.0.2.1")
        );

        let p: PanosInput = serde_json::from_value(json!({
            "kind": "vpn", "logView": "less", "ikeSa": true
        }))
        .unwrap();
        assert!(panos_build(p).unwrap().contains("less mp-log ikemgr.log"));
    }

    #[test]
    fn unknown_select_values_are_rejected() {
        assert!(
            serde_json::from_value::<IosInput>(json!({"kind": "flow", "platform": "nxos"}))
                .is_err()
        );
        assert!(
            serde_json::from_value::<PanosInput>(json!({"kind": "routing", "engine": "x"}))
                .is_err()
        );
    }
}
