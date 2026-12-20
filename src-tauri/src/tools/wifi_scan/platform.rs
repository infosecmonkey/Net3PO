//! OS scanners. Each returns raw entries for `core::analyze`. macOS uses
//! CoreWLAN, Windows the Native Wifi API (wlanapi.dll), Linux NetworkManager's
//! `nmcli`. None need admin rights; macOS and Windows 11 need location access
//! to report network names and BSSIDs.

use serde::Serialize;

use super::core::RawBss;

/// The link this computer is connected on, when there is one.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Link {
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub rssi_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub tx_rate_mbps: Option<f64>,
    pub rx_rate_mbps: Option<f64>,
    pub channel: Option<u32>,
    pub band: Option<&'static str>,
    pub width_mhz: Option<u32>,
}

/// One scan straight from the OS.
#[derive(Debug, Default)]
pub struct RawScan {
    pub interface: Option<String>,
    pub link: Option<Link>,
    pub entries: Vec<RawBss>,
    /// Something the user should know, such as missing location access.
    pub warning: Option<String>,
}

/// Location permission state, where the OS gates Wi-Fi details on it.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub enum Location {
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    NotNeeded,
    NotDetermined,
    Denied,
    Restricted,
    Authorized,
}

#[cfg(target_os = "linux")]
pub use linux::{location, request_location, scan};
#[cfg(target_os = "macos")]
pub use macos::{location, request_location, scan};
#[cfg(target_os = "windows")]
pub use windows::{location, request_location, scan};

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn scan() -> Result<RawScan, String> {
    Err("Wi-Fi scanning is not supported on this OS.".into())
}
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn location() -> Location {
    Location::NotNeeded
}
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn request_location(_app: &tauri::AppHandle) {}

#[cfg(target_os = "macos")]
mod macos {
    use std::cell::RefCell;

    use objc2::rc::Retained;
    use objc2_core_location::CLLocationManager;
    use objc2_core_wlan::{CWChannel, CWChannelBand, CWChannelWidth, CWSecurity, CWWiFiClient};

    use super::super::core::{MAX_NETWORKS, RawBss, parse_bssid};
    use super::super::ie::MAX_IE_BYTES;
    use super::{Link, Location, RawScan};

    const NO_LOCATION: &str = "macOS hides network names and BSSIDs until Net3PO has Location Services access. Click Allow location, or turn it on in System Settings > Privacy & Security > Location Services.";

    thread_local! {
        /// Kept alive on the main thread so the permission prompt can finish.
        static MANAGER: RefCell<Option<Retained<CLLocationManager>>> = const { RefCell::new(None) };
    }

    fn band(c: &CWChannel) -> Option<&'static str> {
        match unsafe { c.channelBand() } {
            CWChannelBand::Band2GHz => Some("2.4"),
            CWChannelBand::Band5GHz => Some("5"),
            CWChannelBand::Band6GHz => Some("6"),
            _ => None,
        }
    }

    fn width(c: &CWChannel) -> Option<u32> {
        match unsafe { c.channelWidth() } {
            CWChannelWidth::Width20MHz => Some(20),
            CWChannelWidth::Width40MHz => Some(40),
            CWChannelWidth::Width80MHz => Some(80),
            CWChannelWidth::Width160MHz => Some(160),
            _ => None,
        }
    }

    pub fn location() -> Location {
        // SAFETY: plain property reads on a fresh manager.
        let status = unsafe { CLLocationManager::new().authorizationStatus() };
        match status.0 {
            0 => Location::NotDetermined,
            1 => Location::Restricted,
            2 => Location::Denied,
            _ => Location::Authorized,
        }
    }

    pub fn request_location(app: &tauri::AppHandle) {
        let _ = app.run_on_main_thread(|| {
            MANAGER.with(|m| {
                let mut m = m.borrow_mut();
                // SAFETY: called on the main thread; the manager is kept alive.
                let mgr = m.get_or_insert_with(|| unsafe { CLLocationManager::new() });
                unsafe { mgr.requestWhenInUseAuthorization() };
            });
        });
    }

    pub fn scan() -> Result<RawScan, String> {
        // SAFETY: CoreWLAN calls on objects it returned; all optional values
        // are checked before use.
        unsafe {
            let client = CWWiFiClient::sharedWiFiClient();
            let Some(iface) = client.interface() else {
                return Err("No Wi-Fi interface found.".into());
            };
            let set = iface
                .scanForNetworksWithName_error(None)
                .map_err(|e| format!("Scan failed: {}", e.localizedDescription()))?;
            let current = iface.bssid().map(|s| s.to_string());
            let chan = iface.wlanChannel();
            let rssi = iface.rssiValue() as i32;
            let link = (rssi != 0).then(|| Link {
                ssid: iface.ssid().map(|s| s.to_string()),
                bssid: current.as_deref().and_then(parse_bssid).map(|b| {
                    b.iter()
                        .map(|x| format!("{x:02X}"))
                        .collect::<Vec<_>>()
                        .join(":")
                }),
                rssi_dbm: Some(rssi),
                noise_dbm: Some(iface.noiseMeasurement() as i32).filter(|n| *n < 0),
                tx_rate_mbps: Some(iface.transmitRate()).filter(|r| *r > 0.0),
                rx_rate_mbps: None,
                channel: chan.as_ref().map(|c| c.channelNumber() as u32),
                band: chan.as_deref().and_then(band),
                width_mhz: chan.as_deref().and_then(width),
            });
            let mut entries = Vec::new();
            let mut named = 0;
            for net in set.allObjects().iter().take(MAX_NETWORKS) {
                let bssid = net.bssid().map(|s| s.to_string());
                if bssid.is_some() || net.ssid().is_some() {
                    named += 1;
                }
                let ch = net.wlanChannel();
                let ies = net.informationElementData().map(|d| {
                    let mut v = d.to_vec();
                    v.truncate(MAX_IE_BYTES);
                    v
                });
                entries.push(RawBss {
                    ssid: net.ssid().map(|s| s.to_string()),
                    bssid: bssid.as_deref().and_then(parse_bssid),
                    rssi_dbm: net.rssiValue() as i32,
                    noise_dbm: Some(net.noiseMeasurement() as i32).filter(|n| *n < 0),
                    channel: ch.as_ref().map(|c| c.channelNumber() as u32),
                    band: ch.as_deref().and_then(band),
                    width_mhz: ch.as_deref().and_then(width),
                    ies,
                    privacy: Some(
                        net.supportsSecurity(CWSecurity::WEP)
                            || net.supportsSecurity(CWSecurity::DynamicWEP),
                    ),
                    beacon_interval: u16::try_from(net.beaconInterval()).ok().filter(|b| *b > 0),
                    connected: bssid.is_some() && bssid == current,
                    ..Default::default()
                });
            }
            let warning = (!entries.is_empty() && named == 0).then(|| NO_LOCATION.to_string());
            Ok(RawScan {
                interface: iface.interfaceName().map(|s| s.to_string()),
                link,
                entries,
                warning,
            })
        }
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WLAN_BSS_ENTRY, WLAN_BSS_LIST, WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST,
        WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory, WlanGetNetworkBssList, WlanOpenHandle,
        WlanQueryInterface, WlanScan, dot11_BSS_type_any, wlan_interface_state_connected,
        wlan_intf_opcode_current_connection,
    };

    use super::super::core::{MAX_NETWORKS, RawBss, band_of, channel_of};
    use super::super::ie::MAX_IE_BYTES;
    use super::{Link, Location, RawScan};

    const ERROR_ACCESS_DENIED: u32 = 5;
    const NO_LOCATION: &str = "Windows blocks Wi-Fi scan results until location access is on. Open Settings > Privacy & security > Location, turn on Location services and Let desktop apps access your location, then scan again.";

    struct Client(HANDLE);
    impl Drop for Client {
        fn drop(&mut self) {
            // SAFETY: the handle came from WlanOpenHandle.
            unsafe { WlanCloseHandle(self.0, null()) };
        }
    }

    pub fn location() -> Location {
        Location::NotNeeded
    }

    pub fn request_location(_app: &tauri::AppHandle) {}

    fn ssid_str(len: u32, bytes: &[u8; 32]) -> Option<String> {
        let n = (len as usize).min(32);
        (n > 0).then(|| String::from_utf8_lossy(&bytes[..n]).into_owned())
    }

    fn mac(b: &[u8; 6]) -> String {
        b.iter()
            .map(|x| format!("{x:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    pub fn scan() -> Result<RawScan, String> {
        // SAFETY: every pointer comes from wlanapi, is checked for null, is read
        // within the sizes the API reports, and is freed with WlanFreeMemory.
        unsafe {
            let mut version = 0u32;
            let mut h: HANDLE = null_mut();
            let rc = WlanOpenHandle(2, null(), &mut version, &mut h);
            if rc != 0 {
                return Err(format!(
                    "The Windows WLAN service is not available (error {rc}). Check that the WLAN AutoConfig service is running."
                ));
            }
            let client = Client(h);

            let mut list: *mut WLAN_INTERFACE_INFO_LIST = null_mut();
            if WlanEnumInterfaces(client.0, null(), &mut list) != 0 || list.is_null() {
                return Err("Could not list Wi-Fi adapters.".into());
            }
            let n = (*list).dwNumberOfItems as usize;
            let infos = std::slice::from_raw_parts((*list).InterfaceInfo.as_ptr(), n);
            let Some(info) = infos
                .iter()
                .find(|i| i.isState == wlan_interface_state_connected)
                .or(infos.first())
            else {
                WlanFreeMemory(list.cast());
                return Err("No Wi-Fi adapter found.".into());
            };
            let guid = info.InterfaceGuid;
            let desc = &info.strInterfaceDescription;
            let name_len = desc.iter().position(|c| *c == 0).unwrap_or(desc.len());
            let interface = Some(String::from_utf16_lossy(&desc[..name_len]));
            WlanFreeMemory(list.cast());

            // Ask for a fresh scan; results land in the cache a few seconds later.
            let _ = WlanScan(client.0, &guid, null(), null(), null());

            let mut link: Option<Link> = None;
            let mut current: Option<[u8; 6]> = None;
            let mut size = 0u32;
            let mut data: *mut core::ffi::c_void = null_mut();
            if WlanQueryInterface(
                client.0,
                &guid,
                wlan_intf_opcode_current_connection,
                null(),
                &mut size,
                &mut data,
                null_mut(),
            ) == 0
                && !data.is_null()
            {
                if size as usize >= std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                    let a =
                        &(*(data as *const WLAN_CONNECTION_ATTRIBUTES)).wlanAssociationAttributes;
                    current = Some(a.dot11Bssid);
                    link = Some(Link {
                        ssid: ssid_str(a.dot11Ssid.uSSIDLength, &a.dot11Ssid.ucSSID),
                        bssid: Some(mac(&a.dot11Bssid)),
                        tx_rate_mbps: Some(f64::from(a.ulTxRate) / 1000.0),
                        rx_rate_mbps: Some(f64::from(a.ulRxRate) / 1000.0),
                        ..Default::default()
                    });
                }
                WlanFreeMemory(data);
            }

            let mut bss: *mut WLAN_BSS_LIST = null_mut();
            let rc = WlanGetNetworkBssList(
                client.0,
                &guid,
                null(),
                dot11_BSS_type_any,
                0,
                null(),
                &mut bss,
            );
            if rc == ERROR_ACCESS_DENIED {
                return Ok(RawScan {
                    interface,
                    link,
                    entries: vec![],
                    warning: Some(NO_LOCATION.into()),
                });
            }
            if rc != 0 || bss.is_null() {
                return Err(format!("Reading scan results failed (error {rc})."));
            }
            let total = (*bss).dwTotalSize as usize;
            let count = (*bss).dwNumberOfItems as usize;
            let base = bss as *const u8;
            let first = (*bss).wlanBssEntries.as_ptr();
            let entry_size = std::mem::size_of::<WLAN_BSS_ENTRY>();
            let mut entries = Vec::new();
            for i in 0..count.min(MAX_NETWORKS) {
                let e = first.add(i);
                let start = (e as *const u8).offset_from(base) as usize;
                if start + entry_size > total {
                    break;
                }
                let e = &*e;
                let ie_start = start + e.ulIeOffset as usize;
                let ie_len = (e.ulIeSize as usize).min(MAX_IE_BYTES);
                let ies = (e.ulIeSize > 0 && ie_start + ie_len <= total)
                    .then(|| std::slice::from_raw_parts(base.add(ie_start), ie_len).to_vec());
                let freq = e.ulChCenterFrequency / 1000;
                if Some(e.dot11Bssid) == current
                    && let Some(l) = link.as_mut()
                {
                    l.rssi_dbm = Some(e.lRssi);
                    l.channel = channel_of(freq);
                    l.band = band_of(freq);
                }
                entries.push(RawBss {
                    ssid: ssid_str(e.dot11Ssid.uSSIDLength, &e.dot11Ssid.ucSSID),
                    bssid: Some(e.dot11Bssid),
                    rssi_dbm: e.lRssi,
                    freq_mhz: Some(freq),
                    ies,
                    privacy: Some(e.usCapabilityInformation & 0x10 != 0),
                    beacon_interval: Some(e.usBeaconPeriod).filter(|b| *b > 0),
                    connected: Some(e.dot11Bssid) == current,
                    ..Default::default()
                });
            }
            WlanFreeMemory(bss.cast());
            Ok(RawScan {
                interface,
                link,
                entries,
                warning: None,
            })
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::super::core::{NM_FIELDS, parse_nmcli};
    use super::{Link, Location, RawScan};

    const TIMEOUT: Duration = Duration::from_secs(20);
    const MAX_OUTPUT: u64 = 2 * 1024 * 1024;

    pub fn location() -> Location {
        Location::NotNeeded
    }

    pub fn request_location(_app: &tauri::AppHandle) {}

    /// Run nmcli with a deadline and bounded output.
    fn nmcli(args: &[&str]) -> Result<(bool, String, String), String> {
        let mut child = Command::new("nmcli")
            .args(args)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    "Wi-Fi scanning on Linux uses NetworkManager's nmcli, which was not found. Install NetworkManager or use a distribution that ships it.".to_string()
                } else {
                    format!("Could not run nmcli: {e}")
                }
            })?;
        let mut out = child.stdout.take();
        let reader = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(o) = out.as_mut() {
                let _ = o.take(MAX_OUTPUT).read_to_string(&mut s);
            }
            s
        });
        let start = Instant::now();
        let status = loop {
            if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
                break st;
            }
            if start.elapsed() > TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                return Err("nmcli did not answer in time.".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = (&mut e).take(64 * 1024).read_to_string(&mut err);
        }
        Ok((status.success(), reader.join().unwrap_or_default(), err))
    }

    pub fn scan() -> Result<RawScan, String> {
        let base = ["-t", "-e", "yes", "-f"];
        let list = ["dev", "wifi", "list", "--rescan", "auto"];
        let mut args: Vec<&str> = base.to_vec();
        args.push(NM_FIELDS);
        args.extend(list);
        let (mut ok, mut out, mut err) = nmcli(&args)?;
        if !ok {
            // Older NetworkManager has no BANDWIDTH field.
            let short = NM_FIELDS.trim_end_matches(",BANDWIDTH");
            let mut args: Vec<&str> = base.to_vec();
            args.push(short);
            args.extend(list);
            (ok, out, err) = nmcli(&args)?;
        }
        if !ok {
            return Err(format!("nmcli failed: {}", err.trim()));
        }
        let entries = parse_nmcli(&out);
        let link = entries.iter().find(|e| e.connected).map(|e| Link {
            ssid: e.ssid.clone(),
            bssid: e.bssid.map(|b| {
                b.iter()
                    .map(|x| format!("{x:02X}"))
                    .collect::<Vec<_>>()
                    .join(":")
            }),
            rssi_dbm: Some(e.rssi_dbm),
            channel: e.channel,
            band: e.band,
            width_mhz: e.width_mhz,
            ..Default::default()
        });
        let warning = Some(
            "Linux: NetworkManager reports signal as a percentage, shown here as an approximate dBm. Security details, channel width on older versions and per-AP load are not available.".to_string(),
        );
        Ok(RawScan {
            interface: None,
            link,
            entries,
            warning,
        })
    }
}
