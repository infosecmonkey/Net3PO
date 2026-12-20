//! mDNS / UPnP browser: pure logic. Builds mDNS (DNS-SD) queries and SSDP
//! M-SEARCH requests, parses the answers and UPnP device descriptions, and
//! folds everything into one inventory keyed by the responder's address.
//! Every packet and document is untrusted: sizes, counts and string lengths
//! are bounded, and parsing never panics.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::Serialize;

/// mDNS group and port (RFC 6762).
pub const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
/// SSDP group and port (UPnP Device Architecture).
pub const SSDP_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const SSDP_PORT: u16 = 1900;

/// The DNS-SD meta-query that lists every service type on the link.
pub const SERVICE_ENUM: &str = "_services._dns-sd._udp.local.";
/// Largest datagram read.
pub const MAX_PACKET: usize = 9000;
/// Largest UPnP description document read.
pub const MAX_XML: usize = 256 * 1024;

const MAX_DEVICES: usize = 512;
const MAX_SERVICES_PER_DEVICE: usize = 64;
const MAX_TYPES: usize = 128;
const MAX_TXT: usize = 32;
const MAX_STR: usize = 200;
const MAX_NAMES: usize = 8;
const MAX_RECORDS: usize = 200;
const MAX_XML_DEPTH: usize = 32;
const MAX_UPNP_SERVICES: usize = 32;

/// Common service types asked for directly, so quiet devices that do not
/// answer the enumeration query still show up.
pub const COMMON_TYPES: &[&str] = &[
    "_http._tcp",
    "_https._tcp",
    "_ssh._tcp",
    "_sftp-ssh._tcp",
    "_smb._tcp",
    "_afpovertcp._tcp",
    "_rfb._tcp",
    "_ipp._tcp",
    "_ipps._tcp",
    "_printer._tcp",
    "_pdl-datastream._tcp",
    "_uscan._tcp",
    "_scanner._tcp",
    "_airplay._tcp",
    "_raop._tcp",
    "_googlecast._tcp",
    "_spotify-connect._tcp",
    "_sonos._tcp",
    "_hap._tcp",
    "_hap._udp",
    "_matter._tcp",
    "_matterc._udp",
    "_hue._tcp",
    "_mqtt._tcp",
    "_esphomelib._tcp",
    "_home-assistant._tcp",
    "_workstation._tcp",
    "_device-info._tcp",
    "_companion-link._tcp",
    "_amzn-wplay._tcp",
    "_meshcop._udp",
    "_telnet._tcp",
    "_rdp._tcp",
];

/// A friendly name for a DNS-SD service type, when it is a common one.
pub fn service_label(service_type: &str) -> &'static str {
    let t = service_type
        .trim_end_matches('.')
        .trim_end_matches(".local");
    match t {
        "_http._tcp" => "Web (HTTP)",
        "_https._tcp" => "Web (HTTPS)",
        "_ssh._tcp" => "SSH",
        "_sftp-ssh._tcp" => "SFTP",
        "_smb._tcp" => "SMB file sharing",
        "_afpovertcp._tcp" => "AFP file sharing",
        "_adisk._tcp" => "Time Machine",
        "_rfb._tcp" => "VNC / Screen Sharing",
        "_rdp._tcp" => "Remote Desktop",
        "_telnet._tcp" => "Telnet",
        "_ipp._tcp" => "Printer (IPP)",
        "_ipps._tcp" => "Printer (IPPS)",
        "_printer._tcp" => "Printer (LPD)",
        "_pdl-datastream._tcp" => "Printer (raw 9100)",
        "_uscan._tcp" | "_uscans._tcp" => "Scanner (eSCL)",
        "_scanner._tcp" => "Scanner",
        "_airplay._tcp" => "AirPlay",
        "_raop._tcp" => "AirPlay audio",
        "_googlecast._tcp" => "Google Cast",
        "_spotify-connect._tcp" => "Spotify Connect",
        "_sonos._tcp" => "Sonos",
        "_hap._tcp" | "_hap._udp" => "HomeKit accessory",
        "_homekit._tcp" => "HomeKit",
        "_matter._tcp" => "Matter",
        "_matterc._udp" => "Matter (commissioning)",
        "_hue._tcp" => "Philips Hue",
        "_mqtt._tcp" => "MQTT broker",
        "_esphomelib._tcp" => "ESPHome",
        "_home-assistant._tcp" => "Home Assistant",
        "_workstation._tcp" => "Workstation",
        "_device-info._tcp" => "Device info",
        "_companion-link._tcp" => "Apple device",
        "_apple-mobdev2._tcp" => "Apple device (sync)",
        "_sleep-proxy._udp" => "Bonjour Sleep Proxy",
        "_amzn-wplay._tcp" => "Amazon Fire TV",
        "_meshcop._udp" => "Thread border router",
        "_daap._tcp" => "iTunes / Music sharing",
        "_dacp._tcp" => "Remote control (DACP)",
        "_touch-able._tcp" => "Apple Remote",
        "_airport._tcp" => "AirPort base station",
        "_nvstream._tcp" => "NVIDIA GameStream",
        "_octoprint._tcp" => "OctoPrint",
        "_elg._tcp" => "Elgato",
        "_ftp._tcp" => "FTP",
        "_nfs._tcp" => "NFS",
        "_webdav._tcp" => "WebDAV",
        _ => "",
    }
}

/// Services that give remote access to the device; worth a second look on a
/// guest or IoT network.
pub fn is_remote_access(service_type: &str) -> bool {
    let t = service_type
        .trim_end_matches('.')
        .trim_end_matches(".local");
    matches!(
        t,
        "_ssh._tcp"
            | "_sftp-ssh._tcp"
            | "_rfb._tcp"
            | "_rdp._tcp"
            | "_telnet._tcp"
            | "_smb._tcp"
            | "_afpovertcp._tcp"
            | "_ftp._tcp"
            | "_nfs._tcp"
    )
}

fn clip(s: &str) -> String {
    let s = s.trim();
    match s.char_indices().nth(MAX_STR) {
        Some((i, _)) => format!("{}...", &s[..i]),
        None => s.to_string(),
    }
}

/// Labels of a name as text; DNS-SD instance labels may hold spaces and UTF-8.
fn name_text(n: &Name) -> String {
    let labels: Vec<String> = n
        .iter()
        .take(32)
        .map(|l| String::from_utf8_lossy(l).into_owned())
        .collect();
    clip(&labels.join("."))
}

/// Build an mDNS query for PTR records of these names. `unicast` sets the QU
/// bit so responders may answer the asking port directly.
pub fn build_ptr_query(names: &[String], unicast: bool) -> Option<Vec<u8>> {
    let mut m = Message::new(0, MessageType::Query, OpCode::Query);
    for n in names.iter().take(16) {
        let name = Name::from_utf8(n).ok()?;
        let mut q = Query::query(name, RecordType::PTR);
        q.set_mdns_unicast_response(unicast);
        m.add_query(q);
    }
    m.to_vec().ok()
}

/// `_ipp._tcp` -> `_ipp._tcp.local.`
pub fn type_fqdn(t: &str) -> String {
    let t = t.trim_end_matches('.');
    if t.ends_with(".local") {
        format!("{t}.")
    } else {
        format!("{t}.local.")
    }
}

/// One record of interest from an mDNS answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MdnsRecord {
    /// A service type from the enumeration query.
    ServiceType(String),
    /// `instance` of `service_type` (full instance name).
    Instance {
        service_type: String,
        instance: String,
    },
    Srv {
        instance: String,
        target: String,
        port: u16,
    },
    Txt {
        instance: String,
        entries: Vec<String>,
    },
    Addr {
        host: String,
        ip: IpAddr,
    },
}

/// Parse an mDNS response into records. Queries and malformed packets give
/// an empty list.
pub fn parse_mdns(packet: &[u8]) -> Vec<MdnsRecord> {
    if packet.len() > MAX_PACKET {
        return Vec::new();
    }
    let Ok(m) = Message::from_vec(packet) else {
        return Vec::new();
    };
    if m.metadata.message_type != MessageType::Response {
        return Vec::new();
    }
    let mut out = Vec::new();
    for r in m
        .answers
        .iter()
        .chain(m.additionals.iter())
        .take(MAX_RECORDS)
    {
        let owner = name_text(&r.name);
        let owner_l = owner.to_ascii_lowercase();
        match &r.data {
            RData::PTR(p) => {
                let target = name_text(&p.0);
                if owner_l == SERVICE_ENUM.trim_end_matches('.') {
                    out.push(MdnsRecord::ServiceType(target.to_ascii_lowercase()));
                } else if owner_l.starts_with('_') && !owner_l.ends_with(".arpa") {
                    // Skip subtype pointers (_printer._sub._http._tcp).
                    let st = owner_l
                        .split_once("._sub.")
                        .map(|(_, t)| t.to_string())
                        .unwrap_or(owner_l.clone());
                    out.push(MdnsRecord::Instance {
                        service_type: st,
                        instance: target,
                    });
                }
            }
            RData::SRV(s) => out.push(MdnsRecord::Srv {
                instance: owner,
                target: name_text(&s.target).to_ascii_lowercase(),
                port: s.port,
            }),
            RData::TXT(t) => {
                let entries = t
                    .txt_data
                    .iter()
                    .take(MAX_TXT)
                    .map(|b| clip(&String::from_utf8_lossy(b)))
                    .filter(|s| !s.is_empty())
                    .collect();
                out.push(MdnsRecord::Txt {
                    instance: owner,
                    entries,
                });
            }
            RData::A(a) => out.push(MdnsRecord::Addr {
                host: owner_l,
                ip: IpAddr::V4(a.0),
            }),
            RData::AAAA(a) => out.push(MdnsRecord::Addr {
                host: owner_l,
                ip: IpAddr::V6(a.0),
            }),
            _ => {}
        }
    }
    out
}

/// The SSDP discovery request for every device and service.
pub fn build_msearch(mx: u8) -> Vec<u8> {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {SSDP_GROUP}:{SSDP_PORT}\r\nMAN: \"ssdp:discover\"\r\nMX: {}\r\nST: ssdp:all\r\nUSER-AGENT: Net3PO UPnP/1.1\r\n\r\n",
        mx.clamp(1, 5)
    )
    .into_bytes()
}

/// The useful headers of an SSDP search reply or NOTIFY.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsdpHit {
    pub location: String,
    pub server: String,
    pub st: String,
    pub usn: String,
}

/// Parse an SSDP reply (`HTTP/1.1 200 OK`) or `NOTIFY` with headers.
pub fn parse_ssdp(packet: &[u8]) -> Option<SsdpHit> {
    if packet.len() > MAX_PACKET {
        return None;
    }
    let text = String::from_utf8_lossy(packet);
    let mut lines = text.split("\r\n").flat_map(|l| l.split('\n'));
    let first = lines.next()?.trim().to_ascii_uppercase();
    if !(first.starts_with("HTTP/1.") && first.contains(" 200")) && !first.starts_with("NOTIFY ") {
        return None;
    }
    let mut hit = SsdpHit::default();
    for line in lines.take(40) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = clip(v);
        match k.trim().to_ascii_lowercase().as_str() {
            "location" => hit.location = v,
            "server" => hit.server = v,
            "st" | "nt" => hit.st = v,
            "usn" => hit.usn = v,
            _ => {}
        }
    }
    Some(hit)
}

/// The description URL, only when it points at the device that answered:
/// plain HTTP to its own IPv4 address. Anything else (another host, a name,
/// HTTPS) is not fetched, so a device cannot send the app elsewhere.
pub fn safe_location(location: &str, responder: IpAddr) -> Option<String> {
    let rest = location.strip_prefix("http://")?;
    let hostport = rest.split(['/', '?', '#']).next()?;
    if hostport.contains('@') {
        return None;
    }
    let host = hostport.split(':').next()?;
    let ip: IpAddr = host.parse().ok()?;
    if ip != responder {
        return None;
    }
    let local = match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(_) => false,
    };
    (local && location.len() <= 512).then(|| location.to_string())
}

/// A device's admin page link, only when it stays on that device: an
/// absolute http(s) URL to its own address, or a path resolved against the
/// description URL. Anything else is dropped so the UI never offers a link
/// a device chose to point elsewhere.
pub fn safe_presentation(url: &str, location: &str, responder: IpAddr) -> String {
    let url = url.trim();
    if url.is_empty() || url.len() > 512 || url.chars().any(|c| c.is_control() || c == ' ') {
        return String::new();
    }
    if url.starts_with('/') && !url.starts_with("//") {
        // http://host:port + path
        if let Some(rest) = location.strip_prefix("http://") {
            let hostport = rest.split('/').next().unwrap_or("");
            return format!("http://{hostport}{url}");
        }
        return String::new();
    }
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"));
    let Some(rest) = rest else {
        return String::new();
    };
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    if hostport.contains('@') {
        return String::new();
    }
    let host = hostport.split(':').next().unwrap_or("");
    match host.parse::<IpAddr>() {
        Ok(ip) if ip == responder => url.to_string(),
        _ => String::new(),
    }
}

/// What a UPnP description says about the device.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpnpInfo {
    pub friendly_name: String,
    pub manufacturer: String,
    pub model_name: String,
    pub model_number: String,
    pub model_description: String,
    pub device_type: String,
    pub presentation_url: String,
    /// Short service names (`WANIPConnection:2`, `AVTransport:1`).
    pub services: Vec<String>,
    /// The device offers a WAN connection service: a router with UPnP IGD.
    pub igd: bool,
}

fn short_urn(urn: &str) -> String {
    // urn:schemas-upnp-org:service:WANIPConnection:2 -> WANIPConnection:2
    let parts: Vec<&str> = urn.split(':').collect();
    if parts.len() >= 2 {
        clip(&parts[parts.len() - 2..].join(":"))
    } else {
        clip(urn)
    }
}

/// Parse a UPnP device description. Only the root device's fields are kept;
/// services of embedded devices are listed too.
pub fn parse_description(xml: &str) -> Result<UpnpInfo, String> {
    if xml.len() > MAX_XML {
        return Err("description larger than 256 KB".into());
    }
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut info = UpnpInfo::default();
    let mut stack: Vec<String> = Vec::new();
    let mut text = String::new();
    let mut device_depth = 0usize;
    loop {
        let ev = reader
            .read_event()
            .map_err(|e| format!("XML error at byte {}: {e}", reader.error_position()))?;
        match ev {
            Event::Start(ref e) => {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err("XML nested too deeply".into());
                }
                let raw = e.name();
                let name = AsRef::<str>::as_ref(&raw)
                    .rsplit(':')
                    .next()
                    .unwrap_or_default()
                    .to_string();
                if name == "device" {
                    device_depth += 1;
                }
                stack.push(name);
                text.clear();
            }
            Event::Text(t) => {
                if text.len() < 4096 {
                    text.push_str(&t.xml10_content());
                }
            }
            Event::GeneralRef(g) => {
                if let Ok(Some(c)) = g.resolve_char_ref() {
                    text.push(c);
                } else {
                    let ent = g.xml10_content();
                    text.push_str(match ent.as_ref() {
                        "amp" => "&",
                        "lt" => "<",
                        "gt" => ">",
                        "quot" => "\"",
                        "apos" => "'",
                        _ => "",
                    });
                }
            }
            Event::End(_) => {
                let name = stack.pop().unwrap_or_default();
                let value = clip(&text);
                let root = device_depth == 1;
                match name.as_str() {
                    "friendlyName" if root => info.friendly_name = value,
                    "manufacturer" if root => info.manufacturer = value,
                    "modelName" if root => info.model_name = value,
                    "modelNumber" if root => info.model_number = value,
                    "modelDescription" if root => info.model_description = value,
                    "deviceType" if root => info.device_type = short_urn(&value),
                    "presentationURL" if root => info.presentation_url = value,
                    "serviceType" => {
                        let s = short_urn(&value);
                        if s.starts_with("WANIPConnection") || s.starts_with("WANPPPConnection") {
                            info.igd = true;
                        }
                        if info.services.len() < MAX_UPNP_SERVICES && !info.services.contains(&s) {
                            info.services.push(s);
                        }
                    }
                    "device" => device_depth = device_depth.saturating_sub(1),
                    _ => {}
                }
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(info)
}

/// One advertised mDNS service instance.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceEntry {
    pub service_type: String,
    pub label: String,
    /// The instance's own label, for example "Office Printer".
    pub instance: String,
    pub port: Option<u16>,
    pub txt: Vec<String>,
    pub remote_access: bool,
}

/// Everything heard from one address.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub ip: String,
    /// mDNS host names (`printer.local`).
    pub hostnames: Vec<String>,
    /// A model or product name from TXT records (`md`, `model`, `ty`) or UPnP.
    pub model: String,
    pub services: Vec<ServiceEntry>,
    /// SSDP: server header and search targets seen.
    pub ssdp_server: String,
    pub ssdp_types: Vec<String>,
    pub location: String,
    pub upnp: Option<UpnpInfo>,
    /// Heard over mDNS, SSDP or both.
    pub mdns: bool,
    pub ssdp: bool,
}

fn push_limited(list: &mut Vec<String>, s: String, max: usize) -> bool {
    if s.is_empty() || list.len() >= max || list.contains(&s) {
        return false;
    }
    list.push(s);
    true
}

/// Model hints from a TXT record, in order of preference.
fn txt_model(entries: &[String]) -> Option<String> {
    // `md` is a model on Cast and HomeKit but a type list ("0,1,2") on
    // AirPlay audio, so a value needs a letter to count.
    for key in ["model", "am", "md", "ty", "usb_MDL", "fn"] {
        for e in entries {
            if let Some((k, v)) = e.split_once('=')
                && k.eq_ignore_ascii_case(key)
                && v.chars().any(|c| c.is_alphabetic())
            {
                return Some(clip(v));
            }
        }
    }
    None
}

#[derive(Default)]
struct InstanceInfo {
    service_type: String,
    target: String,
    port: Option<u16>,
    txt: Vec<String>,
    /// Address of the responder that announced it.
    from: Option<IpAddr>,
}

/// Collects mDNS and SSDP answers into devices.
#[derive(Default)]
pub struct Inventory {
    pub service_types: Vec<String>,
    instances: BTreeMap<String, InstanceInfo>,
    hosts: BTreeMap<String, Vec<IpAddr>>,
    ssdp: BTreeMap<IpAddr, (SsdpHit, Vec<String>)>,
    upnp: BTreeMap<IpAddr, UpnpInfo>,
}

impl Inventory {
    /// Add an mDNS answer heard from `from`. Returns new service types to
    /// query and the addresses whose device view changed.
    pub fn add_mdns(
        &mut self,
        from: IpAddr,
        records: Vec<MdnsRecord>,
    ) -> (Vec<String>, Vec<IpAddr>) {
        let mut new_types = Vec::new();
        let mut touched = vec![from];
        for r in records {
            match r {
                MdnsRecord::ServiceType(t) => {
                    if self.service_types.len() < MAX_TYPES && !self.service_types.contains(&t) {
                        self.service_types.push(t.clone());
                        new_types.push(t);
                    }
                }
                MdnsRecord::Instance {
                    service_type,
                    instance,
                } => {
                    if self.instances.len() < MAX_DEVICES * 4
                        || self.instances.contains_key(&instance)
                    {
                        let e = self.instances.entry(instance).or_default();
                        e.service_type = service_type;
                        e.from.get_or_insert(from);
                    }
                }
                MdnsRecord::Srv {
                    instance,
                    target,
                    port,
                } => {
                    if self.instances.len() < MAX_DEVICES * 4
                        || self.instances.contains_key(&instance)
                    {
                        let e = self.instances.entry(instance).or_default();
                        e.target = target;
                        e.port = Some(port);
                        e.from.get_or_insert(from);
                    }
                }
                MdnsRecord::Txt { instance, entries } => {
                    if let Some(e) = self.instances.get_mut(&instance) {
                        e.txt = entries;
                    } else if self.instances.len() < MAX_DEVICES * 4 {
                        self.instances.insert(
                            instance,
                            InstanceInfo {
                                txt: entries,
                                from: Some(from),
                                ..Default::default()
                            },
                        );
                    }
                }
                MdnsRecord::Addr { host, ip } => {
                    if self.hosts.len() < MAX_DEVICES * 2 || self.hosts.contains_key(&host) {
                        let list = self.hosts.entry(host).or_default();
                        if list.len() < MAX_NAMES && !list.contains(&ip) {
                            list.push(ip);
                            touched.push(ip);
                        }
                    }
                }
            }
        }
        touched.dedup();
        (new_types, touched)
    }

    /// Add an SSDP hit heard from `from`. Returns true when it is new.
    pub fn add_ssdp(&mut self, from: IpAddr, hit: SsdpHit) -> bool {
        if self.ssdp.len() >= MAX_DEVICES && !self.ssdp.contains_key(&from) {
            return false;
        }
        let st = clip(&hit.st);
        match self.ssdp.get_mut(&from) {
            Some((first, types)) => {
                if first.location.is_empty() && !hit.location.is_empty() {
                    first.location = hit.location;
                }
                push_limited(types, st, 32)
            }
            None => {
                self.ssdp.insert(from, (hit, vec![st]));
                true
            }
        }
    }

    pub fn add_upnp(&mut self, from: IpAddr, info: UpnpInfo) {
        self.upnp.insert(from, info);
    }

    /// The address an instance belongs to: its SRV target's address on the
    /// responder's family, else the responder.
    fn instance_ip(&self, i: &InstanceInfo) -> Option<IpAddr> {
        let from = i.from?;
        if let Some(addrs) = self.hosts.get(&i.target) {
            if addrs.contains(&from) {
                return Some(from);
            }
            if let Some(v4) = addrs.iter().find(|a| a.is_ipv4()) {
                return Some(*v4);
            }
        }
        Some(from)
    }

    /// The device view for one address.
    pub fn device(&self, ip: IpAddr) -> Option<Device> {
        let mut d = Device {
            ip: ip.to_string(),
            ..Default::default()
        };
        for (host, addrs) in &self.hosts {
            if addrs.contains(&ip) {
                push_limited(&mut d.hostnames, host.clone(), MAX_NAMES);
            }
        }
        for (name, i) in &self.instances {
            if self.instance_ip(i) != Some(ip) || i.service_type.is_empty() {
                continue;
            }
            d.mdns = true;
            if d.services.len() >= MAX_SERVICES_PER_DEVICE {
                break;
            }
            push_limited(&mut d.hostnames, i.target.clone(), MAX_NAMES);
            let suffix = format!(".{}", i.service_type);
            let instance = name
                .to_ascii_lowercase()
                .strip_suffix(&suffix)
                .map(|_| name[..name.len() - suffix.len()].to_string())
                .unwrap_or_else(|| name.clone());
            if d.model.is_empty()
                && let Some(m) = txt_model(&i.txt)
            {
                d.model = m;
            }
            d.services.push(ServiceEntry {
                label: service_label(&i.service_type).to_string(),
                remote_access: is_remote_access(&i.service_type),
                service_type: i.service_type.clone(),
                instance,
                port: i.port,
                txt: i.txt.clone(),
            });
        }
        if let Some((hit, types)) = self.ssdp.get(&ip) {
            d.ssdp = true;
            d.ssdp_server = hit.server.clone();
            d.ssdp_types = types.clone();
            d.location = hit.location.clone();
        }
        if let Some(u) = self.upnp.get(&ip) {
            if d.model.is_empty() {
                d.model = [u.manufacturer.as_str(), u.model_name.as_str()]
                    .iter()
                    .filter(|s| !s.is_empty())
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ");
            }
            d.upnp = Some(u.clone());
        }
        d.services.sort_by(|a, b| {
            a.service_type
                .cmp(&b.service_type)
                .then(a.instance.cmp(&b.instance))
        });
        (d.mdns || d.ssdp || !d.hostnames.is_empty()).then_some(d)
    }

    /// Every address heard from, for a final full refresh.
    pub fn addresses(&self) -> Vec<IpAddr> {
        let mut out: Vec<IpAddr> = self.ssdp.keys().copied().collect();
        for i in self.instances.values() {
            if let Some(ip) = self.instance_ip(i) {
                out.push(ip);
            }
        }
        out.sort();
        out.dedup();
        out.truncate(MAX_DEVICES);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::Record;
    use hickory_proto::rr::rdata::{A, PTR, SRV, TXT};

    /// Raw labels, so instance names with spaces work as they do on the wire.
    fn n(s: &str) -> Name {
        let mut name =
            Name::from_labels(s.trim_end_matches('.').split('.').map(|l| l.as_bytes())).unwrap();
        name.set_fqdn(true);
        name
    }

    fn response(records: Vec<Record>) -> Vec<u8> {
        let mut m = Message::new(0, MessageType::Response, OpCode::Query);
        m.answers = records;
        m.to_vec().unwrap()
    }

    #[test]
    fn query_round_trip() {
        let q = build_ptr_query(&[SERVICE_ENUM.into(), type_fqdn("_ipp._tcp")], true).unwrap();
        let m = Message::from_vec(&q).unwrap();
        assert_eq!(m.queries.len(), 2);
        assert!(m.queries[0].mdns_unicast_response());
        assert_eq!(m.queries[1].name().to_utf8(), "_ipp._tcp.local.");
        // A query is not an answer.
        assert!(parse_mdns(&q).is_empty());
    }

    #[test]
    fn parses_dns_sd_answers() {
        let inst = "Office Printer._ipp._tcp.local.";
        let pkt = response(vec![
            Record::from_rdata(n(SERVICE_ENUM), 120, RData::PTR(PTR(n("_ipp._tcp.local.")))),
            Record::from_rdata(n("_ipp._tcp.local."), 120, RData::PTR(PTR(n(inst)))),
            Record::from_rdata(
                n("_printer._sub._http._tcp.local."),
                120,
                RData::PTR(PTR(n("Web UI._http._tcp.local."))),
            ),
            Record::from_rdata(
                n(inst),
                120,
                RData::SRV(SRV::new(0, 0, 631, n("printer.local."))),
            ),
            Record::from_rdata(
                n(inst),
                120,
                RData::TXT(TXT::new(vec![
                    "ty=Example LaserJet".into(),
                    "rp=ipp/print".into(),
                ])),
            ),
            Record::from_rdata(n("printer.local."), 120, RData::A(A::new(192, 168, 1, 50))),
        ]);
        let recs = parse_mdns(&pkt);
        assert!(recs.contains(&MdnsRecord::ServiceType("_ipp._tcp.local".into())));
        assert!(recs.contains(&MdnsRecord::Instance {
            service_type: "_http._tcp.local".into(),
            instance: "Web UI._http._tcp.local".into()
        }));

        let mut inv = Inventory::default();
        let from: IpAddr = "192.168.1.50".parse().unwrap();
        let (types, touched) = inv.add_mdns(from, recs);
        assert_eq!(types, vec!["_ipp._tcp.local"]);
        assert!(touched.contains(&from));
        let d = inv.device(from).unwrap();
        assert_eq!(d.hostnames, vec!["printer.local"]);
        assert_eq!(d.model, "Example LaserJet");
        let ipp = d
            .services
            .iter()
            .find(|s| s.service_type == "_ipp._tcp.local")
            .unwrap();
        assert_eq!(ipp.instance, "Office Printer");
        assert_eq!(ipp.port, Some(631));
        assert_eq!(ipp.label, "Printer (IPP)");
        assert_eq!(inv.addresses(), vec![from]);
    }

    #[test]
    fn instance_follows_its_host_address() {
        // A sleep proxy (another address) answers for a sleeping Mac.
        let mut inv = Inventory::default();
        let proxy: IpAddr = "192.168.1.1".parse().unwrap();
        let mac: IpAddr = "192.168.1.20".parse().unwrap();
        inv.add_mdns(
            proxy,
            vec![
                MdnsRecord::Instance {
                    service_type: "_ssh._tcp.local".into(),
                    instance: "mac._ssh._tcp.local".into(),
                },
                MdnsRecord::Srv {
                    instance: "mac._ssh._tcp.local".into(),
                    target: "mac.local".into(),
                    port: 22,
                },
                MdnsRecord::Addr {
                    host: "mac.local".into(),
                    ip: mac,
                },
            ],
        );
        let d = inv.device(mac).unwrap();
        assert!(d.services[0].remote_access);
        assert_eq!(d.services[0].label, "SSH");
        assert!(inv.device(proxy).is_none());
    }

    #[test]
    fn garbage_is_ignored() {
        assert!(parse_mdns(b"").is_empty());
        assert!(parse_mdns(&[0xff; 40]).is_empty());
        assert!(parse_mdns(&vec![0u8; MAX_PACKET + 1]).is_empty());
        assert!(parse_ssdp(b"garbage").is_none());
        assert!(parse_ssdp(b"M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n").is_none());
    }

    #[test]
    fn ssdp() {
        let m = String::from_utf8(build_msearch(9)).unwrap();
        assert!(m.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(m.contains("MX: 5\r\n"));
        assert!(m.ends_with("\r\n\r\n"));

        let reply = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLocation: http://192.168.1.1:5000/rootDesc.xml\r\nSERVER: Linux UPnP/1.1 MiniUPnPd/2.3\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:1234::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        let hit = parse_ssdp(reply).unwrap();
        assert_eq!(hit.location, "http://192.168.1.1:5000/rootDesc.xml");
        assert_eq!(hit.server, "Linux UPnP/1.1 MiniUPnPd/2.3");
        assert!(hit.st.contains("InternetGatewayDevice"));

        let gw: IpAddr = "192.168.1.1".parse().unwrap();
        assert!(safe_location(&hit.location, gw).is_some());
        assert!(
            safe_location("http://192.168.1.9/x.xml", gw).is_none(),
            "another host"
        );
        assert!(
            safe_location("http://router.local/x.xml", gw).is_none(),
            "a name"
        );
        assert!(safe_location("https://192.168.1.1/x.xml", gw).is_none());
        assert!(safe_location("http://user@192.168.1.1/x.xml", gw).is_none());
        let public: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(
            safe_location("http://8.8.8.8/x.xml", public).is_none(),
            "not a LAN address"
        );

        let mut inv = Inventory::default();
        assert!(inv.add_ssdp(gw, hit.clone()));
        assert!(!inv.add_ssdp(gw, hit));
        let d = inv.device(gw).unwrap();
        assert!(d.ssdp && !d.mdns);
        assert_eq!(d.ssdp_types.len(), 1);
    }

    #[test]
    fn upnp_description() {
        let xml = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Home Router &amp; AP</friendlyName>
    <manufacturer>Example Networks</manufacturer>
    <modelName>EX-1000</modelName>
    <modelNumber>2</modelNumber>
    <presentationURL>http://192.168.1.1/</presentationURL>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <friendlyName>WAN Device</friendlyName>
        <serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType></service></serviceList>
      </device>
    </deviceList>
  </device>
</root>"#;
        let u = parse_description(xml).unwrap();
        assert_eq!(u.friendly_name, "Home Router & AP");
        assert_eq!(u.manufacturer, "Example Networks");
        assert_eq!(u.model_name, "EX-1000");
        assert_eq!(u.device_type, "InternetGatewayDevice:1");
        assert_eq!(u.services, vec!["WANIPConnection:2"]);
        assert!(u.igd);

        let deep = "<a>".repeat(100) + &"</a>".repeat(100);
        assert!(parse_description(&deep).is_err());
        assert!(parse_description(&"x".repeat(MAX_XML + 1)).is_err());
        // Truncated documents do not panic.
        let _ = parse_description("<root><device><friendlyName>x");
    }

    #[test]
    fn presentation_link_stays_on_device() {
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let loc = "http://192.0.2.10:5000/desc.xml";
        assert_eq!(safe_presentation("/", loc, ip), "http://192.0.2.10:5000/");
        assert_eq!(
            safe_presentation("https://192.0.2.10/admin", loc, ip),
            "https://192.0.2.10/admin"
        );
        assert_eq!(safe_presentation("http://198.51.100.1/", loc, ip), "");
        assert_eq!(safe_presentation("https://example.com/", loc, ip), "");
        assert_eq!(safe_presentation("//example.com/", loc, ip), "");
        assert_eq!(safe_presentation("javascript:alert(1)", loc, ip), "");
        assert_eq!(safe_presentation("http://x@192.0.2.10/", loc, ip), "");
    }

    #[test]
    fn model_from_txt() {
        let t = |v: &[&str]| txt_model(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(t(&["md=0,1,2", "am=Mac13,2"]).as_deref(), Some("Mac13,2"));
        assert_eq!(
            t(&["md=Chromecast", "fn=Living Room"]).as_deref(),
            Some("Chromecast")
        );
        assert_eq!(t(&["md=0,1,2"]), None);
    }

    #[test]
    fn labels() {
        assert_eq!(service_label("_googlecast._tcp.local"), "Google Cast");
        assert_eq!(service_label("_unknown._tcp.local"), "");
        assert!(is_remote_access("_rfb._tcp.local"));
        assert!(!is_remote_access("_ipp._tcp.local"));
        assert_eq!(type_fqdn("_ipp._tcp"), "_ipp._tcp.local.");
        assert_eq!(type_fqdn("_ipp._tcp.local"), "_ipp._tcp.local.");
    }
}
