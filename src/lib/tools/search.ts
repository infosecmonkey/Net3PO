// Sidebar search: extra words each tool answers to, beyond its name and
// group, and the matcher that filters the sidebar as you type.

import type { ToolDef, ToolGroup } from "./registry";

/** Search terms per tool id. Protocols, commands and jobs people type. */
export const KEYWORDS: Record<string, string> = {
  projects: "workspace notes case ticket evidence reports checklist checklists",
  runbooks: "runbook runbooks template templates checklist playbook troubleshooting procedure steps sop workflow",
  "dns-analyzer": "dns audit spf dmarc dkim mx dnssec ns email domain mail",
  "email-analyzer": "email mail header headers spf dkim dmarc received phishing smtp",
  "tls-inspector": "tls ssl certificate cert https chain cipher expiry handshake x509",
  "ldaps-tester": "ldap ldaps active directory ad bind starttls 636 389 kerberos domain controller",
  "cert-converter": "certificate cert pem der p7b pfx p12 pkcs12 pkcs7 key chain convert openssl x509",
  "jwt-saml": "jwt saml token oauth oidc sso assertion jws decode",
  "event-ids": "windows event id lookup security sysmon kerberos ntlm ntstatus substatus logon type 4625 4624 defender powershell gpo active directory",
  "event-log": "windows event log evtx security logon csv",
  "pcap-inspector": "pcap pcapng capture wireshark packets sanitize extract tcpdump",
  "ioc-extractor": "ioc indicators threat ip domain hash url defang",
  "ua-parser": "user agent useragent ua browser bot crawler googlebot scanner client hints sec-ch-ua access log user-agent device",
  "config-diff": "config diff compare configuration changes code html python json yaml syntax highlight",
  "format-validator":
    "yaml yml json jsonc toml xml csv tsv ini env dotenv lint linter validate validator syntax format pretty print beautify minify check convert converter conversion transform to from yaml2json json2yaml csv2json json2csv xml2json spreadsheet docker compose kubernetes ansible",
  "script-decoder": "script powershell base64 obfuscated decode malware deobfuscate",
  "encoder-workbench": "encode decode base64 hex url rot13 gzip cyberchef",
  dig: "dns dig nslookup lookup records resolve a aaaa mx txt ns cname soa ptr srv caa",
  whois: "whois rdap registrar registrant domain owner expiry abuse contact asn as number autnum ip owner netblock prefix bgp rpki roa route origin hijack looking glass ripestat upstream peering",
  "dns-benchmark": "dns benchmark resolver speed doh dot latency jumper",
  "ntp-checker": "ntp time clock sync offset stratum",
  "ping-sweep": "ping sweep nmap -sn host discovery live hosts icmp arp broadcast subnet scan alive who is up ip usage",
  "port-scanner": "port scan scanner nmap tcp connect open ports services",
  traceroute: "traceroute tracert path hops mtr pmtu mtu route latency",
  "http-troubleshooter": "http https curl web request headers redirect status proxy",
  "traffic-generator": "traffic generator test replay pcap scapy firewall policy load eicar tcp udp dns http icmp",
  "socket-tools": "socket tcp udp netcat nc telnet listen send banner",
  "conn-monitor": "connectivity monitor ping continuous log file failures timestamp uptime outage latency loss",
  iperf: "iperf iperf3 throughput bandwidth speed test",
  "speed-test": "speed test speedtest internet bandwidth download upload latency jitter bufferbloat cloudflare librespeed openspeedtest m-lab ndt isp",
  "health-report": "client health check ticket helpdesk dhcp apipa gateway dns wifi proxy pac wpad captive portal public ip isp clock ntp vpn pdf",
  "cert-watch": "certificate expiry expiration ssl tls cert monitor watch list days left starttls smtp ldaps renew",
  "permissions": "chmod chown umask octal rwx setuid setgid sticky acl getfacl setfacl icacls ntfs windows permissions",
  "cron-builder": "cron crontab systemd timer oncalendar schedule next run kubernetes cronjob schtasks task scheduler quartz",
  "net-snapshot": "network snapshot interfaces routes arp ip config ipconfig ifconfig",
  "wake-on-lan": "wake on lan wol magic packet",
  lldp: "lldp cdp neighbors switch discovery topology",
  "snmp-walk": "snmp walk mib oid get v1 v2c v3 community",
  "mib-browser": "mib browser oid tree smi object-type syntax enum textual convention snmptranslate import",
  "trap-receiver": "snmp trap traps inform notification 162 snmptrapd receiver v1 v2c v3 usm linkdown coldstart",
  "snmp-sweep": "snmp sweep subnet discovery scan inventory",
  "port-mapper": "switch port mapper mac address table fdb bridge snmp",
  "dhcp-monitor": "dhcp rogue server offer discover monitor",
  "service-browser": "mdns bonjour dns-sd zeroconf avahi upnp ssdp igd airplay chromecast printer homekit discovery",
  "syslog-server": "syslog server logs 514 collector udp tcp",
  "tftp-server": "tftp server 69 firmware upload download",
  "ftp-server": "ftp server 21 2121 file transfer upload download pasv passive active firmware backup",
  "sip-tester":
    "sip voip voice phone pbx trunk sbc options ping register registrar digest 401 407 naptr srv 5060 5061 alg nat rport via sdp reflector tls sips",
  "sftp-server": "sftp scp server ssh 22 2222 file transfer upload download backup config firmware copy",
  "call-analyzer":
    "sip voip voice call calls ladder flow sdp rtp rtcp jitter loss mos codec g711 g729 opus dtmf invite bye ack 488 one-way audio nat alg pcap wireshark",
  ssh: "ssh remote terminal shell console putty cli",
  "serial-console": "serial console com tty usb uart rs232 rollover cisco console baud 9600 115200 8n1 putty screen minicom ftdi prolific cp210x ch340",
  sftp: "sftp remote scp file transfer upload download ssh",
  rdp: "rdp remote desktop windows mstsc",
  vnc: "vnc remote desktop screen",
  "subnet-calculator": "subnet ip calculator cidr netmask ipv4 ipv6 split sipcalc wildcard",
  "timestamp-converter": "timestamp epoch unix time date convert duration elapsed time between dates difference days between business days working days age uptime hh:mm:ss iso 8601 timespan sum durations add times meeting planner world clock time zone converter overlap",
  "subnet-calculator": "subnet ip calculator cidr netmask ipv4 ipv6 split sipcalc wildcard ula unique local rfc 4193 ipv6 private fd00 generate prefix",
  "timestamp-converter": "timestamp epoch unix time date convert",
  "lorem-ipsum": "lorem ipsum placeholder dummy filler text generator paragraphs sentences words characters field length limit test mockup",
  "hash-calculator": "hash md5 sha1 sha256 sha512 checksum",
  "config-templates": "jinja jinja2 j2 template templating config configuration generator render csv yaml json variables bulk mass deploy ansible ipaddr netmask wildcard automation per device",
  "cidr-planner": "cloud cidr planner vpc vnet vcn subnet subnetting aws azure gcp google oracle oci availability zone az ip address plan terraform reserved addresses ipam tier carve",
  "wifi-survey": "wifi wi-fi wlan site survey heatmap heat map floor plan coverage signal rssi snr noise roaming co-channel interference predictive walk",
  "wifi-analyzer": "wifi wi-fi wlan analyzer scanner scan access point ap ssid bssid rssi signal strength channel graph survey beacon security wpa3 interference neighbors",
  "wifi-channels": "wifi wi-fi wlan channel planner dfs psc 6ghz 5ghz 2.4ghz unii bonding 80mhz 160mhz 320mhz co-channel overlap regulatory fcc etsi",
  "rf-link-budget": "rf link budget fspl free space path loss eirp fresnel fade margin snr dbm mw dbi dbd antenna point to point bridge wall attenuation",
  "wifi-rates": "wifi 802.11 mcs data rate phy throughput spatial streams guard interval wifi 6 wifi 7 ax be ac airtime beacon overhead",
  "wifi-codes": "802.11 reason code status code deauth disassoc deauthentication association eap tls alert nps radius 4-way handshake pmkid",
  "list-tools": "list sort dedupe dedup duplicates unique uniq count occurrences natural sort ip sort compare diff two lists missing trim blank lines prefix suffix quote join split delimiter csv shuffle reverse case convert",
  "mtu-calculator": "mtu mss overhead ipsec gre vxlan tunnel fragmentation",
  "regex-builder": "regex regular expression pattern match",
  "grep-builder": "grep command search regex findstr select-string",
  "filter-builder": "filter bpf tcpdump wireshark capture display filter sniffer",
  "mac-vendor": "mac address vendor oui manufacturer ieee lookup",
  obfuscator: "obfuscate redact sanitize anonymize scrub config ip",
  "forti-builder": "fortinet fortigate fortios command cli builder",
  "forti-sniffer": "fortinet fortigate sniffer diagnose pcap convert",
  "ipsec-debug": "fortinet fortigate ipsec vpn ike debug tunnel phase1 phase2 proposal psk dpd nat-t diagnose",
  "debug-flow": "fortinet fortigate debug flow diagnose policy trace",
  "session-list": "fortinet fortigate session list diagnose sys session",
  "cisco-ios-builder": "cisco ios ios-xe iosxe xe catalyst cat9k c9k isr asr c8000 router switch command cli builder epc monitor capture packet-trace hsrp vrrp crypto",
  "cisco-ftd-builder": "cisco ftd firepower asa lina snort fmc fdm secure firewall threat defense packet-tracer capture trace failover command cli builder",
  "panos-builder": "palo alto paloalto pan pan-os panos pa ngfw firewall packet-diag dataplane capture ike ha advanced routing command cli builder",
  settings: "settings preferences options clients update",
};

/** Lower-case words of a query, empty when there is nothing to match. */
export function terms(query: string): string[] {
  return query.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

/** Words a tool is matched against: name, id and keywords (not the group, or "snmp" would list the whole Discovery and SNMP group). */
function words(t: ToolDef): string[] {
  return `${t.name} ${t.id} ${KEYWORDS[t.id] ?? ""}`.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

/**
 * True when every term starts one of the tool's words, so "dns" finds Dig
 * and "ip" does not match inside "script".
 */
export function matches(t: ToolDef, query: string[]): boolean {
  const w = words(t);
  return query.every((q) => w.some((x) => x.startsWith(q)));
}

/** Groups narrowed to matching tools; empty groups are dropped. */
export function filterGroups(groups: ToolGroup[], query: string): ToolGroup[] {
  const q = terms(query);
  if (!q.length) return groups;
  return groups
    .map((g) => ({ category: g.category, tools: g.tools.filter((t) => matches(t, q)) }))
    .filter((g) => g.tools.length > 0);
}
