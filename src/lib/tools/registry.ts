// Catalog of tools shown in the sidebar, grouped by category. Tools are enabled
// as they are built; the rest appear disabled so the sidebar reflects the full
// roadmap. The component is lazy-loaded by the shell when a tool is selected.

import type { Component } from "svelte";
import type { IconName } from "$lib/components/icons/icons";
import { clientAvailable } from "$lib/settings.svelte";

export interface ToolDef {
  id: string;
  name: string;
  category: string;
  enabled: boolean;
  /** Sidebar icon. */
  icon: IconName;
  /** Loader for the tool's Svelte panel. Only required when enabled. */
  load?: () => Promise<{ default: Component }>;
  /** Left out of the sidebar while this returns true (read reactively). */
  hidden?: () => boolean;
}

export interface ToolGroup {
  category: string;
  tools: ToolDef[];
}

const TOOLS: ToolDef[] = [
  // Phase 1, offline tools
  {
    id: "subnet-calculator",
    icon: "network",
    name: "Subnet Calculator",
    category: "Utilities",
    enabled: true,
    load: () => import("./SubnetCalculator/SubnetCalculator.svelte"),
  },
  {
    id: "wifi-analyzer",
    icon: "scan-line",
    name: "Wi-Fi Analyzer",
    category: "Wireless",
    enabled: true,
    load: () => import("./Wireless/WifiAnalyzer.svelte"),
  },
  {
    id: "config-templates",
    icon: "file-code",
    name: "Config Templates",
    category: "Automation",
    enabled: true,
    load: () => import("./Automation/ConfigTemplates.svelte"),
  },
  {
    id: "cert-watch",
    icon: "shield-alert",
    name: "Certificate Expiry Watch",
    category: "Systems",
    enabled: true,
    load: () => import("./Systems/CertWatch.svelte"),
  },
  {
    id: "permissions",
    icon: "folder-lock",
    name: "Permissions Calculator",
    category: "Systems",
    enabled: true,
    load: () => import("./Systems/Permissions.svelte"),
  },
  {
    id: "cron-builder",
    icon: "calendar-clock",
    name: "Cron and Timer Builder",
    category: "Systems",
    enabled: true,
    load: () => import("./Systems/CronBuilder.svelte"),
  },
  {
    id: "cidr-planner",
    icon: "cloud",
    name: "Cloud CIDR Planner",
    category: "Cloud",
    enabled: true,
    load: () => import("./Cloud/CidrPlanner.svelte"),
  },
  {
    id: "wifi-survey",
    icon: "map",
    name: "Wi-Fi Site Survey",
    category: "Wireless",
    enabled: true,
    load: () => import("./Wireless/WifiSurvey.svelte"),
  },
  {
    id: "wifi-channels",
    icon: "wifi",
    name: "Wi-Fi Channel Planner",
    category: "Wireless",
    enabled: true,
    load: () => import("./Wireless/ChannelPlanner.svelte"),
  },
  {
    id: "rf-link-budget",
    icon: "radio-tower",
    name: "RF Link Budget",
    category: "Wireless",
    enabled: true,
    load: () => import("./Wireless/LinkBudget.svelte"),
  },
  {
    id: "wifi-rates",
    icon: "signal",
    name: "802.11 Rate Calculator",
    category: "Wireless",
    enabled: true,
    load: () => import("./Wireless/RateCalculator.svelte"),
  },
  {
    id: "wifi-codes",
    icon: "message-square-warning",
    name: "802.11 Code Lookup",
    category: "Wireless",
    enabled: true,
    load: () => import("./Wireless/CodeLookup.svelte"),
  },
  {
    id: "list-tools",
    icon: "arrow-down-a-z",
    name: "List Tools",
    category: "Text",
    enabled: true,
    load: () => import("./Text/ListTools.svelte"),
  },
  {
    id: "mtu-calculator",
    icon: "ruler",
    name: "MTU Calculator",
    category: "Utilities",
    enabled: true,
    load: () => import("./MtuCalculator/MtuCalculator.svelte"),
  },
  {
    id: "lorem-ipsum",
    icon: "pilcrow",
    name: "Lorem Ipsum",
    category: "Text",
    enabled: true,
    load: () => import("./Text/LoremIpsum.svelte"),
  },
  {
    id: "hash-calculator",
    icon: "hash",
    name: "Hash Calculator",
    category: "Utilities",
    enabled: true,
    load: () => import("./HashCalculator/HashCalculator.svelte"),
  },
  {
    id: "timestamp-converter",
    icon: "clock",
    name: "Timestamp Converter",
    category: "Utilities",
    enabled: true,
    load: () => import("./TimestampConverter/TimestampConverter.svelte"),
  },
  {
    id: "regex-builder",
    icon: "regex",
    name: "Regex Builder",
    category: "Utilities",
    enabled: true,
    load: () => import("./RegexBuilder/RegexBuilder.svelte"),
  },
  {
    id: "grep-builder",
    icon: "text-search",
    name: "Grep Builder",
    category: "Utilities",
    enabled: true,
    load: () => import("./GrepBuilder/GrepBuilder.svelte"),
  },
  {
    id: "filter-builder",
    icon: "filter",
    name: "Packet Filter Builder",
    category: "Utilities",
    enabled: true,
    load: () => import("./FilterBuilder/FilterBuilder.svelte"),
  },
  {
    id: "mac-vendor",
    icon: "fingerprint",
    name: "MAC Vendor Lookup",
    category: "Utilities",
    enabled: true,
    load: () => import("./MacVendor/MacVendor.svelte"),
  },
  {
    id: "config-diff",
    icon: "git-compare",
    name: "Config Diff",
    category: "Analysis",
    enabled: true,
    load: () => import("./ConfigDiff/ConfigDiff.svelte"),
  },
  {
    id: "format-validator",
    icon: "file-check",
    name: "Format Validator",
    category: "Analysis",
    enabled: true,
    load: () => import("./FormatValidator/FormatValidator.svelte"),
  },
  {
    id: "event-ids",
    icon: "list-tree",
    name: "Event ID Lookup",
    category: "Systems",
    enabled: true,
    load: () => import("./Systems/EventIds.svelte"),
  },
  {
    id: "event-log",
    icon: "logs",
    name: "Windows Event Log",
    category: "Analysis",
    enabled: true,
    load: () => import("./EventLog/EventLog.svelte"),
  },
  {
    id: "pcap-inspector",
    icon: "file-search",
    name: "PCAP Inspector",
    category: "Analysis",
    enabled: true,
    load: () => import("./PcapInspector/PcapInspector.svelte"),
  },

  // Phase 2, network tools
  {
    id: "dig",
    icon: "globe",
    name: "Dig",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./Dig/Dig.svelte"),
  },
  {
    id: "whois",
    icon: "file-search",
    name: "WHOIS / RDAP",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./Whois/Whois.svelte"),
  },
  {
    id: "dns-benchmark",
    icon: "timer",
    name: "DNS Benchmark",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./DnsBenchmark/DnsBenchmark.svelte"),
  },
  {
    id: "ntp-checker",
    icon: "clock",
    name: "NTP Checker",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./NtpChecker/NtpChecker.svelte"),
  },
  {
    id: "dns-analyzer",
    icon: "shield-check",
    name: "DNS Analyzer",
    category: "Analysis",
    enabled: true,
    load: () => import("./DnsAnalyzer/DnsAnalyzer.svelte"),
  },
  {
    id: "obfuscator",
    icon: "eye-off",
    name: "Obfuscator",
    category: "Utilities",
    enabled: true,
    load: () => import("./Obfuscator/Obfuscator.svelte"),
  },
  {
    id: "ioc-extractor",
    icon: "scan-search",
    name: "IOC Extractor",
    category: "Analysis",
    enabled: true,
    load: () => import("./IocExtractor/IocExtractor.svelte"),
  },
  {
    id: "ua-parser",
    icon: "monitor-smartphone",
    name: "User-Agent Parser",
    category: "Analysis",
    enabled: true,
    load: () => import("./UaParser/UaParser.svelte"),
  },
  {
    id: "tls-inspector",
    icon: "lock",
    name: "TLS Inspector",
    category: "Analysis",
    enabled: true,
    load: () => import("./TlsInspector/TlsInspector.svelte"),
  },
  {
    id: "ldaps-tester",
    icon: "user-check",
    name: "LDAPS Tester",
    category: "Analysis",
    enabled: true,
    load: () => import("./LdapsTester/LdapsTester.svelte"),
  },
  {
    id: "cert-converter",
    icon: "file-badge",
    name: "Certificate Converter",
    category: "Analysis",
    enabled: true,
    load: () => import("./CertConverter/CertConverter.svelte"),
  },
  {
    id: "jwt-saml",
    icon: "key-round",
    name: "JWT / SAML Inspector",
    category: "Analysis",
    enabled: true,
    load: () => import("./JwtSaml/JwtSaml.svelte"),
  },
  {
    id: "http-troubleshooter",
    icon: "send",
    name: "HTTP Troubleshooter",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./HttpTroubleshooter/HttpTroubleshooter.svelte"),
  },
  {
    id: "traffic-generator",
    icon: "zap",
    name: "Traffic Generator",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./TrafficGen/TrafficGen.svelte"),
  },
  {
    id: "conn-monitor",
    icon: "activity",
    name: "Connectivity Monitor",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./ConnMonitor/ConnMonitor.svelte"),
  },
  {
    id: "socket-tools",
    icon: "plug",
    name: "Socket Tools",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./SocketTools/SocketTools.svelte"),
  },
  {
    id: "email-analyzer",
    icon: "mail-search",
    name: "Email Header Analyzer",
    category: "Analysis",
    enabled: true,
    load: () => import("./EmailAnalyzer/EmailAnalyzer.svelte"),
  },
  {
    id: "ping-sweep",
    icon: "radio",
    name: "Ping Sweep",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./PingSweep/PingSweep.svelte"),
  },
  {
    id: "port-scanner",
    icon: "radar",
    name: "Port Scanner",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./PortScanner/PortScanner.svelte"),
  },
  {
    id: "syslog-server",
    icon: "scroll-text",
    name: "Syslog Server",
    category: "Servers",
    enabled: true,
    load: () => import("./SyslogServer/SyslogServer.svelte"),
  },
  {
    id: "tftp-server",
    icon: "server",
    name: "TFTP Server",
    category: "Servers",
    enabled: true,
    load: () => import("./TftpServer/TftpServer.svelte"),
  },
  {
    id: "sftp-server",
    icon: "folder-lock",
    name: "SFTP Server",
    category: "Servers",
    enabled: true,
    load: () => import("./SftpServer/SftpServer.svelte"),
  },
  {
    id: "ftp-server",
    icon: "folder-up",
    name: "FTP Server",
    category: "Servers",
    enabled: true,
    load: () => import("./FtpServer/FtpServer.svelte"),
  },
  {
    id: "http-server",
    icon: "cloud-download",
    name: "HTTP Server",
    category: "Servers",
    enabled: true,
    load: () => import("./HttpServer/HttpServer.svelte"),
  },
  {
    id: "call-analyzer",
    icon: "phone-call",
    name: "Call Analyzer",
    category: "Voice",
    enabled: true,
    load: () => import("./CallAnalyzer/CallAnalyzer.svelte"),
  },
  {
    id: "sip-tester",
    icon: "phone",
    name: "SIP Tester",
    category: "Voice",
    enabled: true,
    load: () => import("./SipTester/SipTester.svelte"),
  },
  {
    id: "wake-on-lan",
    icon: "power",
    name: "Wake-on-LAN",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./WakeOnLan/WakeOnLan.svelte"),
  },
  {
    id: "iperf",
    icon: "gauge",
    name: "Throughput Tester",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./Iperf/Iperf.svelte"),
  },
  {
    id: "speed-test",
    icon: "gauge",
    name: "Speed Test",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./SpeedTest/SpeedTest.svelte"),
  },
  {
    id: "health-report",
    icon: "stethoscope",
    name: "Client Health Report",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./HealthReport/HealthReport.svelte"),
  },
  {
    id: "net-snapshot",
    icon: "camera",
    name: "Network Snapshot",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./NetSnapshot/NetSnapshot.svelte"),
  },

  // Phase 3, SNMP
  {
    id: "lldp",
    icon: "cable",
    name: "LLDP / CDP Neighbors",
    category: "Discovery and SNMP",
    enabled: true,
    load: () => import("./Lldp/Lldp.svelte"),
  },
  {
    id: "snmp-walk",
    icon: "list-tree",
    name: "SNMP Walk",
    category: "Discovery and SNMP",
    enabled: true,
    load: () => import("./SnmpWalk/SnmpWalk.svelte"),
  },
  {
    id: "mib-browser",
    icon: "book-open",
    name: "MIB Browser",
    category: "Discovery and SNMP",
    enabled: true,
    load: () => import("./MibBrowser/MibBrowser.svelte"),
  },
  {
    id: "snmp-sweep",
    icon: "scan-search",
    name: "SNMP Sweep",
    category: "Discovery and SNMP",
    enabled: true,
    load: () => import("./SnmpSweep/SnmpSweep.svelte"),
  },
  {
    id: "trap-receiver",
    icon: "bell-ring",
    name: "SNMP Trap Receiver",
    category: "Discovery and SNMP",
    enabled: true,
    load: () => import("./TrapReceiver/TrapReceiver.svelte"),
  },
  {
    id: "port-mapper",
    icon: "ethernet-port",
    name: "Switch Port Mapper",
    category: "Discovery and SNMP",
    enabled: true,
    load: () => import("./PortMapper/PortMapper.svelte"),
  },

  // Phase 4, advanced
  {
    id: "dhcp-monitor",
    icon: "shield-alert",
    name: "DHCP Monitor",
    category: "Discovery and SNMP",
    enabled: true,
    load: () => import("./DhcpMonitor/DhcpMonitor.svelte"),
  },
  {
    id: "service-browser",
    icon: "radar",
    name: "mDNS / UPnP Browser",
    category: "Discovery and SNMP",
    enabled: true,
    load: () => import("./ServiceBrowser/ServiceBrowser.svelte"),
  },
  {
    id: "traceroute",
    icon: "route",
    name: "Visual Traceroute",
    category: "Troubleshooting",
    enabled: true,
    load: () => import("./Traceroute/Traceroute.svelte"),
  },

  // Fortinet
  {
    id: "forti-builder",
    icon: "square-terminal",
    name: "Fortinet Command Builder",
    category: "Fortinet",
    enabled: true,
    load: () => import("./FortinetBuilder/FortinetBuilder.svelte"),
  },
  {
    id: "forti-sniffer",
    icon: "file-down",
    name: "FortiGate Sniffer to PCAP",
    category: "Fortinet",
    enabled: true,
    load: () => import("./FgtSniffer/FgtSniffer.svelte"),
  },
  {
    id: "session-list",
    icon: "list-tree",
    name: "Session List Parser",
    category: "Fortinet",
    enabled: true,
    load: () => import("./SessionList/SessionList.svelte"),
  },
  {
    id: "ipsec-debug",
    icon: "lock",
    name: "IPsec Debug Analyzer",
    category: "Fortinet",
    enabled: true,
    load: () => import("./IpsecDebug/IpsecDebug.svelte"),
  },
  {
    id: "debug-flow",
    icon: "workflow",
    name: "Debug Flow Parser",
    category: "Fortinet",
    enabled: true,
    load: () => import("./DebugFlow/DebugFlow.svelte"),
  },

  // Cisco
  {
    id: "cisco-ios-builder",
    icon: "router",
    name: "Cisco IOS Command Builder",
    category: "Cisco",
    enabled: true,
    load: () => import("./VendorBuilder/CiscoIosBuilder.svelte"),
  },
  {
    id: "cisco-ftd-builder",
    icon: "brick-wall",
    name: "Cisco FTD Command Builder",
    category: "Cisco",
    enabled: true,
    load: () => import("./VendorBuilder/CiscoFtdBuilder.svelte"),
  },

  // Palo Alto Networks
  {
    id: "panos-builder",
    icon: "shield",
    name: "PAN-OS Command Builder",
    category: "Palo Alto Networks",
    enabled: true,
    load: () => import("./VendorBuilder/PanosBuilder.svelte"),
  },

  // Decoders
  {
    id: "script-decoder",
    icon: "file-code",
    name: "Script Decoder",
    category: "Analysis",
    enabled: true,
    load: () => import("./ScriptDecoder/ScriptDecoder.svelte"),
  },
  {
    id: "encoder-workbench",
    icon: "binary",
    name: "Encoder Workbench",
    category: "Analysis",
    enabled: true,
    load: () => import("./EncoderWorkbench/EncoderWorkbench.svelte"),
  },

  // Remote access
  {
    id: "ssh",
    icon: "terminal",
    name: "SSH",
    category: "Remote",
    enabled: true,
    load: () => import("./Ssh/Ssh.svelte"),
  },
  {
    id: "serial-console",
    icon: "usb",
    name: "Serial Console",
    category: "Remote",
    enabled: true,
    load: () => import("./SerialConsole/SerialConsole.svelte"),
  },
  {
    id: "sftp",
    icon: "folder-sync",
    name: "SFTP",
    category: "Remote",
    enabled: true,
    load: () => import("./Sftp/Sftp.svelte"),
  },
  {
    id: "rdp",
    icon: "monitor",
    name: "RDP",
    category: "Remote",
    enabled: true,
    load: () => import("./RemoteDesktop/Rdp.svelte"),
    hidden: () => !clientAvailable("rdp"),
  },
  {
    id: "vnc",
    icon: "screen-share",
    name: "VNC",
    category: "Remote",
    enabled: true,
    load: () => import("./RemoteDesktop/Vnc.svelte"),
    hidden: () => !clientAvailable("vnc"),
  },

  // Workspace
  {
    id: "projects",
    icon: "folder-open",
    name: "Projects",
    category: "Workspace",
    enabled: true,
    load: () => import("./Projects/Projects.svelte"),
  },
  {
    id: "runbooks",
    icon: "list-checks",
    name: "Runbooks",
    category: "Workspace",
    enabled: true,
    load: () => import("./Runbooks/Runbooks.svelte"),
  },
  {
    // Opened from the gear button at the top of the sidebar.
    id: "settings",
    icon: "settings",
    name: "Settings",
    category: "Workspace",
    enabled: true,
    load: () => import("./Settings/Settings.svelte"),
    hidden: () => true,
  },
];

/**
 * Sidebar order: groups by job, top to bottom, and tools within each group.
 * Each tool's `category` must match the group it is listed under here; a
 * tool missing from this list still shows, at the end of its group.
 */
const LAYOUT: { category: string; tools: string[] }[] = [
  { category: "Workspace", tools: ["projects", "runbooks"] },
  { category: "Analysis", tools: ["dns-analyzer", "email-analyzer", "tls-inspector", "ldaps-tester", "cert-converter", "jwt-saml", "event-log", "pcap-inspector", "ioc-extractor", "ua-parser", "config-diff", "format-validator", "script-decoder", "encoder-workbench"] },
  { category: "Troubleshooting", tools: ["dig", "whois", "dns-benchmark", "ntp-checker", "ping-sweep", "port-scanner", "traceroute", "http-troubleshooter", "traffic-generator", "socket-tools", "conn-monitor", "speed-test", "iperf", "health-report", "net-snapshot", "wake-on-lan"] },
  { category: "Discovery and SNMP", tools: ["lldp", "snmp-walk", "mib-browser", "snmp-sweep", "trap-receiver", "port-mapper", "dhcp-monitor", "service-browser"] },
  { category: "Servers", tools: ["syslog-server", "tftp-server", "sftp-server", "ftp-server", "http-server"] },
  { category: "Voice", tools: ["call-analyzer", "sip-tester"] },
  { category: "Wireless", tools: ["wifi-analyzer", "wifi-survey", "wifi-channels", "rf-link-budget", "wifi-rates", "wifi-codes"] },
  { category: "Cloud", tools: ["cidr-planner"] },
  { category: "Automation", tools: ["config-templates"] },
  { category: "Systems", tools: ["cron-builder", "permissions", "cert-watch", "event-ids"] },
  { category: "Remote", tools: ["ssh", "serial-console", "sftp", "rdp", "vnc"] },
  { category: "Text", tools: ["list-tools", "lorem-ipsum"] },
  { category: "Utilities", tools: ["subnet-calculator", "timestamp-converter", "hash-calculator", "mtu-calculator", "regex-builder", "grep-builder", "filter-builder", "mac-vendor", "obfuscator"] },
  { category: "Fortinet", tools: ["forti-builder", "forti-sniffer", "debug-flow", "ipsec-debug", "session-list"] },
  { category: "Cisco", tools: ["cisco-ios-builder", "cisco-ftd-builder"] },
  { category: "Palo Alto Networks", tools: ["panos-builder"] },
];

/** Tools grouped for the sidebar, in LAYOUT order. */
export function toolGroups(): ToolGroup[] {
  const groups: ToolGroup[] = LAYOUT.map((g) => ({ category: g.category, tools: [] }));
  const rank = (t: ToolDef) => {
    const g = LAYOUT.find((l) => l.category === t.category);
    const i = g ? g.tools.indexOf(t.id) : -1;
    return i < 0 ? Number.MAX_SAFE_INTEGER : i;
  };
  for (const tool of TOOLS) {
    if (tool.hidden?.()) continue;
    let group = groups.find((g) => g.category === tool.category);
    if (!group) {
      group = { category: tool.category, tools: [] };
      groups.push(group);
    }
    group.tools.push(tool);
  }
  for (const g of groups) g.tools.sort((a, b) => rank(a) - rank(b));
  return groups.filter((g) => g.tools.length > 0);
}

export function findTool(id: string): ToolDef | undefined {
  return TOOLS.find((t) => t.id === id);
}

/** First enabled tool, used as the default selection. */
/** The tool shown at launch: Projects, where work usually starts. */
export function defaultToolId(): string {
  const projects = TOOLS.find((t) => t.id === "projects" && t.enabled);
  return projects?.id ?? TOOLS.find((t) => t.enabled)?.id ?? TOOLS[0].id;
}
