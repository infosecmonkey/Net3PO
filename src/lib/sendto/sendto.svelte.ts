// Send To: hand a selected value from one tool to another. A tool that
// accepts values is listed in TARGETS and calls `receive` while its panel
// initializes (after it restores saved results), so the sent value wins.
// Nothing runs on its own: the receiving tool fills its input and the user
// starts it.

import { openTool } from "$lib/nav.svelte";
import type { Value, ValueKind } from "./classify";

export interface Target {
  /** Tool id from the registry. */
  tool: string;
  label: string;
  /** Kinds this tool takes, in order of preference. */
  accepts: ValueKind[];
}

const HOST: ValueKind[] = ["ipv4", "ipv6", "domain"];

export const TARGETS: Target[] = [
  { tool: "dig", label: "Dig", accepts: ["domain", "ipv4", "ipv6"] },
  { tool: "dns-analyzer", label: "DNS Analyzer", accepts: ["domain"] },
  { tool: "whois", label: "WHOIS / RDAP", accepts: ["asn", "cidr4", "cidr6", "ipv4", "ipv6", "domain"] },
  { tool: "traceroute", label: "Visual Traceroute", accepts: ["ipv4", "domain"] },
  { tool: "port-scanner", label: "Port Scanner", accepts: ["cidr4", ...HOST] },
  { tool: "ping-sweep", label: "Ping Sweep", accepts: ["cidr4", "ipv4", "ipv6"] },
  { tool: "snmp-walk", label: "SNMP Walk", accepts: HOST },
  { tool: "conn-monitor", label: "Connectivity Monitor", accepts: HOST },
  { tool: "iperf", label: "Throughput Tester (iperf3)", accepts: HOST },
  { tool: "tls-inspector", label: "TLS Inspector", accepts: HOST },
  { tool: "cert-watch", label: "Certificate Expiry Watch (add)", accepts: ["domain", "ipv4", "ipv6"] },
  { tool: "http-troubleshooter", label: "HTTP Troubleshooter", accepts: ["url", "domain", "ipv4", "ipv6"] },
  { tool: "subnet-calculator", label: "Subnet Calculator", accepts: ["cidr4", "cidr6", "ipv4", "ipv6"] },
  { tool: "cidr-planner", label: "Cloud CIDR Planner", accepts: ["cidr4"] },
  { tool: "mac-vendor", label: "MAC Vendor Lookup", accepts: ["mac"] },
  { tool: "wake-on-lan", label: "Wake-on-LAN", accepts: ["mac"] },
  { tool: "timestamp-converter", label: "Timestamp Converter", accepts: ["epoch"] },
  { tool: "obfuscator", label: "Obfuscator", accepts: ["text"] },
  { tool: "ioc-extractor", label: "IOC Extractor", accepts: ["text"] },
  { tool: "ua-parser", label: "User-Agent Parser", accepts: ["text"] },
  { tool: "encoder-workbench", label: "Encoder Workbench", accepts: ["text"] },
  { tool: "hash-calculator", label: "Hash Calculator", accepts: ["hash", "text"] },
  { tool: "event-ids", label: "Event ID Lookup", accepts: ["text"] },
  { tool: "ipsec-debug", label: "IPsec Debug Analyzer", accepts: ["text"] },
  { tool: "list-tools", label: "List Tools", accepts: ["text"] },
  { tool: "regex-builder", label: "Regex Builder (as sample text)", accepts: ["text"] },
  { tool: "permissions", label: "Permissions Calculator", accepts: ["text"] },
  { tool: "cron-builder", label: "Cron and Timer Builder", accepts: ["text"] },
];

/** The value a target would get from a selection, or null if it takes none of them. */
export function valueFor(target: Target, values: Value[]): Value | null {
  for (const k of target.accepts) {
    const v = values.find((x) => x.kind === k);
    if (v) return v;
  }
  return null;
}

/** Targets that take something in `values`, without the tool the user is in. */
export function targetsFor(values: Value[], current: string): { target: Target; value: Value }[] {
  const out: { target: Target; value: Value }[] = [];
  for (const t of TARGETS) {
    if (t.tool === current) continue;
    const v = valueFor(t, values);
    if (v) out.push({ target: t, value: v });
  }
  return out;
}

let pending: { tool: string; value: Value } | null = null;

/** Open `tool` with `value` waiting for it. */
export function sendTo(tool: string, value: Value) {
  pending = { tool, value };
  openTool(tool);
}

/**
 * Call while a panel initializes. If a value was sent to `tool`, `apply` gets
 * it once. Call it after registering saved results so the sent value is not
 * overwritten by them.
 */
export function receive(tool: string, apply: (v: Value) => void) {
  if (pending?.tool !== tool) return;
  const v = pending.value;
  pending = null;
  apply(v);
}
