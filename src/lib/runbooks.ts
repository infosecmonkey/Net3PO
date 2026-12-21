// Runbook templates and project checklists. Built-in templates ship with the
// app; user templates live in the `runbook_templates` store collection. A
// checklist is a copy of a template inside a project, so editing a template
// never changes checklists already in use.

import { invoke } from "@tauri-apps/api/core";
import { loadCollection, saveCollection } from "$lib/store";

export interface TemplateStep {
  text: string;
  hint: string;
  /** Tool id that verifies the step, or "" for a manual step. */
  tool: string;
  /** Field key whose value the tool opens with, or "". */
  send?: string;
}

/** A value asked for when a runbook starts. `{key}` in step text and hints is replaced by it. */
export interface Field {
  key: string;
  label: string;
}

export interface Template {
  id: string;
  name: string;
  description: string;
  fields?: Field[];
  steps: TemplateStep[];
  builtin?: boolean;
}

export interface Step {
  id: string;
  text: string;
  hint: string;
  tool: string;
  done: boolean;
  doneLabel: string;
  note: string;
  /** Value the tool opens with. */
  send: string;
}

export interface FieldValue {
  label: string;
  value: string;
}

export interface Checklist {
  id: string;
  name: string;
  template: string;
  addedLabel: string;
  fields: FieldValue[];
  steps: Step[];
}

export const MAX_FIELDS = 20;

/** A field key: lower case letters, digits and dashes. */
export function fieldKey(label: string): string {
  return label
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 32);
}

/** Replace `{key}` with its value; keys with no value become `<label>`. */
export function fill(text: string, fields: Field[], values: Record<string, string>): string {
  return text.replace(/\{([a-z0-9-]{1,32})\}/g, (m, k: string) => {
    const v = values[k]?.trim();
    if (v) return v;
    const f = fields.find((x) => x.key === k);
    return f ? `<${f.label.toLowerCase()}>` : m;
  });
}

export const MAX_STEPS = 100;

/** 32 lowercase hex characters, the id format the backend accepts. */
export function newId(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

const s = (text: string, tool = "", hint = "", send = ""): TemplateStep => ({ text, tool, hint, send });

export const BUILTIN: Template[] = [
  {
    id: "builtin-vpn-down",
    name: "Branch VPN down",
    description: "Site-to-site IPsec tunnel will not come up or passes no traffic.",
    builtin: true,
    fields: [
      { key: "peer", label: "Peer address or FQDN" },
      { key: "tunnel", label: "Phase 1 name" },
      { key: "wan", label: "WAN interface" },
    ],
    steps: [
      s("Resolve {peer} and confirm it is the address configured as remote-gw", "dig", "Only needed when the peer is an FQDN or uses dynamic DNS. Resolve it from both sides if you can.", "peer"),
      s("Trace to {peer} to see where the path stops", "traceroute", "No ICMP reply is not proof of a block; many WANs drop it. Look for the last responding hop.", "peer"),
      s("Check the tunnel state on the FortiGate", "forti-builder", "get vpn ipsec tunnel summary, then diagnose vpn ike gateway list name {tunnel}."),
      s("Run the IKE debug on both ends and analyze it", "ipsec-debug", "How to collect in the analyzer gives the commands. Filter on the address (diagnose vpn ike log filter rem-addr4 {peer}), not the name: on a dial-up hub the name filter hides the peer's instance. Paste both ends to see which side rejects the tunnel or which way packets are lost."),
      s("If packets are lost, sniff IKE on the WAN and convert to PCAP", "forti-sniffer", "diagnose sniffer packet {wan} 'host {peer} and (udp port 500 or udp port 4500)' 6 0 a on both ends. Packets leaving one side and never arriving point at the path (ISP, upstream firewall)."),
      s("If the analyzer shows a proposal, ID or selector difference, compare both configs", "config-diff", "show vpn ipsec phase1-interface {tunnel} and show vpn ipsec phase2-interface on both ends: proposals, DH groups, PFS, local ID / peer ID, and src-subnet / dst-subnet mirrored."),
      s("Confirm routes for the remote subnets point at {tunnel}", "forti-builder", "get router info routing-table all. Add a blackhole route for the remote subnets so traffic does not leak to the internet while the tunnel is down."),
      s("If IKE is up but traffic fails, trace a test flow from the branch LAN", "debug-flow", "A missing firewall policy does not show in the IKE debug. diagnose debug flow for one source and destination; check the policy match and the outgoing interface."),
      s("Check the clock on both ends when the tunnel uses certificates", "ntp-checker"),
    ],
  },
  {
    id: "builtin-voip-one-way",
    name: "VoIP one-way audio",
    description: "Calls connect but one side hears nothing.",
    builtin: true,
    steps: [
      s("Capture SIP and RTP during a failing test call", "forti-sniffer", "Capture on the interface toward the phones and toward the PBX or trunk. Save as PCAP."),
      s("Analyze the call: SDP addresses, RTP streams in each direction", "call-analyzer", "Look for a private address in the SDP c= line sent to the far end, or RTP flowing in only one direction."),
      s("Check the SIP ALG or session helper on the firewall", "forti-builder", "show system session-helper and the VoIP profile. Disable the ALG or the PBX NAT setting, not both."),
      s("Confirm the public address in SDP matches the firewall's egress NAT address", "", "The PBX or phone must advertise the NAT address, or the far end sends RTP to the wrong place."),
      s("Check firewall sessions for the RTP ports in both directions", "session-list", "Parse diagnose sys session list output filtered on the phone's address."),
      s("Send SIP OPTIONS to the PBX or trunk to confirm signaling", "sip-tester"),
      s("Trace the path both ways and look for asymmetric routing", "traceroute"),
      s("Check the path MTU if audio fails only on some calls", "mtu-calculator"),
    ],
  },
  {
    id: "builtin-email-spam",
    name: "Email landing in spam",
    description: "Mail from your domain is delivered to recipients' junk folders.",
    builtin: true,
    steps: [
      s("Audit SPF, DKIM and DMARC for the sending domain", "dns-analyzer", "Add the DKIM selector from the message's DKIM-Signature header (s=)."),
      s("Read the headers of a message that went to spam", "email-analyzer", "Check Authentication-Results, the spam score headers and which hop added them."),
      s("Check DMARC alignment: the From domain matches the SPF or DKIM domain", "email-analyzer"),
      s("Check the sending IP against blocklists", "email-analyzer"),
      s("Confirm the sending IP has a PTR record that resolves back to it", "dig", "Query PTR for the IP, then A for the name it returns."),
      s("Confirm who owns the sending IP", "whois", "A third-party sender (marketing, ticketing) must be in SPF or sign with DKIM for your domain."),
      s("Check the mail server's certificate on SMTP", "tls-inspector", "Port 25 or 587 with STARTTLS."),
    ],
  },
  {
    id: "builtin-dns",
    name: "Names do not resolve",
    description: "Clients cannot resolve some or all names.",
    builtin: true,
    steps: [
      s("Query the client's configured resolver directly for the failing name", "dig", "Compare with a public resolver. NXDOMAIN, SERVFAIL and timeout point to different causes."),
      s("Check the client got the expected DNS servers from DHCP", "dhcp-monitor"),
      s("Check TCP 53 to the resolver is open (UDP needs a query test)", "port-scanner"),
      s("Audit the zone: NS consistency, SOA serials and DNSSEC", "dns-analyzer", "A SERVFAIL on one name often means a broken DNSSEC chain or a lame delegation."),
      s("Compare resolver response times", "dns-benchmark"),
      s("Check firewall DNS filter or proxy logs for blocks", "syslog-server"),
    ],
  },
  {
    id: "builtin-dhcp",
    name: "No DHCP address or rogue DHCP",
    description: "Clients get no address, or an address from the wrong server.",
    builtin: true,
    steps: [
      s("Watch the segment for DHCP offers", "dhcp-monitor", "More than one server answering means a rogue or a misconfigured relay."),
      s("Identify the vendor of each offering server's MAC", "mac-vendor"),
      s("Find the switch port of the rogue server's MAC", "port-mapper"),
      s("Confirm the client port's switch and VLAN", "lldp"),
      s("Check the DHCP relay (helper address) on the gateway for this VLAN", "forti-builder"),
      s("Check the scope on the server is not exhausted", "", "Count active leases against the pool size, and check lease time."),
    ],
  },
  {
    id: "builtin-web-slow",
    name: "Website slow or not loading",
    description: "A site or app is slow, times out or shows an error.",
    builtin: true,
    steps: [
      s("Resolve the name and confirm the address", "dig"),
      s("Run an HTTP check: status, redirects and timing", "http-troubleshooter", "Timing shows whether DNS, connect, TLS or the server is slow."),
      s("Check the TLS certificate: chain, expiry and name", "tls-inspector"),
      s("Check ports 80 and 443 are reachable", "port-scanner"),
      s("Trace the path and look for loss or latency", "traceroute"),
      s("Check for an MTU problem if small pages load and large ones hang", "mtu-calculator"),
      s("Trace the flow through the firewall", "debug-flow", "Check the policy, NAT and any web filter or SSL inspection profile."),
    ],
  },
  {
    id: "builtin-snmp",
    name: "SNMP monitoring not working",
    description: "The NMS shows a device as down or with no data.",
    builtin: true,
    steps: [
      s("Walk the system group from this machine", "snmp-walk", "A timeout usually means a wrong community, v3 credentials, or an ACL on the device."),
      s("Check the device's SNMP trusted hosts and the NMS address", "forti-builder", "On FortiGate, config system snmp community, hosts. SNMP must also be allowed on the interface."),
      s("Sweep the subnet to see which devices answer", "snmp-sweep"),
      s("Confirm traps reach the receiver", "trap-receiver"),
      s("Load the vendor MIB and check the OIDs the NMS polls", "mib-browser"),
    ],
  },
];

/** User templates from the store. */
export async function loadTemplates(): Promise<Template[]> {
  const r = await loadCollection<Template>("runbook_templates");
  return r.items.filter((t) => t && typeof t.name === "string" && Array.isArray(t.steps));
}

export const saveTemplates = (list: Template[]) =>
  saveCollection(
    "runbook_templates",
    list.map(({ builtin: _b, ...t }) => t),
  );

/** A project checklist copied from a template, with field values filled in. */
export function fromTemplate(t: Template, addedLabel: string, values: Record<string, string> = {}, name = t.name): Checklist {
  const fields = t.fields ?? [];
  return {
    id: newId(),
    name,
    template: t.name,
    addedLabel,
    fields: fields.map((f) => ({ label: f.label, value: (values[f.key] ?? "").trim() })).filter((f) => f.value),
    steps: t.steps.slice(0, MAX_STEPS).map((st) => ({
      id: newId(),
      text: fill(st.text, fields, values),
      hint: fill(st.hint, fields, values),
      tool: st.tool,
      done: false,
      doneLabel: "",
      note: "",
      send: st.send ? (values[st.send] ?? "").trim() : "",
    })),
  };
}

/** A template from a checklist (steps only, no ticks, notes or values). */
export function toTemplate(c: Checklist): Template {
  return {
    id: newId(),
    name: c.name,
    description: "",
    steps: c.steps.map((st) => ({ text: st.text, hint: st.hint, tool: st.tool })),
  };
}

export const saveChecklist = (projectId: string, checklist: Checklist) =>
  invoke<Checklist>("project_checklist_save", { id: projectId, checklist });

export const deleteChecklist = (projectId: string, checklistId: string) =>
  invoke<void>("project_checklist_delete", { id: projectId, checklistId });
