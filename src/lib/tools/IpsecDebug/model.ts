// Types for the IPsec Debug Analyzer (mirror `tools::ipsec_debug` in Rust)
// and the report built from them.
import { generatedNow } from "$lib/report/export";
import type { Report, ReportSeverity, Section } from "$lib/report/types";

export type Severity = "error" | "warning" | "info";
export type Origin = "ours" | "peer" | "chosen" | "unknown";
export type Outcome = "up" | "phase1Only" | "failed" | "unknown";

export interface Finding {
  rule: string;
  severity: Severity;
  title: string;
  detail: string;
  fix: string;
  cli: string | null;
  tunnel: string | null;
  side: "a" | "b" | null;
  lines: number[];
  count: number;
}
export interface Proposal { line: number; origin: Origin; phase: number; attrs: [string, string][] }
export interface Event { line: number; text: string; kind: "" | "packet" | "error" | "warning" | "up" | "info" }
export interface Tunnel {
  name: string;
  ikeVersion: number | null;
  mode: string | null;
  role: string | null;
  local: string | null;
  remote: string | null;
  nat: string | null;
  peerId: string | null;
  phase2: string[];
  pfs: string | null;
  instances: string[];
  peerDeletes: number;
  phase1Up: boolean;
  phase2Up: boolean;
  outcome: Outcome;
  sent: number;
  received: number;
  proposals: Proposal[];
  selectors: Event[];
  events: Event[];
  eventsTruncated: boolean;
}
export interface DiffRow { tunnel: string; phase: number; category: string; left: string[]; right: string[]; matches: boolean }
export interface SideResult {
  tunnels: Tunnel[];
  findings: Finding[];
  diff: DiffRow[];
  totalLines: number;
  ikeLines: number;
  otherLines: number;
  sslVpn: boolean;
  truncated: boolean;
  filter: { name: string | null; remAddr: string | null; locAddr: string | null };
  keyLines: number;
  headline: string;
}
export interface Analysis {
  a: SideResult;
  b: SideResult | null;
  cross: Finding[];
  diff: DiffRow[];
  pairs: [string, string][];
  sharedExchanges: number;
  headline: string;
}

export const OUTCOME_LABEL: Record<Outcome, string> = {
  up: "Up",
  phase1Only: "Phase 1 only",
  failed: "Failed",
  unknown: "No outcome",
};

const SEV: Record<Severity, ReportSeverity> = { error: "fail", warning: "warn", info: "info" };

/** Debug collection commands for a peer address. */
export function collectCommands(peer: string): string {
  const ip = peer.trim() || "<peer-ip>";
  return [
    "diagnose debug reset",
    "diagnose vpn ike log filter clear",
    `diagnose vpn ike log filter rem-addr4 ${ip}`,
    "diagnose debug console timestamp enable",
    "diagnose debug application ike -1",
    "diagnose debug enable",
    "# bring the tunnel up, or wait for the peer to try, then:",
    "diagnose debug disable",
    "diagnose debug reset",
  ].join("\n");
}

/** Remove IKE and ESP session keys and payload dumps before a debug leaves the app. */
export function stripKeys(text: string): string {
  const start = /^\s*(?:\S+ # |\d{4}-\d{2}-\d{2} |ike )/;
  const key = /\b(SK_[a-z]{2}|key|auth) (\d+):[0-9A-Fa-f]+/g;
  const dump = /(\bike \S+ (?:out|in|enc|dec) )[0-9A-Fa-f]+/;
  let secret = false;
  return text
    .split("\n")
    .map((line) => {
      let out = line;
      if (secret && line.trim() && !start.test(line)) {
        // Continuation of a console-wrapped key or dump line.
        out = out.replace(/^[0-9A-Fa-f]+/, "<removed>");
      } else {
        secret = false;
      }
      out = out.replace(key, "$1 $2:<removed>").replace(dump, "$1<removed>");
      if (out !== line) secret = true;
      return out;
    })
    .join("\n");
}

export function tunnelFacts(t: Tunnel): string {
  const bits = [
    t.ikeVersion ? `IKEv${t.ikeVersion}` : "",
    t.mode ? `${t.mode} mode` : "",
    t.role ?? "",
    t.local && t.remote ? `${t.local} > ${t.remote}` : "",
    t.nat ?? "",
    t.peerId ? `peer ID ${t.peerId}` : "",
    t.phase2.length ? `phase 2 ${t.phase2.join(", ")}` : "",
    t.pfs ? `PFS ${t.pfs}` : "",
    t.instances.length ? `instance ${t.instances.join(", ")}` : "",
    `${t.sent} sent, ${t.received} received`,
  ];
  return bits.filter(Boolean).join(" · ");
}

function findingRows(fs: Finding[], sideName: (s: "a" | "b" | null) => string) {
  return fs.map((f) => ({
    severity: SEV[f.severity],
    category: [sideName(f.side), f.tunnel].filter(Boolean).join(" · "),
    title: f.title,
    detail: `${f.detail} Fix: ${f.fix}${f.lines.length ? ` (lines ${f.lines.slice(0, 8).join(", ")})` : ""}`,
  }));
}

function diffTable(rows: DiffRow[], left: string, right: string) {
  return {
    type: "table" as const,
    headers: ["Tunnel", "Phase", "Setting", left, right, "Match"],
    rows: rows.map((d) => [d.tunnel, String(d.phase), d.category, d.left.join(", "), d.right.join(", "), d.matches ? "yes" : "NO"]),
  };
}

export function buildReport(r: Analysis, labelA: string, labelB: string): Report {
  const sideName = (s: "a" | "b" | null) => (s === "a" ? labelA : s === "b" ? labelB : "");
  const all = [...r.cross, ...r.a.findings, ...(r.b?.findings ?? [])];
  const sections: Section[] = [
    {
      title: "Result",
      blocks: [
        { type: "paragraph", text: r.headline },
        all.length ? { type: "findings", items: findingRows(all, sideName) } : { type: "paragraph", text: "No problems found in the debug." },
      ],
    },
  ];
  if (r.diff.length) sections.push({ title: "Proposals compared", blocks: [diffTable(r.diff, labelA, labelB)] });
  for (const [side, label] of [[r.a, labelA], [r.b, labelB]] as const) {
    if (!side) continue;
    const blocks: Section["blocks"] = [
      {
        type: "table",
        headers: ["Tunnel", "Outcome", "Details"],
        rows: side.tunnels.map((t) => [t.name, OUTCOME_LABEL[t.outcome], tunnelFacts(t)]),
      },
    ];
    if (side.diff.length) blocks.push(diffTable(side.diff, "This side", "Peer offered"));
    sections.push({ title: label, subtitle: `${side.ikeLines} IKE lines`, blocks });
  }
  return {
    title: "IPsec debug analysis",
    subtitle: r.b ? `${labelA} and ${labelB}` : labelA,
    generated: generatedNow(),
    tool: "IPsec Debug Analyzer",
    sections,
  };
}
