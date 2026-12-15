// Ping Sweep state, kept outside the panel so a sweep keeps reporting while
// you use other tools. Types mirror `tools::ping_sweep`.

import { pickFields, registerResults, restoreFields, unlessBlank } from "$lib/results.svelte";

export interface HostResult {
  ip: string;
  up: boolean;
  /** "icmp", "tcp/443", "tcp/80 rst", "arp", "broadcast"; empty when down. */
  method: string;
  rttMs: number | null;
  mac: string;
  vendor: string;
  hostname: string;
}

export type SweepEvent =
  | { type: "started"; total: number; icmpMethod: string; broadcast: string | null }
  | { type: "hosts"; hosts: HostResult[] }
  | { type: "progress"; done: number; total: number; up: number }
  | { type: "phase"; phase: string }
  | { type: "done"; total: number; up: number; elapsedMs: number; cancelled: boolean; notes: string[] };

export interface SweepInfo {
  icmpMethod: string;
  broadcastSupported: boolean;
  broadcastReason: string;
  maxHosts: number;
  warnHosts: number;
}

export type Mode = "sweep" | "broadcast";

/** Form defaults, also what Clear all goes back to. */
const FORM = {
  mode: "sweep" as Mode,
  targets: "",
  icmp: true,
  tcp: true,
  tcpPorts: "443, 80",
  arp: true,
  rdns: true,
  concurrency: 128,
  timeoutMs: 1000,
  retries: 1,
  waitMs: 3000,
  onlyUp: true,
};

/** Results, empty. */
function blankResults() {
  return {
    error: "",
    phase: "",
    /** Rows keyed by IP. */
    rows: new Map<string, HostResult>(),
    done: 0,
    total: 0,
    up: 0,
    /** What was swept, for the summary and export. */
    ranTargets: "",
    ranMode: "sweep" as Mode,
    broadcastAddr: "",
    icmpMethod: "",
    summary: null as Extract<SweepEvent, { type: "done" }> | null,
  };
}

export const sweep = $state({
  ...FORM,
  running: false,
  runId: 0,
  ...blankResults(),
});

/** Back to a blank form with no results. Not while a sweep runs. */
export function clearAll() {
  if (sweep.running) return;
  Object.assign(sweep, FORM, blankResults());
}

// Kept between sessions when the setting is on: the form, the summary and up
// to MAX_SAVED_ROWS rows.
const MAX_SAVED_ROWS = 4096;
const FORM_KEYS = Object.keys(FORM) as (keyof typeof FORM)[];
const RESULT_KEYS = ["done", "total", "up", "ranTargets", "ranMode", "broadcastAddr", "icmpMethod", "summary"] as const;

registerResults({
  id: "ping-sweep",
  label: "Ping Sweep",
  busy: () => sweep.running,
  clear: clearAll,
  snapshot: () => {
    const rows = [...sweep.rows.values()].sort((a, b) => compareIp(a.ip, b.ip));
    const kept = sweep.onlyUp && rows.length > MAX_SAVED_ROWS ? rows.filter((r) => r.up) : rows;
    return unlessBlank(
      { ...pickFields(sweep, FORM_KEYS), ...pickFields(sweep, RESULT_KEYS), rows: $state.snapshot(kept.slice(0, MAX_SAVED_ROWS)) },
      { ...FORM, ...pickFields(blankResults(), RESULT_KEYS), rows: [] },
    );
  },
  restore: (d: Record<string, unknown>) => {
    restoreFields(sweep, d, [...FORM_KEYS, ...RESULT_KEYS.filter((k) => k !== "summary")]);
    if (d.summary && typeof d.summary === "object") sweep.summary = d.summary as typeof sweep.summary;
    if (Array.isArray(d.rows)) {
      const m = new Map<string, HostResult>();
      for (const r of d.rows.slice(0, MAX_SAVED_ROWS) as HostResult[]) if (r && typeof r.ip === "string") m.set(r.ip, r);
      sweep.rows = m;
    }
  },
});

/** Numeric sort key: IPv4 before IPv6, each in address order. */
export function ipKey(ip: string): [number, bigint] {
  if (ip.includes(".") && !ip.includes(":")) {
    const n = ip.split(".").reduce((a, x) => a * 256 + (Number(x) || 0), 0);
    return [0, BigInt(n)];
  }
  return [1, v6ToBig(ip)];
}

function v6ToBig(ip: string): bigint {
  const [head, tail = ""] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = ip.includes("::") ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t] : h;
  return groups.reduce((a, g) => (a << 16n) + BigInt(parseInt(g || "0", 16) || 0), 0n);
}

export function compareIp(a: string, b: string): number {
  const [fa, na] = ipKey(a);
  const [fb, nb] = ipKey(b);
  if (fa !== fb) return fa - fb;
  return na < nb ? -1 : na > nb ? 1 : 0;
}
