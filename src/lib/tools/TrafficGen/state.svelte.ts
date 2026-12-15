// Traffic Generator state, kept outside the panel so a run keeps reporting
// while you use other tools.

import { pickFields, registerResults, restoreFields, unlessBlank } from "$lib/results.svelte";

export type Kind = "tcp" | "udp" | "dns" | "http" | "icmp" | "eicar";

export const KINDS: { id: Kind; label: string; needsTarget: boolean }[] = [
  { id: "tcp", label: "TCP", needsTarget: true },
  { id: "udp", label: "UDP", needsTarget: true },
  { id: "dns", label: "DNS", needsTarget: false },
  { id: "http", label: "HTTP", needsTarget: false },
  { id: "icmp", label: "ICMP", needsTarget: true },
  { id: "eicar", label: "EICAR", needsTarget: false },
];

export interface GenEvent {
  kind: Kind;
  ok: boolean;
  target: string;
  detail: string;
  ms: number;
  /** Local time it arrived, for the log. */
  at: number;
}

export interface FlowSummary {
  id: number;
  proto: "tcp" | "udp";
  client: string;
  server: string;
  serverIp: string;
  serverPort: number;
  toServerBytes: number;
  toClientBytes: number;
  toServerChunks: number;
  durationMs: number;
  sawSyn: boolean;
  incomplete: boolean;
  service: string;
}

export interface FlowResult {
  flow: number;
  round: number;
  target: string;
  ok: boolean;
  sent: number;
  received: number;
  ms: number;
  detail: string;
}

/** Events kept for the log and the export. */
export const MAX_EVENTS = 5000;

/** Generate form defaults, also what Clear all goes back to. */
const GEN_FORM = {
  kinds: ["tcp", "udp", "dns", "http", "icmp"] as Kind[],
  target: "",
  tcpPorts: "",
  udpPorts: "",
  dnsServer: "",
  domains: "",
  urls: "",
  duration: 60,
  rate: 5,
  workers: 4,
  timeout: 3,
  insecure: false,
};

function genResults() {
  return {
    startedAt: 0,
    endedAt: 0,
    cancelled: false,
    events: [] as GenEvent[],
    /** Per type: [ok, fail]. */
    stats: {} as Record<string, [number, number]>,
    error: "",
  };
}

export const gen = $state({
  ...structuredClone(GEN_FORM),
  running: false,
  runId: 0,
  ...genResults(),
});

/** Replay form defaults. */
const REP_FORM = {
  targetIp: "",
  targetPort: "",
  timing: "original" as "original" | "fast",
  speed: 1,
  maxGapMs: 2000,
  waitReplies: true,
  loops: 1,
  parallel: 4,
  timeout: 5,
};

function repResults() {
  return {
    path: "",
    format: "",
    packets: 0,
    flows: [] as FlowSummary[],
    warnings: [] as string[],
    selected: [] as number[],
    filter: "",
    loading: false,
    jobs: 0,
    results: [] as FlowResult[],
    totals: null as null | { ok: number; failed: number; sent: number; received: number; elapsedMs: number; cancelled: boolean },
    startedAt: 0,
    error: "",
  };
}

export const rep = $state({
  ...REP_FORM,
  running: false,
  runId: 0,
  ...repResults(),
});

/** Back to blank forms with no results, on both tabs. Not while either runs. */
export function clearAll() {
  if (gen.running || rep.running || rep.loading) return;
  Object.assign(gen, structuredClone(GEN_FORM), genResults());
  Object.assign(rep, REP_FORM, repResults());
}

// Kept between sessions when the setting is on: both forms and the Generate
// results (newest MAX_SAVED_EVENTS events). A loaded capture is not kept;
// replay needs it opened again.
const MAX_SAVED_EVENTS = 1000;
const GEN_KEYS = [...(Object.keys(GEN_FORM) as (keyof typeof GEN_FORM)[]), "startedAt", "endedAt", "cancelled", "stats"] as const;
const REP_KEYS = Object.keys(REP_FORM) as (keyof typeof REP_FORM)[];

registerResults({
  id: "traffic-gen",
  label: "Traffic Generator",
  busy: () => gen.running || rep.running,
  clear: clearAll,
  snapshot: () => {
    // Events are newest first.
    const g = { ...pickFields(gen, GEN_KEYS), events: $state.snapshot(gen.events.slice(0, MAX_SAVED_EVENTS)) };
    const r = pickFields(rep, REP_KEYS);
    return unlessBlank(
      { gen: g, rep: r },
      { gen: { ...structuredClone(GEN_FORM), startedAt: 0, endedAt: 0, cancelled: false, stats: {}, events: [] }, rep: { ...REP_FORM } },
    );
  },
  restore: (d: { gen?: unknown; rep?: unknown }) => {
    restoreFields(gen, d.gen, [...GEN_KEYS, "events"]);
    gen.kinds = gen.kinds.filter((k) => KINDS.some((x) => x.id === k));
    if (gen.events.length > MAX_EVENTS) gen.events = gen.events.slice(0, MAX_EVENTS);
    restoreFields(rep, d.rep, REP_KEYS);
  },
});
