// Traffic Generator state, kept outside the panel so a run keeps reporting
// while you use other tools.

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

export const gen = $state({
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
  running: false,
  runId: 0,
  startedAt: 0,
  endedAt: 0,
  cancelled: false,
  events: [] as GenEvent[],
  /** Per type: [ok, fail]. */
  stats: {} as Record<string, [number, number]>,
  error: "",
});

export const rep = $state({
  path: "",
  format: "",
  packets: 0,
  flows: [] as FlowSummary[],
  warnings: [] as string[],
  selected: [] as number[],
  filter: "",
  loading: false,
  targetIp: "",
  targetPort: "",
  timing: "original" as "original" | "fast",
  speed: 1,
  maxGapMs: 2000,
  waitReplies: true,
  loops: 1,
  parallel: 4,
  timeout: 5,
  running: false,
  runId: 0,
  jobs: 0,
  results: [] as FlowResult[],
  totals: null as null | { ok: number; failed: number; sent: number; received: number; elapsedMs: number; cancelled: boolean },
  startedAt: 0,
  error: "",
});
