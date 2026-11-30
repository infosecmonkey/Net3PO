// Reports for the Traffic Generator: a generate run and a replay run.

import type { Report } from "$lib/report/types";
import { KINDS, type FlowResult, type FlowSummary, type GenEvent } from "./state.svelte";

/** Events listed in a report. */
const REPORT_EVENTS = 1000;

export function clock(ms: number): string {
  const d = new Date(ms);
  const pad = (x: number) => String(x).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function stamp(ms: number): string {
  const d = new Date(ms);
  const pad = (x: number) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${clock(ms)}`;
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function kindLabel(k: string): string {
  return KINDS.find((x) => x.id === k)?.label ?? k.toUpperCase();
}

export function buildGenReport(opts: {
  target: string;
  kinds: string[];
  rate: number;
  workers: number;
  startedAt: number;
  endedAt: number;
  stats: Record<string, [number, number]>;
  events: GenEvent[];
}): Report | null {
  if (!opts.events.length) return null;
  const rows = Object.entries(opts.stats).map(([k, [ok, fail]]) => [kindLabel(k), String(ok), String(fail), String(ok + fail)]);
  const total = Object.values(opts.stats).reduce((a, [ok, fail]) => [a[0] + ok, a[1] + fail], [0, 0]);
  rows.push(["Total", String(total[0]), String(total[1]), String(total[0] + total[1])]);
  const recent = opts.events.slice(0, REPORT_EVENTS);
  return {
    title: "Traffic Generator",
    subtitle: opts.target || opts.kinds.map(kindLabel).join(", "),
    tool: "Traffic Generator",
    sections: [
      {
        title: "Run",
        blocks: [
          {
            type: "keyValues",
            items: [
              { key: "Target", value: opts.target || "(none: DNS and HTTP only)" },
              { key: "Types", value: opts.kinds.map(kindLabel).join(", ") },
              { key: "Rate", value: `${opts.rate} events/s over ${opts.workers} workers` },
              { key: "Started", value: stamp(opts.startedAt) },
              { key: "Ended", value: opts.endedAt ? stamp(opts.endedAt) : "(running)" },
            ],
          },
          { type: "table", headers: ["Type", "OK", "Failed", "Total"], rows },
        ],
      },
      {
        title: "Events",
        subtitle: opts.events.length > REPORT_EVENTS ? `newest ${REPORT_EVENTS} of ${opts.events.length}` : "newest first",
        blocks: [
          {
            type: "table",
            headers: ["Time", "Type", "Target", "Result", "Detail", "ms"],
            rows: recent.map((e) => [clock(e.at), kindLabel(e.kind), e.target, e.ok ? "OK" : "Failed", e.detail, String(e.ms)]),
          },
        ],
      },
    ],
  };
}

export function buildReplayReport(opts: {
  path: string;
  flows: FlowSummary[];
  results: FlowResult[];
  totals: { ok: number; failed: number; sent: number; received: number; elapsedMs: number; cancelled: boolean } | null;
  targetIp: string;
  targetPort: string;
  timing: string;
  speed: number;
  loops: number;
  startedAt: number;
}): Report | null {
  if (!opts.results.length) return null;
  const byId = new Map(opts.flows.map((f) => [f.id, f]));
  const t = opts.totals;
  return {
    title: "PCAP replay",
    subtitle: opts.path.split(/[\\/]/).pop() ?? "",
    tool: "Traffic Generator",
    sections: [
      {
        title: "Run",
        blocks: [
          {
            type: "keyValues",
            items: [
              { key: "Capture", value: opts.path },
              { key: "Target", value: opts.targetIp ? `${opts.targetIp}${opts.targetPort ? `:${opts.targetPort}` : " (captured ports)"}` : "captured server addresses" },
              { key: "Timing", value: opts.timing === "fast" ? "as fast as possible" : `captured gaps at ${opts.speed}x` },
              { key: "Loops", value: String(opts.loops) },
              { key: "Started", value: stamp(opts.startedAt) },
              ...(t
                ? [
                    { key: "Result", value: `${t.ok} OK, ${t.failed} failed${t.cancelled ? " (stopped)" : ""}` },
                    { key: "Sent / received", value: `${bytes(t.sent)} / ${bytes(t.received)}` },
                    { key: "Elapsed", value: `${(t.elapsedMs / 1000).toFixed(1)} s` },
                  ]
                : []),
            ],
          },
        ],
      },
      {
        title: "Flows",
        blocks: [
          {
            type: "table",
            headers: ["Round", "Proto", "Captured", "Sent to", "Result", "Sent", "Received", "ms", "Detail"],
            rows: opts.results.map((r) => {
              const f = byId.get(r.flow);
              return [
                String(r.round),
                f ? f.proto.toUpperCase() : "",
                f ? `${f.client} -> ${f.server}` : `#${r.flow}`,
                r.target,
                r.ok ? "OK" : "Failed",
                bytes(r.sent),
                bytes(r.received),
                String(r.ms),
                r.detail,
              ];
            }),
          },
        ],
      },
    ],
  };
}
