// Speed test types (mirrors speed_test::core in Rust), history, grading
// against expected speeds, exports and the project report.

import type { Report, Section } from "$lib/report/types";
import { generatedNow } from "$lib/report/export";

export type Kind = "cloudflare" | "librespeed" | "openspeedtest" | "download" | "mlab";

export interface Server {
  id: string;
  name: string;
  group: string;
  kind: Kind;
  download: string;
  upload: string;
  insecure: boolean;
  maxStreams: number;
}

/** A server the user saved. "iperf" ones hand off to the Throughput Tester. */
export interface CustomServer {
  id: string;
  name: string;
  kind: "librespeed" | "openspeedtest" | "download" | "iperf";
  url: string;
  uploadUrl: string;
  insecure: boolean;
}

export interface Latency {
  minMs: number;
  medianMs: number;
  maxMs: number;
  jitterMs: number;
  samples: number;
  lost: number;
}

export interface Transfer {
  mbps: number;
  peakMbps: number;
  bytes: number;
  seconds: number;
  streams: number;
  loaded: Latency | null;
  error: string;
}

export interface SpeedResult {
  server: Server;
  host: string;
  publicIp: string;
  sourceIp: string;
  startedMs: number;
  tookMs: number;
  idle: Latency;
  download: Transfer | null;
  upload: Transfer | null;
  dataBytes: number;
  cancelled: boolean;
  capped: boolean;
  pickedFrom: [string, number | null][];
  notes: string[];
}

export type SpeedEvent =
  | { type: "status"; message: string }
  | { type: "picked"; server: Server; rttMs: number | null }
  | { type: "phase"; phase: "latency" | "download" | "upload" }
  | { type: "ping"; ms: number | null }
  | { type: "sample"; phase: "download" | "upload"; t: number; mbps: number; bytes: number; latencyMs: number | null };

export interface Preset {
  id: "standard" | "quick" | "custom";
  label: string;
  seconds: number;
  streams: number;
  capMb: number;
}

export const PRESETS: Preset[] = [
  { id: "standard", label: "Standard (10 s each way, 6 streams, 1 GB cap)", seconds: 10, streams: 6, capMb: 1000 },
  { id: "quick", label: "Quick (5 s each way, 4 streams, 250 MB cap)", seconds: 5, streams: 4, capMb: 250 },
  { id: "custom", label: "Custom", seconds: 10, streams: 6, capMb: 1000 },
];

export interface Settings {
  /** "auto", a built-in or LibreSpeed id, or a custom server id. */
  serverId: string;
  preset: Preset["id"];
  seconds: number;
  streams: number;
  capMb: number;
  sourceIp: string;
  expectedDown: number | null;
  expectedUp: number | null;
  includeLibrespeed: boolean;
}

export const DEFAULT_SETTINGS: Settings = {
  serverId: "auto",
  preset: "standard",
  seconds: 10,
  streams: 6,
  capMb: 1000,
  sourceIp: "",
  expectedDown: null,
  expectedUp: null,
  includeLibrespeed: false,
};

/** One saved run. */
export interface HistoryEntry {
  at: number;
  server: string;
  group: string;
  host: string;
  publicIp: string;
  sourceIp: string;
  downMbps: number | null;
  upMbps: number | null;
  idleMs: number;
  jitterMs: number;
  loadedDownMs: number | null;
  loadedUpMs: number | null;
  grade: string;
  dataMb: number;
  expectedDown: number | null;
  expectedUp: number | null;
  flags: string[];
}

export const MAX_HISTORY = 500;
/** Below this share of the expected speed a result is flagged. */
export const EXPECT_RATIO = 0.7;

const ORDER = ["A+", "A", "B", "C", "D", "F"];

/** Bufferbloat grade from the latency increase under load (same as Rust). */
export function bloatGrade(idleMs: number, loadedMs: number): string {
  const up = Math.max(0, loadedMs - idleMs);
  if (up < 5) return "A+";
  if (up < 30) return "A";
  if (up < 60) return "B";
  if (up < 200) return "C";
  if (up < 400) return "D";
  return "F";
}

export function resultGrade(r: SpeedResult): string {
  const gs = [r.download, r.upload]
    .map((t) => t?.loaded)
    .filter((l): l is Latency => !!l && l.samples > 0)
    .map((l) => bloatGrade(r.idle.medianMs, l.medianMs));
  return gs.sort((a, b) => ORDER.indexOf(b) - ORDER.indexOf(a))[0] ?? "";
}

export function gradeNote(g: string): string {
  switch (g) {
    case "A+":
    case "A":
      return "Latency barely changes under load.";
    case "B":
      return "Some extra latency under load; most calls are fine.";
    case "C":
      return "Noticeable lag while the link is busy: calls and games suffer during uploads or downloads.";
    case "D":
    case "F":
      return "Heavy bufferbloat: latency jumps when the link is busy. Turn on SQM / smart queue on the router or ask the ISP.";
    default:
      return "";
  }
}

/** Flags for a result against the expected speeds. */
export function flags(r: SpeedResult, expDown: number | null, expUp: number | null): string[] {
  const out: string[] = [];
  const check = (label: string, got: number | undefined, exp: number | null) => {
    if (!exp || exp <= 0 || got === undefined) return;
    const pct = (got / exp) * 100;
    if (got < exp * EXPECT_RATIO) out.push(`${label} ${fmtMbps(got)} is ${pct.toFixed(0)}% of the expected ${fmtMbps(exp)}`);
  };
  check("Download", r.download?.bytes ? r.download.mbps : undefined, expDown);
  check("Upload", r.upload?.bytes ? r.upload.mbps : undefined, expUp);
  return out;
}

export function toEntry(r: SpeedResult, expDown: number | null, expUp: number | null): HistoryEntry {
  return {
    at: r.startedMs,
    server: r.server.name,
    group: r.server.group,
    host: r.host,
    publicIp: r.publicIp,
    sourceIp: r.sourceIp,
    downMbps: r.download?.bytes ? r.download.mbps : null,
    upMbps: r.upload?.bytes ? r.upload.mbps : null,
    idleMs: r.idle.medianMs,
    jitterMs: r.idle.jitterMs,
    loadedDownMs: r.download?.loaded?.samples ? r.download.loaded.medianMs : null,
    loadedUpMs: r.upload?.loaded?.samples ? r.upload.loaded.medianMs : null,
    grade: resultGrade(r),
    dataMb: r.dataBytes / 1e6,
    expectedDown: expDown,
    expectedUp: expUp,
    flags: flags(r, expDown, expUp),
  };
}

export function fmtMbps(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return "-";
  if (v >= 100) return `${v.toFixed(0)} Mbps`;
  if (v >= 10) return `${v.toFixed(1)} Mbps`;
  return `${v.toFixed(2)} Mbps`;
}

export function fmtMs(v: number | null | undefined): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return "-";
  return v < 10 ? `${v.toFixed(1)} ms` : `${v.toFixed(0)} ms`;
}

export function fmtTime(ms: number): string {
  return new Date(ms).toLocaleString(undefined, { dateStyle: "short", timeStyle: "medium" });
}

function csvCell(v: unknown): string {
  const s = v === null || v === undefined ? "" : String(v);
  // Quote, and neutralize spreadsheet formulas.
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

const CSV_HEAD = [
  "time",
  "server",
  "group",
  "host",
  "public_ip",
  "source_ip",
  "download_mbps",
  "upload_mbps",
  "idle_ms",
  "jitter_ms",
  "loaded_down_ms",
  "loaded_up_ms",
  "bufferbloat",
  "data_mb",
  "expected_down",
  "expected_up",
  "flags",
];

export function historyCsv(h: HistoryEntry[]): string {
  const n = (v: number | null, d = 2) => (v === null ? "" : v.toFixed(d));
  const rows = h.map((e) =>
    [
      new Date(e.at).toISOString(),
      e.server,
      e.group,
      e.host,
      e.publicIp,
      e.sourceIp,
      n(e.downMbps),
      n(e.upMbps),
      n(e.idleMs, 1),
      n(e.jitterMs, 1),
      n(e.loadedDownMs, 1),
      n(e.loadedUpMs, 1),
      e.grade,
      n(e.dataMb, 1),
      e.expectedDown ?? "",
      e.expectedUp ?? "",
      e.flags.join("; "),
    ]
      .map(csvCell)
      .join(","),
  );
  return [CSV_HEAD.join(","), ...rows].join("\n") + "\n";
}

export function historyJson(h: HistoryEntry[]): string {
  return JSON.stringify(h, null, 2) + "\n";
}

const CAVEAT =
  "A speed test measures this computer to one server at one moment. Wi-Fi, other traffic on the link, the server's own load and the path between can all lower it. Compare several runs and servers before blaming the ISP.";

export function buildReport(r: SpeedResult, expDown: number | null, expUp: number | null): Report {
  const g = resultGrade(r);
  const fl = flags(r, expDown, expUp);
  const tr = (label: string, t: Transfer | null) =>
    t
      ? [
          { key: label, value: `${fmtMbps(t.mbps)} (peak ${fmtMbps(t.peakMbps)}, ${t.streams} stream${t.streams === 1 ? "" : "s"}, ${(t.bytes / 1e6).toFixed(0)} MB)` },
          ...(t.loaded?.samples ? [{ key: `${label}: latency under load`, value: `${fmtMs(t.loaded.medianMs)} median, ${fmtMs(t.loaded.maxMs)} max` }] : []),
          ...(t.error ? [{ key: `${label}: problem`, value: t.error }] : []),
        ]
      : [];
  const sections: Section[] = [
    {
      title: "Result",
      blocks: [
        {
          type: "keyValues",
          items: [
            { key: "Server", value: `${r.server.name} (${r.server.group})` },
            { key: "Host", value: r.host },
            ...(r.publicIp ? [{ key: "Public IP", value: r.publicIp }] : []),
            ...(r.sourceIp ? [{ key: "Sent from", value: r.sourceIp }] : []),
            { key: "Time", value: fmtTime(r.startedMs) },
            { key: "Latency (idle)", value: `${fmtMs(r.idle.medianMs)} median, jitter ${fmtMs(r.idle.jitterMs)}, ${r.idle.lost} lost of ${r.idle.samples + r.idle.lost}` },
            ...tr("Download", r.download),
            ...tr("Upload", r.upload),
            ...(g ? [{ key: "Bufferbloat", value: `${g}: ${gradeNote(g)}` }] : []),
            { key: "Data used", value: `${(r.dataBytes / 1e6).toFixed(0)} MB` },
            ...(expDown ? [{ key: "Expected download", value: fmtMbps(expDown) }] : []),
            ...(expUp ? [{ key: "Expected upload", value: fmtMbps(expUp) }] : []),
          ],
        },
        ...(fl.length || r.notes.length
          ? [
              {
                type: "findings" as const,
                items: [
                  ...fl.map((f) => ({ severity: "warn" as const, title: f, detail: `Below ${EXPECT_RATIO * 100}% of the expected speed.` })),
                  ...r.notes.map((n) => ({ severity: "info" as const, title: n })),
                ],
              },
            ]
          : []),
        { type: "paragraph", text: CAVEAT },
      ],
    },
  ];
  return {
    title: "Speed test",
    subtitle: `${r.server.name}: ${fmtMbps(r.download?.mbps)} down, ${fmtMbps(r.upload?.mbps)} up`,
    generated: generatedNow(),
    tool: "Speed Test",
    sections,
  };
}

export function buildHistoryReport(h: HistoryEntry[]): Report {
  return {
    title: "Speed test history",
    subtitle: `${h.length} run${h.length === 1 ? "" : "s"}`,
    generated: generatedNow(),
    tool: "Speed Test",
    sections: [
      {
        title: "Runs",
        blocks: [
          {
            type: "table",
            headers: ["Time", "Server", "Down", "Up", "Idle", "Loaded", "Bloat", "Flags"],
            rows: h.map((e) => [
              fmtTime(e.at),
              e.server,
              fmtMbps(e.downMbps),
              fmtMbps(e.upMbps),
              fmtMs(e.idleMs),
              fmtMs(Math.max(e.loadedDownMs ?? 0, e.loadedUpMs ?? 0) || null),
              e.grade,
              e.flags.join("; "),
            ]),
          },
          { type: "paragraph", text: CAVEAT },
        ],
      },
    ],
  };
}
