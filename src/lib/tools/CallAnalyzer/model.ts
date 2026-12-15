// Types mirroring `tools::call_analyzer`, formatting, ladder text and the report.

import type { Block, Finding, Report, Section } from "$lib/report/types";

export interface Totals {
  packets: number;
  sipMessages: number;
  sipMalformed: number;
  sipTcpGaps: number;
  tlsPackets: number;
  tlsFlows: number;
  rtpStreams: number;
  callsCapped: boolean;
}

export type Status = "answered" | "busy" | "cancelled" | "failed" | "no-answer" | "ringing" | "ok" | "other";

export interface CallSummary {
  index: number;
  callId: string;
  kind: string;
  from: string;
  to: string;
  startNs: number;
  endNs: number;
  durationMs: number | null;
  status: Status;
  statusText: string;
  code: number | null;
  messages: number;
  retransmissions: number;
  fails: number;
  warns: number;
  streams: number;
  minMos: number | null;
}

export interface Mos {
  r: number;
  mos: number;
  ie: number;
  bpl: number;
  delayMs: number;
  assumed: boolean;
}

export interface RtcpOut {
  reports: number;
  fractionLostPct: number;
  maxFractionLostPct: number;
  cumulativeLost: number;
  jitterMs: number;
  maxJitterMs: number;
  reporter: string;
}

export interface StreamOut {
  id: number;
  src: string;
  dst: string;
  ssrc: string;
  pt: number;
  codec: string;
  clock: number;
  packets: number;
  expected: number;
  lost: number;
  lossPct: number;
  outOfOrder: number;
  duplicates: number;
  maxJitterMs: number;
  meanJitterMs: number;
  maxDeltaMs: number;
  firstNs: number;
  lastNs: number;
  firstPacket: number;
  matchedBy: string;
  direction: string;
  otherPt: [number, number][];
  mos: Mos;
  rtcp: RtcpOut | null;
  g711: boolean;
}

export interface OpenResult {
  name: string;
  path: string;
  format: string;
  totals: Totals;
  calls: CallSummary[];
  unmatched: StreamOut[];
  warnings: string[];
  cancelled: boolean;
}

export interface MsgOut {
  index: number;
  tsNs: number;
  src: string;
  dst: string;
  srcCol: number;
  dstCol: number;
  label: string;
  cseq: string;
  class: string;
  transport: string;
  packet: number;
  retransmission: boolean;
  hasSdp: boolean;
}

export interface Codec {
  pt: number;
  name: string;
  rate: number;
  channels: number | null;
  fmtp: string | null;
}

export interface Media {
  kind: string;
  port: number;
  proto: string;
  addr: string | null;
  codecs: Codec[];
  ptime: number | null;
  maxptime: number | null;
  direction: string;
  dtmfPt: number | null;
  encrypted: boolean;
}

export interface Sdp {
  origin: string;
  media: Media[];
}

export interface Mismatch {
  severity: "fail" | "warn" | "info";
  text: string;
}

export interface SdpPair {
  label: string;
  offerMsg: number;
  offerFrom: string;
  offer: Sdp;
  answerMsg: number | null;
  answerFrom: string | null;
  answer: Sdp | null;
  mismatches: Mismatch[];
}

export interface Flag {
  severity: "fail" | "warn" | "info";
  text: string;
}

export interface CallDetail {
  summary: CallSummary;
  endpoints: string[];
  caller: string | null;
  callee: string | null;
  messages: MsgOut[];
  sdp: SdpPair[];
  streams: StreamOut[];
  flags: Flag[];
  ringMs: number | null;
  answerMs: number | null;
  endedBy: string | null;
  droppedMessages: number;
}

export const STATUS_LABEL: Record<Status, string> = {
  answered: "Answered",
  busy: "Busy",
  cancelled: "Cancelled",
  failed: "Failed",
  "no-answer": "No answer",
  ringing: "Ringing",
  ok: "OK",
  other: "Other",
};

export const MOS_HELP =
  "Estimated MOS from a simplified ITU-T G.107 E-model: R = 93.2 - Id - Ie-eff. Ie and Bpl are codec defaults (G.113), " +
  "loss is treated as random, and delay is a proxy (packetization + codec delay + 2 x mean jitter) because one-way network " +
  "delay cannot be measured from one capture point. Use it to compare streams, not as a measured score.";

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

/** UTC date and time with milliseconds. */
export function utc(ns: number): string {
  if (!ns) return "";
  return new Date(ns / 1e6).toISOString().replace("T", " ").slice(0, 23);
}

/** Seconds since `base`, 3 decimals. */
export function rel(ns: number, base: number): string {
  return ((ns - base) / 1e9).toFixed(3);
}

export function dur(ms: number | null): string {
  if (ms === null) return "";
  if (ms < 1000) return `${ms.toFixed(0)} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  const m = Math.floor(s / 60);
  return `${m}m ${Math.round(s - m * 60)}s`;
}

export function codecText(c: Codec): string {
  const ch = c.channels ? `/${c.channels}` : "";
  return `${c.pt} ${c.name}/${c.rate}${ch}${c.fmtp ? ` (${c.fmtp})` : ""}`;
}

/** The ladder as fixed-width text: time, delta, hop and label per message. */
export function ladderText(d: CallDetail): string {
  const base = d.messages[0]?.tsNs ?? 0;
  const w = Math.max(10, ...d.endpoints.map((e) => e.length));
  const lines = [`${"time (s)".padStart(10)}  ${"delta".padStart(8)}  ${"from".padEnd(w)}     ${"to".padEnd(w)}  message`];
  let prev = base;
  for (const m of d.messages) {
    const delta = ((m.tsNs - prev) / 1e9).toFixed(3);
    prev = m.tsNs;
    const notes = [m.cseq ? `CSeq ${m.cseq}` : "", m.hasSdp ? "SDP" : "", m.retransmission ? "RETRANSMISSION" : "", m.transport]
      .filter(Boolean)
      .join(", ");
    lines.push(`${rel(m.tsNs, base).padStart(10)}  ${("+" + delta).padStart(8)}  ${m.src.padEnd(w)}  -> ${m.dst.padEnd(w)}  ${m.label}  [${notes}]`);
  }
  return lines.join("\n");
}

function mediaRows(s: Sdp | null): string[] {
  if (!s) return ["(no answer)"];
  return s.media.map((m) =>
    [
      `${m.kind} ${m.addr ?? "?"}:${m.port} ${m.proto}`,
      `codecs: ${m.codecs.map(codecText).join(", ") || "none"}`,
      `ptime: ${m.ptime ?? "not set"}, direction: ${m.direction}, DTMF: ${m.dtmfPt !== null ? `telephone-event PT ${m.dtmfPt}` : "none"}${m.encrypted ? ", SRTP" : ""}`,
    ].join("; "),
  );
}

function sevOf(s: string): Finding["severity"] {
  return s === "fail" ? "fail" : s === "warn" ? "warn" : "info";
}

const callRow = (c: CallSummary): string[] => [
  utc(c.startNs),
  c.kind === "call" ? "Call" : c.kind,
  c.from,
  c.to,
  c.statusText,
  dur(c.durationMs),
  String(c.messages),
  String(c.streams),
  c.minMos !== null ? c.minMos.toFixed(2) : "",
  `${c.fails} fail, ${c.warns} warn`,
];

/** Report: capture summary, the call list, and the selected call in full. */
export function buildCallReport(r: OpenResult, d: CallDetail | null): Report {
  const t = r.totals;
  const sections: Section[] = [
    {
      title: "Capture",
      blocks: [
        {
          type: "keyValues",
          items: [
            { key: "File", value: `${r.name} (${r.format})` },
            { key: "Packets", value: t.packets.toLocaleString() },
            { key: "SIP messages", value: `${t.sipMessages.toLocaleString()} (${t.sipMalformed} malformed)` },
            { key: "Call-IDs", value: String(r.calls.length) },
            { key: "RTP streams", value: String(t.rtpStreams) },
            { key: "SIP over TLS (not decodable)", value: `${t.tlsPackets} packets in ${t.tlsFlows} connections` },
          ],
        },
        ...r.warnings.map((w): Block => ({ type: "paragraph", text: w })),
      ],
    },
    {
      title: "Calls",
      blocks: [
        {
          type: "table",
          headers: ["Start (UTC)", "Type", "From", "To", "Status", "Duration", "Msgs", "Streams", "Est. MOS", "Flags"],
          rows: r.calls.slice(0, 500).map(callRow),
        },
      ],
    },
  ];
  if (d) {
    const s = d.summary;
    sections.push({
      title: `Call ${s.from || "?"} to ${s.to || "?"}`,
      subtitle: s.callId,
      blocks: [
        {
          type: "keyValues",
          items: [
            { key: "Status", value: s.statusText },
            { key: "Start (UTC)", value: utc(s.startNs) },
            { key: "Caller", value: d.caller ?? "" },
            { key: "Callee", value: d.callee ?? "" },
            { key: "Ringing after", value: dur(d.ringMs) },
            { key: "Answered after", value: dur(d.answerMs) },
            { key: "Duration", value: dur(s.durationMs) },
            { key: "Ended by", value: d.endedBy ?? "" },
          ].filter((x) => x.value),
        },
        { type: "findings", items: d.flags.map((f) => ({ severity: sevOf(f.severity), title: f.text })) },
      ],
    });
    sections.push({ title: "Ladder", blocks: [{ type: "code", text: ladderText(d) }] });
    if (d.sdp.length) {
      sections.push({
        title: "SDP offer and answer",
        blocks: d.sdp.flatMap((p): Block[] => [
          {
            type: "table",
            headers: [p.label, `Offer from ${p.offerFrom}`, `Answer from ${p.answerFrom ?? "(none)"}`],
            rows: (() => {
              const o = mediaRows(p.offer);
              const a = mediaRows(p.answer);
              return Array.from({ length: Math.max(o.length, a.length) }, (_, i) => [`m-line ${i + 1}`, o[i] ?? "", a[i] ?? ""]);
            })(),
          },
          ...(p.mismatches.length
            ? [{ type: "findings", items: p.mismatches.map((m) => ({ severity: sevOf(m.severity), title: m.text })) } as Block]
            : []),
        ]),
      });
    }
    if (d.streams.length) {
      sections.push({
        title: "RTP streams",
        subtitle: "Estimated MOS from a simplified E-model (G.107); see the manual.",
        blocks: [
          {
            type: "table",
            headers: ["From", "To", "SSRC", "Codec", "Packets", "Lost", "Out of order", "Dup", "Max jitter", "Mean jitter", "Max delta", "Est. MOS", "RTCP"],
            rows: d.streams.map((x) => [
              x.src,
              x.dst,
              x.ssrc,
              x.codec,
              `${x.packets} of ${x.expected}`,
              `${x.lost} (${x.lossPct.toFixed(1)}%)`,
              String(x.outOfOrder),
              String(x.duplicates),
              `${x.maxJitterMs.toFixed(1)} ms`,
              `${x.meanJitterMs.toFixed(1)} ms`,
              `${x.maxDeltaMs.toFixed(0)} ms`,
              x.mos.mos.toFixed(2),
              x.rtcp ? `loss ${x.rtcp.fractionLostPct.toFixed(1)}%, jitter ${x.rtcp.jitterMs.toFixed(1)} ms` : "",
            ]),
          },
        ],
      });
    }
  }
  return {
    title: "Call Analyzer",
    subtitle: r.name,
    tool: "Call Analyzer",
    sections,
  };
}
