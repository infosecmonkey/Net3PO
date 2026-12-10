// Build an export report from a ping sweep or broadcast ping.

import type { Report } from "$lib/report/types";
import type { HostResult, Mode, SweepEvent } from "./state.svelte";

export interface SweepReportInput {
  mode: Mode;
  targets: string;
  broadcastAddr: string;
  methods: string;
  rows: HostResult[];
  summary: Extract<SweepEvent, { type: "done" }> | null;
}

export function buildPingSweepReport(s: SweepReportInput): Report {
  const items = [
    { key: s.mode === "broadcast" ? "Broadcast" : "Targets", value: s.mode === "broadcast" ? `${s.targets} (${s.broadcastAddr})` : s.targets },
    { key: "Methods", value: s.methods },
  ];
  if (s.summary) {
    items.push(
      { key: "Status", value: s.summary.cancelled ? "Cancelled" : "Complete" },
      {
        key: "Result",
        value: s.mode === "broadcast" ? `${s.summary.up} hosts answered` : `${s.summary.up} hosts up of ${s.summary.total}`,
      },
      { key: "Elapsed", value: `${(s.summary.elapsedMs / 1000).toFixed(1)} s` },
    );
    for (const n of s.summary.notes) items.push({ key: "Note", value: n });
  }
  const up = s.rows.filter((r) => r.up);
  return {
    title: s.mode === "broadcast" ? `Broadcast ping: ${s.targets}` : `Ping sweep: ${s.targets}`,
    tool: "Ping Sweep",
    sections: [
      { title: "Summary", blocks: [{ type: "keyValues", items }] },
      {
        title: "Hosts up",
        blocks:
          up.length > 0
            ? [
                {
                  type: "table",
                  headers: ["IP", "Answered by", "RTT (ms)", "MAC", "Vendor", "Hostname"],
                  rows: up.map((r) => [
                    r.ip,
                    r.method,
                    r.rttMs === null ? "" : r.rttMs.toFixed(2),
                    r.mac,
                    r.vendor,
                    r.hostname,
                  ]),
                },
              ]
            : [{ type: "paragraph", text: "No hosts answered." }],
      },
    ],
  };
}
