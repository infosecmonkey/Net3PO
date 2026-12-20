// Export report for the SNMP trap receiver.

import type { Report } from "$lib/report/types";
import { fmtUptime, hostOf, trapLabel, type TrapRow } from "./state.svelte";

const t = (ms: number) => new Date(ms).toLocaleString();

export function buildTrapReport(port: number, rows: TrapRow[]): Report {
  const rejected = rows.filter((r) => !r.record.ok);
  const bySource = new Map<string, number>();
  for (const r of rows) bySource.set(hostOf(r.source), (bySource.get(hostOf(r.source)) ?? 0) + 1);
  return {
    title: `SNMP traps on UDP ${port}`,
    subtitle: `${rows.length} received${rejected.length ? `, ${rejected.length} rejected` : ""}`,
    tool: "SNMP Trap Receiver",
    sections: [
      {
        title: "Senders",
        blocks: [
          {
            type: "table",
            headers: ["Source", "Traps"],
            rows: [...bySource.entries()].sort((a, b) => b[1] - a[1]).map(([s, n]) => [s, String(n)]),
          },
        ],
      },
      {
        title: "Traps",
        blocks: [
          {
            type: "table",
            headers: ["Time", "Source", "Version", "Type", "User", "Trap", "Uptime", "Varbinds", "Status"],
            rows: rows.map((r) => [
              t(r.atMs),
              r.source,
              r.record.version,
              r.record.kind,
              r.record.user,
              trapLabel(r.record),
              fmtUptime(r.record.uptime),
              r.record.varbinds.map((v) => `${v.name} = ${v.value}`).join("; "),
              r.record.ok ? (r.record.acked ? "ok, acked" : "ok") : r.record.problem,
            ]),
          },
          { type: "paragraph", text: "Communities are left out of this report." },
        ],
      },
    ],
  };
}
