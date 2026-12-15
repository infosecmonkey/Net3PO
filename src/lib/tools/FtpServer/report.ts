// Export report for the FTP server: how it ran and the activity log. The
// password is never part of the state, so it cannot end up here.

import type { Report } from "$lib/report/types";
import { fmtBytes, fmtDuration, type LogRow } from "./state.svelte";

export interface FtpReportInput {
  listening: string[];
  root: string;
  access: string;
  user: string;
  anonymous: boolean;
  passiveRange: string;
  rows: LogRow[];
}

export function buildFtpReport(s: FtpReportInput): Report {
  const logins = [s.user ? `user ${s.user}` : "", s.anonymous ? "anonymous" : ""].filter((x) => x).join(", ");
  const transfers = s.rows.filter((r) => r.transferId !== null);
  const bytes = transfers.reduce((a, r) => a + (r.bytes ?? 0), 0);
  return {
    title: `FTP server activity: ${s.root}`,
    subtitle: `${s.rows.length} log entries, ${transfers.length} transfers, ${fmtBytes(bytes)}`,
    tool: "FTP Server",
    sections: [
      {
        title: "Server",
        blocks: [
          {
            type: "keyValues",
            items: [
              { key: "Listening", value: s.listening.join(", ") },
              { key: "Folder", value: s.root },
              { key: "Access", value: s.access },
              { key: "Logins", value: logins || "(none)" },
              { key: "Passive ports", value: s.passiveRange },
            ],
          },
        ],
      },
      {
        title: "Activity",
        blocks: [
          {
            type: "table",
            headers: ["Time", "Client", "User", "Event", "Path", "Bytes", "Duration", "Status", "Message"],
            // Oldest first reads better in a report.
            rows: [...s.rows].reverse().map((r) => [
              new Date(r.time).toLocaleString(),
              r.client,
              r.user,
              r.event,
              r.detail,
              r.bytes === null ? "" : `${r.bytes} (${fmtBytes(r.bytes)})`,
              fmtDuration(r.durationMs),
              r.status,
              r.message,
            ]),
          },
        ],
      },
    ],
  };
}
