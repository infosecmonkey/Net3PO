// SFTP activity report: every upload, download, new folder, rename and delete
// in this run, for change records and tickets.

import type { Report } from "$lib/report/types";
import { formatSize, type Activity } from "./state.svelte";

const ACTION: Record<Activity["action"], string> = {
  upload: "Upload",
  download: "Download",
  mkdir: "New folder",
  rename: "Rename",
  delete: "Delete",
};

const STATUS: Record<Activity["status"], string> = {
  done: "OK",
  failed: "Failed",
  cancelled: "Cancelled",
  skipped: "Skipped",
};

function stamp(ms: number): string {
  const d = new Date(ms);
  const pad = (x: number) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function actionLabel(a: Activity["action"]): string {
  return ACTION[a];
}

export function statusLabel(s: Activity["status"]): string {
  return STATUS[s];
}

export { stamp as activityTime };

/** Build the report, oldest entry first. */
export function buildActivityReport(entries: Activity[]): Report | null {
  if (!entries.length) return null;
  const rows = [...entries].reverse();
  const servers = [...new Set(rows.map((r) => r.server).filter(Boolean))];
  const ok = (a: Activity["action"]) => rows.filter((r) => r.action === a && r.status === "done");
  const bytes = (list: Activity[]) => list.reduce((n, r) => n + (r.bytes ?? 0), 0);
  const ups = ok("upload");
  const downs = ok("download");
  const failed = rows.filter((r) => r.status === "failed").length;
  return {
    title: "SFTP activity",
    subtitle: servers.join(", "),
    tool: "SFTP",
    sections: [
      {
        title: "Summary",
        blocks: [
          {
            type: "keyValues",
            items: [
              { key: "Servers", value: servers.join(", ") || "(none)" },
              { key: "From", value: stamp(rows[0].time) },
              { key: "To", value: stamp(rows[rows.length - 1].time) },
              { key: "Uploaded", value: `${ups.length} file${ups.length === 1 ? "" : "s"}, ${formatSize(bytes(ups))}` },
              { key: "Downloaded", value: `${downs.length} file${downs.length === 1 ? "" : "s"}, ${formatSize(bytes(downs))}` },
              { key: "Other changes", value: String(rows.filter((r) => ["mkdir", "rename", "delete"].includes(r.action) && r.status === "done").length) },
              { key: "Failed", value: String(failed) },
            ],
          },
        ],
      },
      {
        title: "Activity",
        subtitle: "oldest first",
        blocks: [
          {
            type: "table",
            headers: ["Time", "Server", "Action", "Result", "Remote path", "Local path", "Size", "Detail"],
            rows: rows.map((r) => [
              stamp(r.time),
              r.server,
              ACTION[r.action],
              STATUS[r.status],
              r.remote,
              r.local,
              r.bytes === null ? "" : formatSize(r.bytes),
              r.message,
            ]),
          },
        ],
      },
    ],
  };
}

function csvCell(v: string): string {
  // Quote everything; neutralise spreadsheet formulas from remote file names.
  const safe = /^[=+\-@\t\r]/.test(v) ? `'${v}` : v;
  return `"${safe.replace(/"/g, '""')}"`;
}

/** The activity as CSV, oldest first, with raw byte counts. */
export function activityCsv(entries: Activity[]): string {
  const head = ["time", "server", "action", "result", "remote_path", "local_path", "bytes", "detail"];
  const lines = [head.join(",")];
  for (const r of [...entries].reverse()) {
    lines.push(
      [stamp(r.time), r.server, r.action, r.status, r.remote, r.local, r.bytes === null ? "" : String(r.bytes), r.message]
        .map(csvCell)
        .join(","),
    );
  }
  return lines.join("\r\n") + "\r\n";
}
