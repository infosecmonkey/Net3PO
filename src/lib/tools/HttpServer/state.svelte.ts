// HTTP server settings, running state and access log, kept outside the panel
// so a running server and its log survive switching tools.

import { invoke, Channel } from "@tauri-apps/api/core";

export interface ListenerInfo {
  port: number;
  tls: boolean;
}

export interface LogEntry {
  id: number;
  timeMs: number;
  client: string;
  method: string;
  path: string;
  status: number;
  bytes: number;
  durationMs: number;
  tls: boolean;
  user: string;
  note: string;
}

export interface Notice {
  timeMs: number;
  client: string;
  message: string;
}

export interface Stats {
  requests: number;
  bytesOut: number;
  bytesIn: number;
  active: number;
  refused: number;
}

export type HttpEvent =
  | { type: "started"; bind: string; listeners: ListenerInfo[]; root: string; upload: boolean; auth: boolean }
  | { type: "batch"; entries: LogEntry[]; notices: Notice[]; dropped: number; stats: Stats }
  | { type: "stopped" };

export interface CertInfo {
  subject: string;
  fingerprint: string;
  sans: string[];
  notBefore: string;
  notAfter: string;
  chainLen: number;
}

export interface LocalAddr {
  ip: string;
  iface: string;
  v6: boolean;
}

export interface HostInfo {
  hostname: string;
  addresses: LocalAddr[];
}

/** A log row: a request, or a connection notice (TLS failure, limit). */
export type Row = { kind: "req"; key: number; e: LogEntry } | { kind: "notice"; key: number; n: Notice };

/** Rows kept in the table; older ones roll off. */
export const MAX_ROWS = 2000;

export const form = $state({
  root: "",
  bind: "0.0.0.0",
  httpPorts: "8080",
  httpsPorts: "8443",
  upload: false,
  maxUploadMb: 1024,
  authOn: false,
  authUser: "",
  // Kept in memory only, never saved.
  authPass: "",
  maxConnections: 64,
  certMode: "auto" as "auto" | "custom",
  certPath: "",
  keyPath: "",
  certPassword: "",
});

export const run = $state({
  running: false,
  error: "",
  status: "",
  listeners: [] as ListenerInfo[],
  bind: "",
  rows: [] as Row[],
  dropped: 0,
  stats: { requests: 0, bytesOut: 0, bytesIn: 0, active: 0, refused: 0 } as Stats,
});

let serverId = 0;
let rowKey = 0;

function onEvent(ev: HttpEvent) {
  switch (ev.type) {
    case "started": {
      run.listeners = ev.listeners;
      run.bind = ev.bind;
      const ports = ev.listeners.map((l) => `${l.tls ? "HTTPS" : "HTTP"} ${l.port}`).join(", ");
      const mode = ev.upload ? "uploads on" : "read-only";
      run.status = `Serving ${ev.root} on ${ev.bind} (${ports}), ${mode}${ev.auth ? ", Basic auth" : ""}`;
      break;
    }
    case "batch": {
      const add: Row[] = [];
      for (const n of ev.notices) add.push({ kind: "notice", key: ++rowKey, n });
      for (const e of ev.entries) add.push({ kind: "req", key: ++rowKey, e });
      if (add.length > 0) {
        // Newest first.
        add.sort((a, b) => time(b) - time(a));
        run.rows = [...add, ...run.rows].slice(0, MAX_ROWS);
      }
      run.dropped += ev.dropped;
      run.stats = ev.stats;
      break;
    }
    case "stopped":
      run.status = "Stopped.";
      run.stats = { ...run.stats, active: 0 };
      break;
  }
}

export function time(r: Row): number {
  return r.kind === "req" ? r.e.timeMs : r.n.timeMs;
}

export async function start() {
  if (form.root.trim().length === 0) {
    run.error = "Choose a folder to serve first.";
    return;
  }
  if (form.authOn && (form.authUser.trim() === "" || form.authPass === "")) {
    run.error = "Basic auth needs a user name and a password.";
    return;
  }
  run.error = "";
  run.status = "";
  run.rows = [];
  run.dropped = 0;
  run.listeners = [];
  run.stats = { requests: 0, bytesOut: 0, bytesIn: 0, active: 0, refused: 0 };
  run.running = true;
  serverId = Math.floor(Math.random() * 0x7fffffff);

  const channel = new Channel<HttpEvent>();
  channel.onmessage = onEvent;
  try {
    await invoke("http_server_start", {
      serverId,
      options: {
        bind: form.bind,
        httpPorts: form.httpPorts,
        httpsPorts: form.httpsPorts,
        root: form.root,
        upload: form.upload,
        maxUploadMb: Number(form.maxUploadMb) || 1,
        authUser: form.authOn ? form.authUser : "",
        authPass: form.authOn ? form.authPass : "",
        maxConnections: Number(form.maxConnections) || 1,
        certMode: form.certMode,
        certPath: form.certPath,
        keyPath: form.keyPath,
        certPassword: form.certPassword,
      },
      onEvent: channel,
    });
  } catch (e) {
    run.error = String(e);
    run.status = "";
  } finally {
    run.running = false;
    run.listeners = [];
  }
}

export async function stop() {
  try {
    await invoke("http_server_stop", { serverId });
  } catch {
    // ignore
  }
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export function fmtTime(ms: number): string {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

function csvCell(s: string | number | boolean): string {
  const t = String(s);
  return /[",\n\r]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
}

/** The log as CSV, oldest first. */
export function logCsv(): string {
  const head = ["time", "client", "tls", "method", "path", "status", "bytes", "duration_ms", "user", "note"];
  const lines = [head.join(",")];
  for (const r of [...run.rows].reverse()) {
    const iso = new Date(time(r)).toISOString();
    if (r.kind === "req") {
      const e = r.e;
      lines.push(
        [iso, e.client, e.tls, e.method, e.path, e.status, e.bytes, e.durationMs, e.user, e.note].map(csvCell).join(","),
      );
    } else {
      lines.push([iso, r.n.client, "", "", "", "", "", "", "", r.n.message].map(csvCell).join(","));
    }
  }
  return lines.join("\n") + "\n";
}
