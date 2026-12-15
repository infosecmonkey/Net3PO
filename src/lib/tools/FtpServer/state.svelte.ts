// FTP server state, kept outside the panel so the server keeps logging while
// you use other tools. Types mirror `tools::ftp_server::commands`.

import { invoke, Channel } from "@tauri-apps/api/core";

export type Access = "readOnly" | "writeOnly" | "readWrite";

export const ACCESS_LABELS: Record<Access, string> = {
  readOnly: "Read-only (download)",
  writeOnly: "Write-only (drop box)",
  readWrite: "Read-write",
};

export interface LocalAddress {
  name: string;
  ip: string;
}

export type FtpEvent =
  | {
      type: "started";
      listening: string[];
      root: string;
      access: string;
      anonymous: boolean;
      user: string;
      passiveRange: string;
    }
  | { type: "connected"; session: number; client: string }
  | { type: "disconnected"; session: number; client: string; reason: string }
  | { type: "login"; session: number; client: string; user: string; ok: boolean; message: string }
  | {
      type: "transferStart";
      id: number;
      session: number;
      client: string;
      user: string;
      direction: string;
      path: string;
    }
  | { type: "transferProgress"; id: number; bytes: number }
  | { type: "transferEnd"; id: number; bytes: number; ok: boolean; durationMs: number; message: string }
  | {
      type: "action";
      session: number;
      client: string;
      user: string;
      action: string;
      path: string;
      ok: boolean;
      message: string;
    }
  | { type: "warning"; message: string }
  | { type: "stopped" };

export type RowStatus = "ok" | "fail" | "active" | "info" | "warn";

export interface LogRow {
  key: number;
  time: number;
  client: string;
  user: string;
  event: string;
  detail: string;
  bytes: number | null;
  durationMs: number | null;
  status: RowStatus;
  message: string;
  transferId: number | null;
}

/** Rows kept; a noisy client cannot grow the log forever. */
export const MAX_ROWS = 1000;

export const ftp = $state({
  // Settings. Real defaults use selectOnFocus in the panel.
  bind: "",
  ports: "2121",
  root: "",
  username: "",
  // Held in memory only while the app runs; never saved.
  password: "",
  anonymous: false,
  access: "readOnly" as Access,
  passiveRange: "50000-50100",
  passiveAddress: "",
  maxUploadMb: 0,
  maxSessions: 10,
  idleTimeoutSecs: 300,

  addresses: [] as LocalAddress[],

  running: false,
  serverId: 0,
  error: "",
  status: "",
  /** What the running (or last) server was started with, for the export. */
  listening: [] as string[],
  ranRoot: "",
  ranAccess: "",
  ranUser: "",
  ranAnonymous: false,
  ranPassive: "",
  rows: [] as LogRow[],
  sessions: 0,
});

let nextKey = 1;
const sessionUsers = new Map<number, string>();

function push(row: Omit<LogRow, "key" | "time">) {
  ftp.rows = [{ ...row, key: nextKey++, time: Date.now() }, ...ftp.rows].slice(0, MAX_ROWS);
}

function findTransfer(id: number): LogRow | undefined {
  return ftp.rows.find((r) => r.transferId === id);
}

function onEvent(ev: FtpEvent) {
  switch (ev.type) {
    case "started":
      ftp.listening = ev.listening;
      ftp.ranRoot = ev.root;
      ftp.ranAccess = ev.access;
      ftp.ranUser = ev.user;
      ftp.ranAnonymous = ev.anonymous;
      ftp.ranPassive = ev.passiveRange;
      ftp.status = `Serving ${ev.root} on TCP ${ev.listening.join(", ")} (${ev.access})`;
      break;
    case "connected":
      ftp.sessions += 1;
      push({ client: ev.client, user: "", event: "connect", detail: `session ${ev.session}`, bytes: null, durationMs: null, status: "info", message: "", transferId: null });
      break;
    case "disconnected":
      ftp.sessions = Math.max(0, ftp.sessions - 1);
      push({ client: ev.client, user: sessionUsers.get(ev.session) ?? "", event: "disconnect", detail: `session ${ev.session}`, bytes: null, durationMs: null, status: "info", message: ev.reason, transferId: null });
      sessionUsers.delete(ev.session);
      break;
    case "login":
      if (ev.ok) sessionUsers.set(ev.session, ev.user);
      push({ client: ev.client, user: ev.user, event: ev.ok ? "login" : "login failed", detail: "", bytes: null, durationMs: null, status: ev.ok ? "ok" : "fail", message: ev.message, transferId: null });
      break;
    case "transferStart":
      push({ client: ev.client, user: ev.user, event: ev.direction, detail: ev.path, bytes: 0, durationMs: null, status: "active", message: "", transferId: ev.id });
      break;
    case "transferProgress": {
      const r = findTransfer(ev.id);
      if (r) r.bytes = ev.bytes;
      break;
    }
    case "transferEnd": {
      const r = findTransfer(ev.id);
      if (r) {
        r.bytes = ev.bytes;
        r.durationMs = ev.durationMs;
        r.status = ev.ok ? "ok" : "fail";
        r.message = ev.message;
      }
      break;
    }
    case "action":
      push({ client: ev.client, user: ev.user, event: ev.action, detail: ev.path, bytes: null, durationMs: null, status: ev.ok ? "ok" : "fail", message: ev.message, transferId: null });
      break;
    case "warning":
      push({ client: "", user: "", event: "warning", detail: "", bytes: null, durationMs: null, status: "warn", message: ev.message, transferId: null });
      break;
    case "stopped":
      ftp.status = "Stopped.";
      break;
  }
}

export async function loadAddresses() {
  try {
    ftp.addresses = await invoke<LocalAddress[]>("ftp_local_addresses");
  } catch {
    ftp.addresses = [];
  }
}

export async function startServer() {
  if (ftp.root.trim().length === 0) {
    ftp.error = "Choose a folder to serve first.";
    return;
  }
  ftp.error = "";
  ftp.status = "";
  ftp.rows = [];
  ftp.sessions = 0;
  sessionUsers.clear();
  ftp.running = true;
  ftp.serverId = Math.floor(Math.random() * 0x7fffffff);

  const channel = new Channel<FtpEvent>();
  channel.onmessage = onEvent;
  try {
    await invoke("ftp_start", {
      serverId: ftp.serverId,
      config: {
        bind: ftp.bind,
        ports: ftp.ports,
        root: ftp.root,
        username: ftp.username.trim(),
        password: ftp.password,
        anonymous: ftp.anonymous,
        access: ftp.access,
        passiveRange: ftp.passiveRange,
        passiveAddress: ftp.passiveAddress.trim(),
        maxUploadMb: Math.max(0, Math.floor(Number(ftp.maxUploadMb) || 0)),
        maxSessions: Math.floor(Number(ftp.maxSessions) || 0),
        idleTimeoutSecs: Math.floor(Number(ftp.idleTimeoutSecs) || 0),
      },
      onEvent: channel,
    });
  } catch (e) {
    ftp.error = String(e);
    ftp.status = "";
  } finally {
    ftp.running = false;
    ftp.sessions = 0;
  }
}

export async function stopServer() {
  try {
    await invoke("ftp_stop", { serverId: ftp.serverId });
  } catch {
    // ignore
  }
}

/** Host and port to show in the example client commands. */
export function exampleTarget(): { host: string; port: string } {
  let host = ftp.bind;
  if (!host) {
    const v4 = ftp.addresses.find((a) => !a.ip.includes(":") && !a.ip.startsWith("127."));
    host = v4?.ip ?? "<this-host-ip>";
  }
  const first = ftp.listening[0]?.split(":").pop() ?? ftp.ports.split(/[\s,]+/).find((p) => p.length > 0) ?? "21";
  return { host: host.includes(":") ? `[${host}]` : host, port: first };
}

export function fmtBytes(n: number | null): string {
  if (n === null) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

export function fmtDuration(ms: number | null): string {
  if (ms === null) return "";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

export function fmtTime(ms: number): string {
  return new Date(ms).toLocaleTimeString();
}
