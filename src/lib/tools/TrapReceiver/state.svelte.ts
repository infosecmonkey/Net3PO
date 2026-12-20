// SNMP trap receiver state, kept outside the panel so the receiver keeps
// collecting while you use other tools. Types mirror `tools::snmp_trap`.
// v3 passwords and communities live in memory only and are never saved.

import { invoke, Channel } from "@tauri-apps/api/core";
import { registerResults } from "$lib/results.svelte";

export interface Varbind {
  oid: string;
  name: string;
  valueType: string;
  value: string;
}

export interface TrapRecord {
  version: string;
  kind: string;
  community: string;
  user: string;
  securityLevel: string;
  engineId: string;
  trapOid: string;
  trapName: string;
  uptime: number | null;
  enterprise: string;
  agentAddr: string;
  genericTrap: number | null;
  specificTrap: number | null;
  varbinds: Varbind[];
  ok: boolean;
  problem: string;
  acked: boolean;
}

export type TrapEvent =
  | { type: "started"; port: number; ipv6: boolean }
  | { type: "trap"; atMs: number; source: string; record: TrapRecord }
  | { type: "warning"; message: string }
  | { type: "stopped"; received: number; dropped: number };

export interface TrapRow {
  key: number;
  atMs: number;
  source: string;
  record: TrapRecord;
}

export interface V3UserRow {
  id: number;
  name: string;
  authProtocol: string;
  authPassword: string;
  privProtocol: string;
  privPassword: string;
}

export const AUTH_PROTOS = ["none", "md5", "sha", "sha224", "sha256", "sha384", "sha512"];
export const PRIV_PROTOS = ["none", "des", "aes", "aes192", "aes256"];

/** Rows kept; a chatty device cannot grow the list forever. */
export const MAX_ROWS = 2000;

let nextId = 1;
let nextKey = 1;

export const trap = $state({
  port: 162,
  communities: "",
  users: [] as V3UserRow[],

  running: false,
  listenerId: 0,
  status: "",
  error: "",
  warnings: [] as string[],
  rows: [] as TrapRow[],
  received: 0,
  rejected: 0,
  dropped: 0,
});

export function addUser() {
  trap.users = [
    ...trap.users,
    { id: nextId++, name: "", authProtocol: "sha", authPassword: "", privProtocol: "aes", privPassword: "" },
  ];
}

export function removeUser(id: number) {
  trap.users = trap.users.filter((u) => u.id !== id);
}

function onEvent(ev: TrapEvent) {
  switch (ev.type) {
    case "started":
      trap.status = `Listening on UDP ${ev.port} (${ev.ipv6 ? "IPv4 and IPv6" : "IPv4"})`;
      break;
    case "trap":
      trap.received += 1;
      if (!ev.record.ok) trap.rejected += 1;
      trap.rows = [{ key: nextKey++, atMs: ev.atMs, source: ev.source, record: ev.record }, ...trap.rows].slice(0, MAX_ROWS);
      break;
    case "warning":
      if (!trap.warnings.includes(ev.message)) trap.warnings = [...trap.warnings, ev.message];
      break;
    case "stopped":
      trap.dropped += ev.dropped;
      trap.status = `Stopped. ${ev.received} received${ev.dropped ? `, ${ev.dropped} over the rate limit` : ""}.`;
      break;
  }
}

export async function startReceiver() {
  trap.error = "";
  trap.warnings = [];
  trap.status = "";
  trap.running = true;
  trap.listenerId = Math.floor(Math.random() * 0x7fffffff);
  const channel = new Channel<TrapEvent>();
  channel.onmessage = onEvent;
  try {
    await invoke("snmp_trap_start", {
      listenerId: trap.listenerId,
      config: {
        port: Math.floor(Number(trap.port) || 0),
        communities: trap.communities,
        users: trap.users
          .filter((u) => u.name.trim())
          .map((u) => ({
            name: u.name.trim(),
            authProtocol: u.authProtocol,
            authPassword: u.authProtocol === "none" ? "" : u.authPassword,
            privProtocol: u.authProtocol === "none" ? "none" : u.privProtocol,
            privPassword: u.authProtocol === "none" || u.privProtocol === "none" ? "" : u.privPassword,
          })),
      },
      onEvent: channel,
    });
  } catch (e) {
    trap.error = String(e);
    trap.status = "";
  } finally {
    trap.running = false;
  }
}

export async function stopReceiver() {
  try {
    await invoke("snmp_trap_stop", { listenerId: trap.listenerId });
  } catch {
    // ignore
  }
}

export async function sendTestTrap() {
  const first = trap.communities.split(/[\s,;]+/).find((c) => c.length > 0) ?? "";
  try {
    await invoke("snmp_trap_test", { port: Math.floor(Number(trap.port) || 0), community: first });
  } catch (e) {
    trap.error = String(e);
  }
}

export function clearRows() {
  trap.rows = [];
  trap.received = 0;
  trap.rejected = 0;
  trap.dropped = 0;
  trap.warnings = [];
  if (!trap.running) trap.status = "";
}

// With "Keep results between sessions" on, the received traps (without
// communities), the port and the v3 user names and protocols are saved.
// Passwords and accepted communities are never saved.
registerResults({
  id: "trap-receiver",
  label: "SNMP Trap Receiver",
  busy: () => trap.running,
  clear: clearRows,
  snapshot: () => {
    if (trap.rows.length === 0 && trap.users.length === 0) return null;
    return {
      port: trap.port,
      users: trap.users.map((u) => ({ name: u.name, authProtocol: u.authProtocol, privProtocol: u.privProtocol })),
      rows: $state.snapshot(trap.rows).slice(0, 500).map((r) => ({ ...r, record: { ...r.record, community: "" } })),
    };
  },
  restore: (d: Record<string, unknown>) => {
    if (typeof d.port === "number" && d.port > 0 && d.port < 65536) trap.port = d.port;
    if (Array.isArray(d.users)) {
      trap.users = d.users
        .filter((u): u is Record<string, unknown> => !!u && typeof u === "object")
        .slice(0, 32)
        .map((u) => ({
          id: nextId++,
          name: typeof u.name === "string" ? u.name : "",
          authProtocol: AUTH_PROTOS.includes(String(u.authProtocol)) ? String(u.authProtocol) : "sha",
          authPassword: "",
          privProtocol: PRIV_PROTOS.includes(String(u.privProtocol)) ? String(u.privProtocol) : "aes",
          privPassword: "",
        }));
    }
    if (Array.isArray(d.rows)) {
      trap.rows = (d.rows as TrapRow[])
        .filter((r) => r && typeof r.atMs === "number" && r.record && Array.isArray(r.record.varbinds))
        .map((r) => ({ ...r, key: nextKey++ }));
      trap.received = trap.rows.length;
      trap.rejected = trap.rows.filter((r) => !r.record.ok).length;
    }
  },
});

/** `12345` ticks -> `0d 00:02:03` */
export function fmtUptime(t: number | null): string {
  if (t === null) return "";
  const s = Math.floor(t / 100);
  const d = Math.floor(s / 86400);
  const hh = String(Math.floor(s / 3600) % 24).padStart(2, "0");
  const mm = String(Math.floor(s / 60) % 60).padStart(2, "0");
  const ss = String(s % 60).padStart(2, "0");
  return `${d}d ${hh}:${mm}:${ss}`;
}

/** `192.0.2.1:50000` or `[2001:db8::1]:50000` -> address only. */
export function hostOf(source: string): string {
  const m = /^\[(.*)\]:\d+$/.exec(source);
  if (m) return m[1];
  const i = source.lastIndexOf(":");
  return i > 0 && source.indexOf(":") === i ? source.slice(0, i) : source;
}

/** Trap name for display: the MIB name, else the dotted OID. */
export function trapLabel(r: TrapRecord): string {
  if (r.trapName && r.trapName !== r.trapOid) return r.trapName;
  return r.trapOid || (r.problem ? "(not decoded)" : "");
}

export function matchesFilter(row: TrapRow, q: string): boolean {
  if (!q) return true;
  const r = row.record;
  const hay = [
    row.source,
    r.version,
    r.kind,
    r.community,
    r.user,
    r.trapName,
    r.trapOid,
    r.problem,
    r.agentAddr,
    ...r.varbinds.flatMap((v) => [v.name, v.oid, v.value]),
  ]
    .join("\n")
    .toLowerCase();
  return q
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((w) => hay.includes(w));
}
