// Serial console sessions. Kept at module level, not in the panel, so they
// keep running (and keep their scrollback) while you switch tools.

import { Channel, invoke } from "@tauri-apps/api/core";
import { loadCollection, saveCollection } from "$lib/store";

export type Parity = "none" | "even" | "odd";
export type Flow = "none" | "hardware" | "software";
export type Newline = "cr" | "lf" | "crlf";

export interface SerialSettings {
  baud: number;
  dataBits: number;
  parity: Parity;
  stopBits: number;
  flow: Flow;
}

export interface PortEntry {
  path: string;
  kind: "usb" | "pci" | "bluetooth" | "other";
  vid: number | null;
  pid: number | null;
  manufacturer: string | null;
  product: string | null;
  serialNumber: string | null;
  chipset: string | null;
  aliases: string[];
}

/** Last used settings for one port, saved locally. */
export interface SavedPort {
  path: string;
  settings: SerialSettings;
  newline: Newline;
  echo: boolean;
}

export const BAUDS = [1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600];
export const MIN_BAUD = 50;
export const MAX_BAUD = 4_000_000;

export const DEFAULT_SETTINGS: SerialSettings = {
  baud: 9600,
  dataBits: 8,
  parity: "none",
  stopBits: 1,
  flow: "none",
};

export const PRESETS: { label: string; settings: SerialSettings }[] = [
  { label: "9600 8N1 (Cisco, Juniper, Palo Alto, most FortiGate models)", settings: { ...DEFAULT_SETTINGS } },
  { label: "115200 8N1 (some FortiGate models, Linux boards, U-Boot)", settings: { ...DEFAULT_SETTINGS, baud: 115200 } },
];

type SerialEvent =
  | { type: "data"; b64: string }
  | { type: "logStopped"; reason: string }
  | { type: "closed"; reason: string };

export interface SerialTab {
  key: number;
  session: number;
  path: string;
  title: string;
  summary: string;
  status: "open" | "closed";
  reason: string;
  newline: Newline;
  echo: boolean;
  dtr: boolean;
  rts: boolean;
  /** RTS is driven by the UART (RTS/CTS flow control). */
  rtsLocked: boolean;
  logPath: string | null;
  logError: string;
}

/** Scrollback kept per session for redrawing after a tool switch. */
const MAX_BUFFER = 2 * 1024 * 1024;
/** Largest write the backend accepts in one call. */
const MAX_WRITE = 64 * 1024;

export const serial = $state<{
  tabs: SerialTab[];
  active: number | null;
  saved: SavedPort[];
}>({ tabs: [], active: null, saved: [] });

let nextKey = 1;
let savedLoaded = false;
const buffers = new Map<number, { chunks: Uint8Array[]; bytes: number }>();
const sinks = new Map<number, (data: Uint8Array) => void>();
const encoder = new TextEncoder();

function decodeB64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function record(key: number, data: Uint8Array) {
  let b = buffers.get(key);
  if (!b) {
    b = { chunks: [], bytes: 0 };
    buffers.set(key, b);
  }
  b.chunks.push(data);
  b.bytes += data.length;
  while (b.bytes > MAX_BUFFER && b.chunks.length > 1) {
    b.bytes -= b.chunks.shift()!.length;
  }
  sinks.get(key)?.(data);
}

function tab(key: number): SerialTab | undefined {
  return serial.tabs.find((t) => t.key === key);
}

export function validateSettings(s: SerialSettings): string | null {
  if (!Number.isInteger(s.baud) || s.baud < MIN_BAUD || s.baud > MAX_BAUD) {
    return `Baud rate must be a whole number from ${MIN_BAUD} to ${MAX_BAUD}.`;
  }
  if (![5, 6, 7, 8].includes(s.dataBits)) return "Data bits must be 5 to 8.";
  if (![1, 2].includes(s.stopBits)) return "Stop bits must be 1 or 2.";
  return null;
}

export function summary(s: SerialSettings): string {
  return `${s.baud} ${s.dataBits}${s.parity[0].toUpperCase()}${s.stopBits}`;
}

export async function loadSaved() {
  if (savedLoaded) return;
  const l = await loadCollection<SavedPort>("serial_settings");
  serial.saved = l.items.filter((x) => x && typeof x.path === "string" && x.settings);
  savedLoaded = true;
}

export function savedFor(path: string): SavedPort | undefined {
  return serial.saved.find((s) => s.path === path);
}

async function remember(entry: SavedPort) {
  serial.saved = [entry, ...serial.saved.filter((s) => s.path !== entry.path)].slice(0, 200);
  await saveCollection("serial_settings", $state.snapshot(serial.saved));
}

/** Open a port in a new tab and make it active. */
export async function open(port: PortEntry, settings: SerialSettings, newline: Newline, echo: boolean) {
  const key = nextKey++;
  const channel = new Channel<SerialEvent>();
  channel.onmessage = (ev) => {
    if (ev.type === "data") {
      record(key, decodeB64(ev.b64));
      return;
    }
    const t = tab(key);
    if (ev.type === "logStopped") {
      if (t) {
        t.logPath = null;
        t.logError = `Logging stopped: ${ev.reason}`;
      }
      return;
    }
    record(key, encoder.encode(`\r\n\x1b[2m[${ev.reason}]\x1b[0m\r\n`));
    if (t) {
      t.status = "closed";
      t.reason = ev.reason;
      t.logPath = null;
    }
  };
  const opened = await invoke<{ session: number; summary: string }>("serial_open", {
    path: port.path,
    settings,
    onEvent: channel,
  });
  const name = port.path.replace(/^\/dev\/(cu\.)?/, "");
  serial.tabs.push({
    key,
    session: opened.session,
    path: port.path,
    title: name,
    summary: opened.summary,
    status: "open",
    reason: "",
    newline,
    echo,
    dtr: true,
    rts: settings.flow !== "hardware",
    rtsLocked: settings.flow === "hardware",
    logPath: null,
    logError: "",
  });
  serial.active = key;
  await remember({ path: port.path, settings: { ...settings }, newline, echo }).catch(() => {});
}

/** Save the per-tab terminal options for the port. */
export async function rememberTab(t: SerialTab, settings?: SerialSettings) {
  const prev = savedFor(t.path);
  const s = settings ?? prev?.settings;
  if (!s) return;
  await remember({ path: t.path, settings: { ...s }, newline: t.newline, echo: t.echo }).catch(() => {});
}

/** Terminal keystrokes: apply the newline mode and local echo, then send. */
export async function input(key: number, data: string) {
  const t = tab(key);
  if (!t || t.status !== "open") return;
  const nl = t.newline === "cr" ? "\r" : t.newline === "lf" ? "\n" : "\r\n";
  const out = data.replace(/\r/g, nl);
  if (t.echo) {
    record(key, encoder.encode(data.replace(/\r/g, "\r\n")));
  }
  for (let i = 0; i < out.length; i += MAX_WRITE / 4) {
    await invoke("serial_write", { session: t.session, data: out.slice(i, i + MAX_WRITE / 4) });
  }
}

export async function sendBreak(key: number) {
  const t = tab(key);
  if (t?.status === "open") await invoke("serial_break", { session: t.session });
}

export async function setLines(key: number, dtr?: boolean, rts?: boolean) {
  const t = tab(key);
  if (!t || t.status !== "open") return;
  await invoke("serial_set_lines", { session: t.session, dtr: dtr ?? null, rts: rts ?? null });
  if (dtr !== undefined) t.dtr = dtr;
  if (rts !== undefined) t.rts = rts;
}

export async function startLog(key: number, path: string, timestamps: boolean) {
  const t = tab(key);
  if (!t || t.status !== "open") return;
  await invoke("serial_log_start", { session: t.session, path, timestamps });
  t.logPath = path;
  t.logError = "";
}

export async function stopLog(key: number) {
  const t = tab(key);
  if (!t) return;
  if (t.status === "open") await invoke("serial_log_stop", { session: t.session }).catch(() => {});
  t.logPath = null;
}

export async function disconnect(key: number) {
  const t = tab(key);
  if (t?.status === "open") await invoke("serial_close", { session: t.session }).catch(() => {});
}

/** Close a tab and its session. */
export async function closeTab(key: number) {
  await disconnect(key);
  serial.tabs = serial.tabs.filter((x) => x.key !== key);
  buffers.delete(key);
  sinks.delete(key);
  if (serial.active === key) serial.active = serial.tabs.at(-1)?.key ?? null;
}

/** Forget the scrollback, for Clear screen. */
export function clearBuffer(key: number) {
  buffers.delete(key);
}

/** Attach a terminal: returns the scrollback to replay, then streams new data. */
export function attach(key: number, sink: (data: Uint8Array) => void): Uint8Array[] {
  sinks.set(key, sink);
  return buffers.get(key)?.chunks ?? [];
}

/** Detach a terminal, only if `sink` is still the current one. */
export function detach(key: number, sink: (data: Uint8Array) => void) {
  if (sinks.get(key) === sink) sinks.delete(key);
}

export function isOpen(path: string): boolean {
  return serial.tabs.some((t) => t.path === path && t.status === "open");
}

/** Panel form state, kept here so it survives tool switches. */
export const form = $state<{
  selected: string | null;
  settings: SerialSettings;
  newline: Newline;
  echo: boolean;
  logStamps: boolean;
}>({ selected: null, settings: { ...DEFAULT_SETTINGS }, newline: "cr", echo: false, logStamps: true });
