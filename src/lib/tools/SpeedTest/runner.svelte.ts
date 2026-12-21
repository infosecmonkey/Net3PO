// Speed test runs and the repeat schedule. Module-level state, so a run or
// a schedule keeps going while you look at other tools.

import { Channel, invoke } from "@tauri-apps/api/core";
import { loadCollection, saveCollection } from "$lib/store";
import { MAX_HISTORY, toEntry, type HistoryEntry, type Server, type SpeedEvent, type SpeedResult } from "./model";

export interface RunOpts {
  servers: Server[];
  seconds: number;
  streams: number;
  capMb: number;
  sourceIp: string;
  expectedDown: number | null;
  expectedUp: number | null;
}

export interface Repeat {
  everyMin: number;
  /** Runs left after the current one; 0 when the last one is running. */
  left: number;
  total: number;
  /** When the next run starts (ms), or 0 while one runs. */
  next: number;
}

export const live = $state({
  running: false,
  phase: "" as "" | "pick" | "latency" | "download" | "upload",
  status: "",
  pings: [] as (number | null)[],
  down: [] as { t: number; mbps: number }[],
  up: [] as { t: number; mbps: number }[],
  loaded: [] as number[],
  gauge: 0,
  result: null as SpeedResult | null,
  error: "",
  repeat: null as Repeat | null,
  history: [] as HistoryEntry[],
  historyLoaded: false,
});

let timer: ReturnType<typeof setTimeout> | null = null;
let repeatOpts: RunOpts | null = null;

export async function loadHistory() {
  if (live.historyLoaded) return;
  try {
    live.history = (await loadCollection<HistoryEntry>("speedtest_history")).items;
  } catch {
    live.history = [];
  }
  live.historyLoaded = true;
}

export async function saveHistory(h: HistoryEntry[]) {
  live.history = h.slice(-MAX_HISTORY);
  await saveCollection("speedtest_history", live.history);
}

function reset() {
  live.phase = "";
  live.status = "";
  live.pings = [];
  live.down = [];
  live.up = [];
  live.loaded = [];
  live.gauge = 0;
  live.error = "";
}

/** Run one test. Resolves with the result, or null on error or cancel. */
export async function runOnce(o: RunOpts): Promise<SpeedResult | null> {
  if (live.running) return null;
  reset();
  live.running = true;
  live.result = null;
  live.phase = o.servers.length > 1 ? "pick" : "latency";
  const ch = new Channel<SpeedEvent>();
  ch.onmessage = (e) => {
    switch (e.type) {
      case "status":
        live.status = e.message;
        break;
      case "picked":
        live.status = `Picked ${e.server.name} (${e.rttMs?.toFixed(1)} ms)`;
        break;
      case "phase":
        live.phase = e.phase;
        live.gauge = 0;
        break;
      case "ping":
        live.pings.push(e.ms);
        break;
      case "sample":
        (e.phase === "download" ? live.down : live.up).push({ t: e.t, mbps: e.mbps });
        if (e.latencyMs !== null) live.loaded.push(e.latencyMs);
        live.gauge = e.mbps;
        break;
    }
  };
  try {
    const r = await invoke<SpeedResult>("speed_run", {
      req: { servers: o.servers, seconds: o.seconds, streams: o.streams, capMb: o.capMb, sourceIp: o.sourceIp, skipUpload: false },
      onEvent: ch,
    });
    live.result = r;
    if (!r.cancelled) {
      await loadHistory();
      await saveHistory([...live.history, toEntry(r, o.expectedDown, o.expectedUp)]);
    }
    return r.cancelled ? null : r;
  } catch (e) {
    live.error = String(e);
    return null;
  } finally {
    live.running = false;
    live.phase = "";
  }
}

/** Stop the current run (the schedule keeps going). */
export function stopRun() {
  void invoke("speed_cancel");
}

/** Stop the schedule and the current run. */
export function stopRepeat() {
  if (timer) clearTimeout(timer);
  timer = null;
  repeatOpts = null;
  live.repeat = null;
  if (live.running) stopRun();
}

async function tick() {
  timer = null;
  const o = repeatOpts;
  const r = live.repeat;
  if (!o || !r) return;
  r.next = 0;
  await runOnce(o);
  // Stopped meanwhile?
  if (!repeatOpts || !live.repeat) return;
  if (live.repeat.left <= 0) {
    live.repeat = null;
    repeatOpts = null;
    return;
  }
  live.repeat.left -= 1;
  live.repeat.next = Date.now() + live.repeat.everyMin * 60_000;
  timer = setTimeout(tick, live.repeat.everyMin * 60_000);
}

/** Run now, then every `everyMin` minutes, `times` runs in total. */
export function startRepeat(o: RunOpts, everyMin: number, times: number) {
  stopRepeat();
  repeatOpts = o;
  live.repeat = { everyMin, left: times - 1, total: times, next: 0 };
  void tick();
}
