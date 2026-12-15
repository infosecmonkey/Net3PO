// Tool results kept between sessions ("Keep results between sessions" in
// Settings, off by default).
//
// Each tool registers {id, label, snapshot, restore, clear}. A tool whose
// state lives in a module store registers once from that module; a tool
// whose state lives in its panel registers while the panel is mounted
// (`onDestroy(registerResults(...))`), and its data is parked here while it
// is closed. Snapshots must be small and must never hold passwords, SNMP
// communities, keys or other secrets.
//
// With the setting on, snapshots are saved (debounced) to the "tool_results"
// collection in the app data folder and restored at the next launch. With it
// off nothing is saved and panels behave as before.

import { invoke } from "@tauri-apps/api/core";
import { untrack } from "svelte";
import { loadCollection, saveCollection } from "$lib/store";
import { saveSettings, settings } from "$lib/settings.svelte";

export interface ResultsEntry<T = unknown> {
  /** Stable key in the saved file. */
  id: string;
  /** Tool name, for messages. */
  label: string;
  /** What to save: bounded, without secrets. Null when there is nothing to keep. */
  snapshot(): T | null;
  /** Apply saved data. It comes from disk, so check its shape. */
  restore(data: T): void;
  /** Back to a blank tool: inputs, results, logs. */
  clear(): void;
  /** True while a run is active; a global clear skips the tool. */
  busy?(): boolean;
}

interface SavedItem {
  id: string;
  data: unknown;
}

/** Wait after the last change before writing. */
const SAVE_DELAY_MS = 1500;
/** Largest saved file; the store itself refuses more than 5 MB. */
const MAX_TOTAL_BYTES = 3 * 1024 * 1024;

const live = new Map<string, ResultsEntry>();
/** Data for tools that are not loaded or not mounted, by id. */
let parked: Record<string, unknown> = {};
let lastSaved = "";
let timer: ReturnType<typeof setTimeout> | undefined;
let started = false;
/** Set on quit, so no write lands after the file was cleared. */
let frozen = false;

export const results = $state({
  /** Saved data has been read (or the setting is off). */
  loaded: false,
  /** Bumped when tools register or unregister, so the save effect re-runs. */
  version: 0,
  error: "",
});

export function keepEnabled(): boolean {
  return settings.value.keepResults;
}

/**
 * Register a tool. Saved data for it, if any, is restored right away.
 * Returns an unregister function that parks the tool's current data (when
 * the setting is on), for panels that register while mounted.
 */
export function registerResults<T>(entry: ResultsEntry<T>): () => void {
  const e = entry as ResultsEntry;
  live.set(e.id, e);
  // Panels register while they initialize; keep this out of any reaction.
  untrack(() => {
    if (e.id in parked) {
      const data = parked[e.id];
      delete parked[e.id];
      safeRestore(e, data);
    }
    results.version++;
  });
  return () => {
    if (live.get(e.id) !== e) return;
    if (keepEnabled()) {
      const s = safeSnapshot(e);
      if (s !== null) parked[e.id] = s;
    }
    live.delete(e.id);
    results.version++;
  };
}

function safeRestore(e: ResultsEntry, data: unknown) {
  try {
    if (data !== null && typeof data === "object") e.restore(data);
  } catch {
    // Bad saved data: start blank.
  }
}

function safeSnapshot(e: ResultsEntry): unknown {
  try {
    return e.snapshot();
  } catch {
    return null;
  }
}

function collect(): SavedItem[] {
  const all: Record<string, unknown> = { ...parked };
  for (const e of live.values()) {
    const s = safeSnapshot(e);
    if (s === null) delete all[e.id];
    else all[e.id] = s;
  }
  return Object.keys(all)
    .sort()
    .map((id) => ({ id, data: all[id] }));
}

/** True when there is anything to keep or clear. */
export function hasResults(): boolean {
  return collect().length > 0;
}

async function write(items: SavedItem[], json: string) {
  if (frozen) return;
  if (json.length > MAX_TOTAL_BYTES) {
    results.error = `Saved results are too large (${Math.round(json.length / 1024)} KB); clear some tools.`;
    return;
  }
  try {
    await saveCollection("tool_results", items);
    lastSaved = json;
    results.error = "";
  } catch (e) {
    results.error = `Could not save results: ${e}`;
  }
}

/** Write pending changes now, for quit. */
export async function flushResults() {
  clearTimeout(timer);
  if (frozen || !results.loaded || !keepEnabled()) return;
  const items = collect();
  const json = JSON.stringify(items);
  if (json !== lastSaved) await write(items, json);
}

/** Read the saved results and start saving changes. Call once, after settings load. */
export async function initResults() {
  if (started) return;
  started = true;
  void invoke("quit_guard_set", { enabled: keepEnabled() }).catch(() => {});
  if (keepEnabled()) {
    try {
      const { items } = await loadCollection<SavedItem>("tool_results");
      for (const it of items) {
        if (!it || typeof it.id !== "string" || it.data === null || typeof it.data !== "object") continue;
        const e = live.get(it.id);
        if (e) {
          if (!e.busy?.()) safeRestore(e, it.data);
        } else {
          parked[it.id] = it.data;
        }
      }
      lastSaved = JSON.stringify(collect());
    } catch (e) {
      results.error = `Could not read saved results: ${e}`;
    }
  }
  results.loaded = true;

  $effect.root(() => {
    $effect(() => {
      if (!results.loaded || !settings.value.keepResults) return;
      void results.version;
      // Reading every snapshot here makes the effect track the tool state.
      const items = collect();
      const json = JSON.stringify(items);
      clearTimeout(timer);
      if (json === lastSaved) return;
      timer = setTimeout(() => void write(items, json), SAVE_DELAY_MS);
    });
  });
}

/** Turn "Keep results between sessions" on or off. Off deletes the saved file. */
export async function setKeepResults(on: boolean) {
  settings.value.keepResults = on;
  await saveSettings();
  void invoke("quit_guard_set", { enabled: on }).catch(() => {});
  if (!on) {
    clearTimeout(timer);
    parked = {};
    await eraseSaved();
  } else {
    await flushResults();
  }
}

async function eraseSaved() {
  try {
    await saveCollection("tool_results", []);
    lastSaved = "[]";
    results.error = "";
  } catch (e) {
    results.error = `Could not clear saved results: ${e}`;
  }
}

/** For "Clear and quit": delete the saved file and stop saving. */
export async function eraseForQuit() {
  clearTimeout(timer);
  parked = {};
  await eraseSaved();
  frozen = true;
}

/** For "Keep and quit": write what is pending and stop saving. */
export async function saveForQuit() {
  await flushResults();
  frozen = true;
}

/**
 * Clear every registered tool and the saved file. Tools that are running
 * are left alone; their labels are returned.
 */
export async function clearAllResults(): Promise<string[]> {
  const skipped: string[] = [];
  for (const e of live.values()) {
    if (e.busy?.()) {
      skipped.push(e.label);
      continue;
    }
    try {
      e.clear();
    } catch {
      // Keep going.
    }
  }
  parked = {};
  clearTimeout(timer);
  if (!keepEnabled()) {
    // Nothing is saved while the setting is off.
  } else if (skipped.length) {
    // Running tools keep their data; save just those.
    await flushResults();
  } else {
    await eraseSaved();
  }
  results.version++;
  return skipped;
}

// ------------------------------------------------------------------ helpers

/** Copy `keys` from saved `data` into `target` where the type matches the current value. */
export function restoreFields<T extends object>(target: T, data: unknown, keys: readonly (keyof T)[]) {
  if (!data || typeof data !== "object") return;
  const d = data as Record<string, unknown>;
  for (const k of keys) {
    const v = d[k as string];
    const cur = target[k] as unknown;
    if (v === undefined) continue;
    const ok = Array.isArray(cur) ? Array.isArray(v) : typeof v === typeof cur;
    if (ok) target[k] = v as T[keyof T];
  }
}

/** Plain copy of `keys` from `src`, for a snapshot. */
export function pickFields<T extends object, K extends keyof T>(src: T, keys: readonly K[]): Pick<T, K> {
  const out = {} as Pick<T, K>;
  for (const k of keys) out[k] = $state.snapshot(src[k]) as T[K];
  return out;
}

/** The newest `max` items. */
export function newest<T>(list: readonly T[], max: number): T[] {
  return list.length > max ? list.slice(-max) : [...list];
}

/** Text up to `max` characters; longer text is not saved at all. */
export function boundedText(s: string, max = 256 * 1024): string {
  return s.length > max ? "" : s;
}

/** Null when `value` matches `blank` (a tool at its defaults has nothing to keep). */
export function unlessBlank<T>(value: T, blank: T): T | null {
  return JSON.stringify(value) === JSON.stringify(blank) ? null : value;
}
