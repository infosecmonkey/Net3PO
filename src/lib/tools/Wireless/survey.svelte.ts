// Wi-Fi site survey state, kept outside the panel so a survey in progress
// survives switching tools. Types mirror `tools::wifi_survey::core`.

export type Band = "2.4" | "5" | "6";

export interface Reading {
  bssid: string;
  ssid: string;
  rssiDbm: number;
  noiseDbm: number | null;
  band: Band;
  channel: number;
  widthMhz: number;
  lowChannel: number;
  highChannel: number;
  connected: boolean;
}

export interface LinkReading {
  ssid: string | null;
  bssid: string | null;
  rssiDbm: number | null;
  noiseDbm: number | null;
  txRateMbps: number | null;
  channel: number | null;
}

export interface Sample {
  x: number;
  y: number;
  atMs: number;
  readings: Reading[];
  link: LinkReading | null;
}

export interface Plan {
  name: string;
  /** data: URL, or empty for a blank grid. */
  image: string;
  width: number;
  height: number;
}

export interface Scale {
  /** Plan pixels per metre; 0 when not set. */
  pxPerM: number;
  unit: "m" | "ft";
}

export interface SurveyFile {
  version: number;
  name: string;
  plan: Plan;
  scale: Scale;
  samples: Sample[];
  notes: string;
}

export type Metric = "signal" | "snr" | "noise" | "apCount" | "coChannel" | "secondSignal" | "txRate";

export interface MetricDef {
  label: string;
  unit: string;
  /** Colour scale ends: `lo` is drawn worst unless `lowerBetter`. */
  lo: number;
  hi: number;
  /** Default requirement. */
  threshold: number;
  lowerBetter?: boolean;
  help: string;
}

export const METRICS: Record<Metric, MetricDef> = {
  signal: { label: "Signal", unit: "dBm", lo: -90, hi: -30, threshold: -67, help: "Strongest matching AP. -67 dBm is the usual target for voice and video." },
  snr: { label: "SNR", unit: "dB", lo: 0, hi: 45, threshold: 25, help: "Strongest matching AP above the noise floor (-95 dBm assumed when the OS reports no noise)." },
  noise: { label: "Noise floor", unit: "dBm", lo: -100, hi: -70, threshold: -85, lowerBetter: true, help: "Reported noise floor. Only macOS reports noise; other systems leave this empty." },
  apCount: { label: "APs heard", unit: "APs", lo: 0, hi: 5, threshold: 2, help: "Matching APs at -75 dBm or better. Two or more lets clients roam without gaps." },
  coChannel: { label: "Co-channel APs", unit: "APs", lo: 0, hi: 5, threshold: 1, lowerBetter: true, help: "Other APs at -85 dBm or better on the strongest AP's channels. They share airtime with it." },
  secondSignal: { label: "Second AP", unit: "dBm", lo: -90, hi: -50, threshold: -75, help: "Second strongest matching AP, for roaming overlap. -75 dBm or better is a common target." },
  txRate: { label: "Link rate", unit: "Mbps", lo: 0, hi: 1200, threshold: 100, help: "Transmit rate of this computer's connection at each point." },
};

export const FILE_VERSION = 1;
export const M_PER_FT = 0.3048;

class Survey {
  name = $state("");
  plan = $state.raw<Plan | null>(null);
  scale = $state.raw<Scale>({ pxPerM: 0, unit: "m" });
  samples = $state.raw<Sample[]>([]);
  notes = $state("");
  /** Unsaved changes since the last open or save. */
  dirty = $state(false);

  load(f: SurveyFile) {
    this.name = f.name;
    this.plan = f.plan;
    this.scale = { pxPerM: f.scale.pxPerM || 0, unit: f.scale.unit === "ft" ? "ft" : "m" };
    this.samples = f.samples;
    this.notes = f.notes ?? "";
    this.dirty = false;
  }

  file(): SurveyFile | null {
    if (!this.plan) return null;
    return { version: FILE_VERSION, name: this.name, plan: this.plan, scale: this.scale, samples: this.samples, notes: this.notes };
  }

  clear() {
    this.name = "";
    this.plan = null;
    this.scale = { pxPerM: 0, unit: "m" };
    this.samples = [];
    this.notes = "";
    this.dirty = false;
  }
}

export const survey = new Survey();

/** Combine several scans at one point: readings averaged per BSSID. */
export function mergeScans(scans: { readings: Reading[]; link: LinkReading | null }[]): { readings: Reading[]; link: LinkReading | null } {
  if (scans.length === 1) return scans[0];
  const by = new Map<string, { r: Reading; sum: number; n: number }>();
  for (const s of scans) {
    for (const r of s.readings) {
      const k = r.bssid || `${r.band}-${r.channel}-${r.ssid}-${r.widthMhz}`;
      const e = by.get(k);
      if (e) {
        e.sum += r.rssiDbm;
        e.n += 1;
      } else by.set(k, { r, sum: r.rssiDbm, n: 1 });
    }
  }
  const readings = [...by.values()].map((e) => ({ ...e.r, rssiDbm: Math.round(e.sum / e.n) }));
  readings.sort((a, b) => b.rssiDbm - a.rssiDbm);
  return { readings, link: scans[scans.length - 1].link };
}

/** Red (bad) through yellow to green (good); `t` in 0..1. */
const STOPS: [number, number, number][] = [
  [215, 48, 31],
  [252, 141, 89],
  [254, 224, 139],
  [145, 207, 96],
  [26, 152, 80],
];

export function ramp(t: number): [number, number, number] {
  const c = Math.min(1, Math.max(0, t)) * (STOPS.length - 1);
  const i = Math.min(STOPS.length - 2, Math.floor(c));
  const f = c - i;
  const a = STOPS[i];
  const b = STOPS[i + 1];
  return [a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f, a[2] + (b[2] - a[2]) * f];
}

/** Position of `v` on a metric's colour scale, 0 worst to 1 best. */
export function goodness(def: MetricDef, v: number): number {
  const t = (v - def.lo) / (def.hi - def.lo);
  return def.lowerBetter ? 1 - t : t;
}
