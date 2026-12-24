// Types mirroring `tools::ua_parser`, grouping, CSV and the export report.

import type { Report, Section } from "$lib/report/types";

export interface UaInfo {
  browser: string;
  browserVersion: string;
  engine: string;
  engineVersion: string;
  os: string;
  osVersion: string;
  arch: string;
  device: string;
  vendor: string;
  model: string;
  category: string;
  agent: string;
  agentVersion: string;
  flagged: boolean;
  notes: string[];
}

export interface Hints {
  brands: [string, string][];
  platform: string;
  platformVersion: string;
  mobile: boolean | null;
  model: string;
  arch: string;
  bitness: string;
}

export interface Entry {
  ua: string;
  count: number;
  line: number;
  cut: boolean;
  info: UaInfo;
}

export interface Analysis {
  entries: Entry[];
  hints: Hints | null;
  requests: number;
  skipped: number;
  source: string;
  truncated: boolean;
  notes: string[];
  error: string | null;
}

export const CATEGORY_LABEL: Record<string, string> = {
  browser: "Browser",
  app: "App or in-app browser",
  search: "Search crawler",
  ai: "AI crawler",
  seo: "SEO crawler",
  preview: "Link preview",
  monitoring: "Monitoring",
  headless: "Headless browser",
  library: "HTTP library or tool",
  system: "OS service",
  scanner: "Security scanner",
  attack: "Attack payload",
  bot: "Other bot",
  unknown: "Unknown",
};

export const CATEGORY_ORDER = Object.keys(CATEGORY_LABEL);

export const DEVICE_LABEL: Record<string, string> = {
  desktop: "Desktop",
  mobile: "Mobile",
  tablet: "Tablet",
  tv: "TV",
  console: "Console",
  wearable: "Wearable",
  bot: "Bot or tool",
  unknown: "Unknown",
};

export const catLabel = (c: string) => CATEGORY_LABEL[c] ?? c;
export const devLabel = (d: string) => DEVICE_LABEL[d] ?? d;

const join = (a: string, b: string) => (a && b ? `${a} ${b}` : a || "");

/** The client in one phrase: the bot or tool, else the browser. */
export function clientName(i: UaInfo): string {
  if (i.agent) return join(i.agent, i.agentVersion);
  return join(i.browser, i.browserVersion) || "Unidentified";
}

export const osName = (i: UaInfo) => join(i.os, i.osVersion);
export const browserName = (i: UaInfo) => join(i.browser, i.browserVersion);
export const deviceName = (i: UaInfo) => [devLabel(i.device), i.vendor, i.model].filter(Boolean).join(", ");

export type GroupKey = "category" | "browser" | "os" | "device";

/** Value of a group for one entry. */
export function groupValue(e: Entry, key: GroupKey): string {
  const i = e.info;
  switch (key) {
    case "category":
      return catLabel(i.category);
    case "browser":
      return i.agent || i.browser || "Unidentified";
    case "os":
      return i.os || "Unknown";
    case "device":
      return devLabel(i.device);
  }
}

/** Requests per value of `key`, most first. */
export function countBy(entries: Entry[], key: GroupKey): { value: string; count: number }[] {
  const m = new Map<string, number>();
  for (const e of entries) {
    const v = groupValue(e, key);
    m.set(v, (m.get(v) ?? 0) + e.count);
  }
  return [...m.entries()].map(([value, count]) => ({ value, count })).sort((a, b) => b.count - a.count || a.value.localeCompare(b.value));
}

function csvCell(v: unknown): string {
  const s = v === null || v === undefined ? "" : String(v);
  // Quote, and neutralize spreadsheet formulas.
  const safe = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
  return /[",\n\r]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

export function toCsv(entries: Entry[]): string {
  const head = ["count", "category", "flagged", "agent", "browser", "browser_version", "engine", "os", "os_version", "arch", "device", "vendor", "model", "first_line", "user_agent", "notes"];
  const rows = [head.join(",")];
  for (const e of entries) {
    const i = e.info;
    rows.push(
      [e.count, i.category, i.flagged ? "yes" : "", join(i.agent, i.agentVersion), i.browser, i.browserVersion, i.engine, i.os, i.osVersion, i.arch, i.device, i.vendor, i.model, e.line, e.ua, i.notes.join(" | ")]
        .map(csvCell)
        .join(","),
    );
  }
  return rows.join("\n") + "\n";
}

function detailRows(i: UaInfo): { key: string; value: string }[] {
  return [
    { key: "Category", value: catLabel(i.category) + (i.flagged ? " (flagged)" : "") },
    { key: "Bot or tool", value: join(i.agent, i.agentVersion) },
    { key: "Browser", value: browserName(i) },
    { key: "Engine", value: join(i.engine, i.engineVersion) },
    { key: "Operating system", value: osName(i) },
    { key: "Architecture", value: i.arch },
    { key: "Device", value: deviceName(i) },
  ].filter((r) => r.value);
}

export { detailRows };

export function buildReport(a: Analysis, shown: Entry[]): Report {
  const sections: Section[] = [];
  if (shown.length === 1) {
    const e = shown[0];
    sections.push({
      title: "User-Agent",
      blocks: [
        { type: "code", text: e.ua },
        { type: "keyValues", items: detailRows(e.info) },
        ...(e.info.notes.length
          ? [{ type: "findings" as const, items: e.info.notes.map((n) => ({ severity: (e.info.flagged ? "warn" : "info") as "warn" | "info", title: n })) }]
          : []),
      ],
    });
  } else {
    const summary = (key: GroupKey, title: string): Section => ({
      title,
      blocks: [{ type: "table", headers: [title.replace("By ", ""), "Requests"], rows: countBy(shown, key).map((r) => [r.value, String(r.count)]) }],
    });
    sections.push(summary("category", "By category"), summary("browser", "By client"), summary("os", "By operating system"), summary("device", "By device"));
    const flagged = shown.filter((e) => e.info.flagged);
    if (flagged.length) {
      sections.push({
        title: `Flagged (${flagged.length})`,
        blocks: [
          {
            type: "table",
            headers: ["Requests", "Client", "User-Agent"],
            rows: flagged.map((e) => [String(e.count), clientName(e.info), e.ua]),
          },
        ],
      });
    }
    sections.push({
      title: `User-Agents (${shown.length})`,
      blocks: [
        {
          type: "table",
          headers: ["Requests", "Category", "Client", "OS", "Device", "User-Agent"],
          rows: shown.slice(0, 2000).map((e) => [String(e.count), catLabel(e.info.category), clientName(e.info), osName(e.info), deviceName(e.info), e.ua]),
        },
      ],
    });
  }
  sections.push({
    title: "About these results",
    blocks: [
      {
        type: "paragraph",
        text: "Parsed offline with built-in rules. A User-Agent is set by the client and can claim anything, so names here are claims; verify crawlers by reverse DNS before trusting them.",
      },
    ],
  });
  const total = shown.reduce((s, e) => s + e.count, 0);
  return {
    title: "User-Agent analysis",
    subtitle: shown.length === 1 ? clientName(shown[0].info) : `${total} request${total === 1 ? "" : "s"}, ${shown.length} distinct User-Agents${a.source ? `, read as ${a.source}` : ""}`,
    tool: "User-Agent Parser",
    sections,
  };
}
