// Refresh the IEEE MAC vendor snapshot embedded in builds:
// src-tauri/oui/ieee-oui.csv.gz (Registry, Assignment, Organization Name)
// and src-tauri/oui/ieee-oui.date (IEEE Last-Modified, YYYY-MM-DD).
//
// IEEE refuses GitHub's build machines (HTTP 418), so release builds embed
// this committed snapshot instead of fetching. Run it from a normal
// connection before a release: `pnpm oui:snapshot`.

import { mkdirSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const outDir = path.join(root, "src-tauri", "oui");
const URLS = [
  "https://standards-oui.ieee.org/oui/oui.csv",
  "https://standards-oui.ieee.org/oui28/mam.csv",
  "https://standards-oui.ieee.org/oui36/oui36.csv",
];
const MIN = { "MA-L": 20000, "MA-M": 1000, "MA-S": 1000 };

/** Split one CSV line, honouring quotes and "" escapes. */
function fields(line) {
  const out = [];
  let cur = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (c === '"') quoted = false;
      else cur += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") {
      out.push(cur);
      cur = "";
    } else cur += c;
  }
  out.push(cur);
  return out;
}

const cell = (v) => (/[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
function httpDate(v) {
  const p = (v ?? "").split(/\s+/);
  const m = MONTHS.indexOf(p[2]) + 1;
  if (!m || !p[1] || !p[3]) return "";
  return `${p[3]}-${String(m).padStart(2, "0")}-${p[1].padStart(2, "0")}`;
}

const lines = ["Registry,Assignment,Organization Name"];
const counts = { "MA-L": 0, "MA-M": 0, "MA-S": 0 };
let date = "";
for (const url of URLS) {
  const res = await fetch(url, { headers: { "User-Agent": "Net3PO-snapshot" } });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  const d = httpDate(res.headers.get("last-modified"));
  if (d > date) date = d;
  const text = await res.text();
  // Records may hold quoted newlines in the address column; only the first
  // three columns are kept, so join physical lines until quotes balance.
  let buf = "";
  for (const raw of text.split(/\r?\n/)) {
    buf = buf ? `${buf}\n${raw}` : raw;
    if ((buf.match(/"/g)?.length ?? 0) % 2) continue;
    const f = fields(buf);
    buf = "";
    const reg = f[0]?.trim();
    if (!(reg in counts)) continue;
    const asg = f[1]?.trim() ?? "";
    const org = (f[2] ?? "").replace(/\s+/g, " ").trim();
    if (!/^[0-9A-Fa-f]+$/.test(asg) || !org) continue;
    counts[reg]++;
    lines.push([reg, asg.toUpperCase(), org].map(cell).join(","));
  }
}
for (const [k, min] of Object.entries(MIN)) {
  if (counts[k] < min) throw new Error(`only ${counts[k]} ${k} rows; IEEE data looks incomplete, snapshot not written`);
}
mkdirSync(outDir, { recursive: true });
// gzip with mtime 0 so the same data gives the same bytes.
writeFileSync(path.join(outDir, "ieee-oui.csv.gz"), gzipSync(lines.join("\n") + "\n", { level: 9 }));
writeFileSync(path.join(outDir, "ieee-oui.date"), `${date}\n`);
console.log(`snapshot: MA-L ${counts["MA-L"]}, MA-M ${counts["MA-M"]}, MA-S ${counts["MA-S"]}, IEEE date ${date || "unknown"}`);
