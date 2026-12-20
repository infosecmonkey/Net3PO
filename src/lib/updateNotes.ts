// Turns a release body (Markdown from GitHub) into the short "what changed"
// list shown in the update dialog. Plain text only: nothing is rendered as
// HTML, so a release body cannot inject markup into the app.

/** Release bodies put the install instructions after this marker. */
const INSTALL_MARKER = "<!-- install -->";
const MAX_LINES = 60;
const MAX_LINE = 400;

export type NoteLine = { kind: "item" | "heading" | "text"; text: string };

/** Strip the Markdown the release notes use: bold, code ticks, links. */
function plain(s: string): string {
  return s
    .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/\*\*|__|`/g, "")
    .trim()
    .slice(0, MAX_LINE);
}

/** The part of a release body that says what changed, or "" if none is found. */
export function changesSection(body: string): string {
  const text = body.replace(/\r\n?/g, "\n");
  const cut = text.indexOf(INSTALL_MARKER);
  if (cut >= 0) return text.slice(0, cut);
  // Older releases: the first bullet list ("In this release", "What changed
  // in 0.3.6:"), then install text. No list means nothing to show.
  const m = /^(?:[-*] .*\n?)+/m.exec(text);
  return m ? m[0] : "";
}

/** `0.3.8`, `v0.3.8` or `0.3.8-beta.1` as [0, 3, 8], or null. */
export function parseVersion(s: string): number[] | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/.exec(s.trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function newer(a: number[], b: number[]): boolean {
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return false;
}

/**
 * Parse the changes into display lines; leading "What changed" headings are
 * dropped. A release lists the last few versions under `### <version>`
 * headings; with `current` set, versions at or below it are skipped, so the
 * dialog shows only what is new since the installed version. When a single
 * version is left its heading is dropped too.
 */
export function noteLines(body: string, current = ""): NoteLine[] {
  const installed = parseVersion(current);
  const out: NoteLine[] = [];
  let skipping = false;
  let versions = 0;
  for (const raw of changesSection(body).split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    const item = /^[-*] +(.*)$/.exec(line);
    if (/^#{1,6} /.test(line) || (!item && /^\*\*[^*]+\*\*:?$/.test(line))) {
      const t = plain(line.replace(/^#+ /, "")).replace(/:$/, "");
      if (out.length === 0 && !skipping && /^(what changed|in this release)$/i.test(t)) continue;
      const v = parseVersion(t);
      if (v) {
        skipping = installed !== null && !newer(v, installed);
        if (skipping) continue;
        versions++;
      } else if (skipping) {
        continue;
      }
      out.push({ kind: "heading", text: t });
    } else if (skipping) {
      continue;
    } else if (item) {
      out.push({ kind: "item", text: plain(item[1]) });
    } else {
      out.push({ kind: "text", text: plain(line) });
    }
    if (out.length >= MAX_LINES) break;
  }
  const lines = out.filter((l) => l.text);
  if (versions === 1 && lines[0]?.kind === "heading" && parseVersion(lines[0].text)) return lines.slice(1);
  return lines;
}
