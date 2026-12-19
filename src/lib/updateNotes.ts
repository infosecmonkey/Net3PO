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

/** Parse the changes into display lines; leading "What changed" headings are dropped. */
export function noteLines(body: string): NoteLine[] {
  const out: NoteLine[] = [];
  for (const raw of changesSection(body).split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    const item = /^[-*] +(.*)$/.exec(line);
    if (item) {
      out.push({ kind: "item", text: plain(item[1]) });
    } else if (/^#{1,6} /.test(line) || /^\*\*[^*]+\*\*:?$/.test(line)) {
      const t = plain(line.replace(/^#+ /, "")).replace(/:$/, "");
      if (out.length === 0 && /^(what changed|in this release)$/i.test(t)) continue;
      out.push({ kind: "heading", text: t });
    } else {
      out.push({ kind: "text", text: plain(line) });
    }
    if (out.length >= MAX_LINES) break;
  }
  return out.filter((l) => l.text);
}
