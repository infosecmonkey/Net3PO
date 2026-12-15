// Export report for the regex builder: the expression, its flags, the sample
// it was tested against, and the matches with their capture groups.

import type { Block, Report } from "$lib/report/types";
import type { RegexEngine, RegexFlags, RegexResult } from "$lib/tools/types";

/** Longest sample text copied into the report. */
const MAX_SAMPLE_CHARS = 20_000;

export interface RegexExport {
  pattern: string;
  engine: RegexEngine;
  flags: RegexFlags;
  text: string;
  result: RegexResult;
  /** Set when the replacement preview is on. */
  replacement: { with: string; output: string } | null;
}

const ENGINE_LABEL: Record<RegexEngine, string> = {
  standard: "Standard (grep -E, linear time)",
  pcre: "PCRE-style (grep -P)",
};

function flagList(f: RegexFlags): string {
  const on = [
    f.caseInsensitive && "i (ignore case)",
    f.multiline && "m (multiline)",
    f.dotAll && "s (dot matches newline)",
    f.ignoreWhitespace && "x (verbose)",
  ].filter(Boolean);
  return on.length ? on.join(", ") : "none";
}

function clip(s: string): { text: string; clipped: boolean } {
  const cp = [...s];
  return cp.length > MAX_SAMPLE_CHARS
    ? { text: cp.slice(0, MAX_SAMPLE_CHARS).join(""), clipped: true }
    : { text: s, clipped: false };
}

export function buildRegexReport(x: RegexExport): Report {
  const r = x.result;
  const sample = clip(x.text);
  const headers = [
    "#",
    "Match",
    ...r.groupNames.map((n, i) => (n ? `${i + 1} ${n}` : `Group ${i + 1}`)),
  ];
  const rows = r.matches.map((m, i) => [
    String(i + 1),
    m.value,
    ...m.groups.map((g) => g.value ?? "-"),
  ]);
  const matchBlocks: Block[] = rows.length
    ? [{ type: "table", headers, rows }]
    : [{ type: "paragraph", text: "No matches in the sample text." }];
  if (r.truncated) {
    matchBlocks.push({ type: "paragraph", text: `Showing the first ${r.matches.length} of ${r.total} matches.` });
  }
  const sections: Report["sections"] = [
    {
      title: "Expression",
      blocks: [
        { type: "code", text: x.pattern },
        {
          type: "keyValues",
          items: [
            { key: "Engine", value: ENGINE_LABEL[x.engine] },
            { key: "Flags", value: flagList(x.flags) },
            { key: "Matches", value: String(r.total) },
            { key: "Capture groups", value: String(r.groupNames.length) },
          ],
        },
      ],
    },
    { title: "Matches", blocks: matchBlocks },
  ];
  if (x.replacement) {
    sections.push({
      title: "Replacement preview",
      blocks: [
        { type: "keyValues", items: [{ key: "Replace with", value: x.replacement.with }] },
        { type: "code", text: clip(x.replacement.output).text },
      ],
    });
  }
  sections.push({
    title: "Sample text",
    blocks: [
      { type: "code", text: sample.text },
      ...(sample.clipped
        ? [{ type: "paragraph" as const, text: `Sample cut to the first ${MAX_SAMPLE_CHARS.toLocaleString()} characters.` }]
        : []),
    ],
  });
  return {
    title: "Regex",
    subtitle: x.pattern,
    tool: "Regex Builder",
    sections,
  };
}
