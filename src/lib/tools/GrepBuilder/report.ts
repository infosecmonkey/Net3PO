// Export report for the grep builder: the command and a plain reading of
// every pattern and option that went into it.

import type { Report } from "$lib/report/types";
import type { BuiltCommand, GrepMode, GrepOptions, GrepPreview, GrepTarget } from "$lib/tools/types";

const MODE: Record<GrepMode, string> = {
  basic: "Basic regular expressions (-G, BRE, grep default)",
  extended: "Extended regular expressions (-E, ERE)",
  perl: "Perl-compatible (-P, PCRE: lookaround and backreferences)",
  fixed: "Fixed strings (-F, no regex)",
};

const TARGET: Record<GrepTarget, string> = {
  gnu: "GNU grep (Linux)",
  bsd: "BSD grep (macOS)",
};

/** What each enabled option does, in command-line order. */
function optionLines(o: GrepOptions): { key: string; value: string }[] {
  const out: { key: string; value: string }[] = [];
  const add = (on: boolean, key: string, value: string) => on && out.push({ key, value });
  add(o.ignoreCase, "-i", "ignore case");
  add(o.word, "-w", "match whole words only");
  add(o.lineMatch, "-x", "the pattern must match the whole line");
  add(o.onlyMatching, "-o", "print only the matched part of each line");
  add(o.lineNumber, "-n", "prefix each line with its line number");
  add(o.count, "-c", "print a count of matching lines per file");
  add(o.filesWithMatches, "-l", "print only the names of files with a match");
  add(o.recursive, "-r", "search folders recursively");
  add(o.skipBinary, "-I", "skip binary files");
  add(o.color, "--color=auto", "highlight matches when writing to a terminal");
  add(o.filename === "always", "-H", "always print the file name");
  add(o.filename === "never", "-h", "never print the file name");
  add(o.before > 0, `-B ${o.before}`, `${o.before} line${o.before === 1 ? "" : "s"} of context before each match`);
  add(o.after > 0, `-A ${o.after}`, `${o.after} line${o.after === 1 ? "" : "s"} of context after each match`);
  add(o.context > 0, `-C ${o.context}`, `${o.context} line${o.context === 1 ? "" : "s"} of context around each match`);
  add(!!o.include.trim(), "--include", `only files matching ${o.include.trim()}`);
  add(!!o.exclude.trim(), "--exclude", `skip files matching ${o.exclude.trim()}`);
  add(!!o.excludeDir.trim(), "--exclude-dir", `skip folders matching ${o.excludeDir.trim()}`);
  return out;
}

export function buildGrepReport(o: GrepOptions, built: BuiltCommand, preview: GrepPreview | null): Report {
  const conds = o.conditions.filter((c) => c.pattern.length > 0);
  const matchCount = conds.filter((c) => !c.exclude).length;
  const opts = optionLines(o);
  const logic =
    matchCount > 1
      ? o.combine === "all"
        ? "Keeps lines that match every Match pattern (AND)."
        : "Keeps lines that match any Match pattern (OR)."
      : matchCount === 1
        ? "Keeps lines that match the Match pattern."
        : "No Match pattern; every line is a candidate.";
  const excl = conds.some((c) => c.exclude) ? " Lines matching an Exclude pattern are dropped (grep -v)." : "";
  const sections: Report["sections"] = [
    {
      title: "Command",
      blocks: [
        { type: "code", text: built.command },
        {
          type: "keyValues",
          items: [
            { key: "Mode", value: MODE[o.mode] },
            { key: "Target", value: TARGET[o.target] },
            { key: "Stages", value: built.stages > 1 ? `${built.stages} grep commands in a pipeline` : "one grep command" },
            { key: "Files or paths", value: o.paths.length ? o.paths.join(" ") : "none (reads standard input)" },
          ],
        },
        ...built.warnings.map((w) => ({ type: "paragraph" as const, text: `Warning: ${w}` })),
      ],
    },
    {
      title: "Patterns",
      subtitle: logic + excl,
      blocks: conds.length
        ? [{ type: "table", headers: ["Role", "Pattern"], rows: conds.map((c) => [c.exclude ? "Exclude" : "Match", c.pattern]) }]
        : [{ type: "paragraph", text: "No patterns." }],
    },
    {
      title: "Options",
      blocks: opts.length ? [{ type: "keyValues", items: opts }] : [{ type: "paragraph", text: "No extra options." }],
    },
  ];
  if (preview) {
    sections.push({
      title: "Preview against the sample",
      blocks: [
        {
          type: "paragraph",
          text: `${preview.linesKept} of ${preview.linesTotal} sample line${preview.linesTotal === 1 ? "" : "s"} kept. -o, -c, -l and context are not simulated.`,
        },
      ],
    });
  }
  return {
    title: "grep command",
    subtitle: built.command,
    tool: "Grep Builder",
    sections,
  };
}
