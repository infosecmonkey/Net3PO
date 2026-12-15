// Format Validator editor state, kept outside the panel so the text and
// options survive switching tools. Saved to disk only with "Keep results
// between sessions" on.

import { boundedText, pickFields, registerResults, restoreFields } from "$lib/results.svelte";
import type { Format, Options, Transformed } from "./types";

export const fv = $state({
  text: "",
  fileName: "",
  /** "auto" follows detection; otherwise the user's choice. */
  choice: "auto" as Format | "auto",
  detected: "yaml" as Format,
  options: { typeWarnings: true, indentWarnings: true, trailingSpaces: false } as Options,
  /** Spaces per level for pretty-print and conversion; 0 means a tab. */
  indent: 2,
  /** Text before the last Format or Minify, for Undo. */
  undo: null as string | null,
  /** Last conversion output. */
  output: null as (Transformed & { format: Format }) | null,
});

/** Empty editor; options stay. */
export function clearText() {
  fv.text = "";
  fv.fileName = "";
  fv.undo = null;
  fv.output = null;
}

// With "Keep results between sessions" on, the text (up to 512 KB) and the
// options are saved; the conversion output and Undo are not.
registerResults({
  id: "format-validator",
  label: "Format Validator",
  clear: clearText,
  snapshot: () => {
    const text = boundedText(fv.text, 512 * 1024);
    if (!text) return null;
    return { ...pickFields(fv, ["fileName", "choice", "detected", "options", "indent"]), text };
  },
  restore: (d: Record<string, unknown>) => {
    restoreFields(fv, d, ["text", "fileName", "choice", "detected", "options", "indent"]);
  },
});
