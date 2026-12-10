// Format Validator editor state, kept outside the panel so the text and
// options survive switching tools. Nothing is saved to disk.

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
