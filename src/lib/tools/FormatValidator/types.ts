// Types mirroring `tools::format_validator::core` in Rust.

export type Format = "yaml" | "json" | "jsonc" | "toml" | "xml" | "csv" | "tsv" | "ini" | "env";
export type Severity = "error" | "warning" | "info";

export interface Issue {
  severity: Severity;
  line: number;
  column: number;
  message: string;
  rule: string;
}

export interface SummaryItem {
  label: string;
  value: string;
}

export interface Validation {
  format: Format;
  valid: boolean;
  errors: number;
  warnings: number;
  issues: Issue[];
  truncated: boolean;
  summary: SummaryItem[];
  outline: string[];
  outlineLabel: string;
  lines: number;
}

export interface Options {
  typeWarnings: boolean;
  indentWarnings: boolean;
  trailingSpaces: boolean;
}

export interface Transformed {
  text: string;
  note: string | null;
}

export interface OpenedFile {
  name: string;
  text: string;
  format: Format;
  lossy: boolean;
}

export const FORMATS: { id: Format; label: string; ext: string }[] = [
  { id: "yaml", label: "YAML", ext: "yaml" },
  { id: "json", label: "JSON", ext: "json" },
  { id: "jsonc", label: "JSON with comments", ext: "jsonc" },
  { id: "toml", label: "TOML", ext: "toml" },
  { id: "xml", label: "XML", ext: "xml" },
  { id: "csv", label: "CSV", ext: "csv" },
  { id: "tsv", label: "TSV", ext: "tsv" },
  { id: "ini", label: "INI", ext: "ini" },
  { id: "env", label: ".env", ext: "env" },
];

export function formatLabel(f: Format): string {
  return FORMATS.find((x) => x.id === f)?.label ?? f;
}

/** Formats that can be pretty-printed in place. */
export const PRETTY: Format[] = ["yaml", "json", "jsonc", "toml", "xml"];
/** Formats that can be minified. */
export const MINIFY: Format[] = ["json", "jsonc", "xml"];
/** Conversion sources and their targets. */
export const CONVERT: Partial<Record<Format, Format[]>> = {
  yaml: ["json", "toml", "csv", "tsv"],
  json: ["yaml", "toml", "csv", "tsv"],
  jsonc: ["yaml", "toml", "json", "csv", "tsv"],
  toml: ["json", "yaml"],
  csv: ["json", "yaml"],
  tsv: ["json", "yaml"],
  xml: ["json", "yaml"],
};
