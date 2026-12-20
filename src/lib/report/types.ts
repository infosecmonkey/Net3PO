// Report model sent to the Rust renderers. Mirrors `report::core` in Rust.

export type ReportSeverity = "pass" | "info" | "warn" | "fail";
export type ReportFormat = "html" | "pdf" | "markdown" | "text";

export interface KeyValue {
  key: string;
  value: string;
}

export interface Finding {
  severity: ReportSeverity;
  category?: string;
  title: string;
  detail?: string;
}

export interface DiffLine {
  kind: "context" | "add" | "del" | "hunk";
  text: string;
}

export interface NoteEntry {
  heading: string;
  text: string;
}

export type Block =
  | { type: "paragraph"; text: string }
  | { type: "keyValues"; items: KeyValue[] }
  | { type: "table"; headers: string[]; rows: string[][] }
  | { type: "findings"; items: Finding[] }
  | { type: "code"; text: string }
  | { type: "diff"; lines: DiffLine[] }
  | { type: "notes"; items: NoteEntry[] }
  /** A graph: self-contained SVG (empty for raster pictures) and base64 PNG. */
  | { type: "chart"; title: string; svg: string; png: string; width: number; height: number };

export interface Section {
  title: string;
  subtitle?: string;
  blocks: Block[];
}

export interface Report {
  title: string;
  subtitle?: string;
  generated?: string;
  tool?: string;
  sections: Section[];
}
