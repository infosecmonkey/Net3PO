// Data-driven description of a vendor command builder (Cisco IOS, Cisco FTD,
// PAN-OS). Each area lists its form fields; the keys match the camelCase
// fields of the Rust input structs in `tools::vendor_builder::core`, and the
// Rust side does all validation and command generation.

import type { Collection } from "$lib/store";

export type Values = Record<string, string | boolean>;

export interface Option {
  value: string;
  label: string;
}

interface Shown {
  /** Only shown for these platform values. */
  platforms?: string[];
  /** Only shown while this returns true. */
  when?: (v: Values) => boolean;
}

export type Field =
  | ({ type: "text"; key: string; label: string; placeholder?: string; default?: string; small?: boolean } & Shown)
  | ({ type: "select"; key: string; label: string; options: Option[]; default: string; small?: boolean } & Shown)
  | ({ type: "check"; key: string; label: string; default?: boolean } & Shown)
  | ({ type: "heading"; label: string } & Shown);

/** A short note; plain text with `code` in backticks. */
export type Hint = string | { text: string; platforms: string[] };

export interface Warn {
  when: (v: Values, platform: string) => boolean;
  text: string;
}

export interface Area {
  id: string;
  label: string;
  /** One-line description; `code` in backticks. */
  help: string;
  /** The FortiOS command(s) this area replaces, one per line. */
  forti: string;
  hints: Hint[];
  fields: Field[];
  warns?: Warn[];
  /** Default title for Save for later. */
  title: (v: Values) => string;
}

export interface VendorSpec {
  id: string;
  name: string;
  sub: string;
  /** Tauri command that builds this vendor's commands. */
  command: string;
  collection: Collection;
  /** Save .txt default file name prefix. */
  filePrefix: string;
  /** Vendor-wide platform selector, sent to every area as `platform`. */
  platform?: { label: string; options: Option[]; default: string };
  areas: Area[];
}

export function visible(f: Field, v: Values, platform: string): boolean {
  if (f.platforms && !f.platforms.includes(platform)) return false;
  return f.when ? f.when(v) : true;
}

export function hintText(h: Hint, platform: string): string | null {
  if (typeof h === "string") return h;
  return h.platforms.includes(platform) ? h.text : null;
}

/** Split text on backticks into plain and code runs. */
export function segments(text: string): { code: boolean; text: string }[] {
  return text
    .split("`")
    .map((t, i) => ({ code: i % 2 === 1, text: t }))
    .filter((s) => s.text !== "");
}

export function defaults(area: Area): Values {
  const v: Values = {};
  for (const f of area.fields) {
    if (f.type === "heading") continue;
    if (f.type === "check") v[f.key] = f.default ?? false;
    else v[f.key] = f.default ?? "";
  }
  return v;
}

/** Join the truthy parts with spaces, for save titles. */
export const join = (...parts: (string | boolean | undefined | null)[]) =>
  parts.filter((p) => typeof p === "string" && p !== "").join(" ");
