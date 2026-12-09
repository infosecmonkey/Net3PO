// Obfuscator session: the key, the mapping from original values to their
// replacements, the pasted text and the manual selections. Kept in memory
// only, so it survives switching tools but not quitting the app, and is never
// written to disk.

import type { MappingEntry, RedactKind } from "$lib/report/redact";

export interface Piece {
  text: string;
  kind: RedactKind | null;
}

export interface Obfuscated {
  text: string;
  key: string;
  mapping: MappingEntry[];
  replacements: number;
  emails: number;
  privateKeys: number;
  certificates: number;
  pieces: Piece[] | null;
}

export interface Restored {
  text: string;
  restored: number;
  secretsKept: number;
  unknown: string[];
}

/** A value the user selected: replace every exact occurrence with a token of `kind`. */
export interface ManualRule {
  text: string;
  kind: RedactKind;
}

export const session = $state<{
  key: string;
  mapping: MappingEntry[];
  input: string;
  result: Obfuscated | null;
  reply: string;
  restored: Restored | null;
  manual: ManualRule[];
  keep: string[];
}>({
  key: "",
  mapping: [],
  input: "",
  result: null,
  reply: "",
  restored: null,
  manual: [],
  keep: [],
});

/** Discard the key, the mapping and the selections. The pasted text stays. */
export function resetSession() {
  session.key = "";
  session.mapping = [];
  session.result = null;
  session.restored = null;
  session.manual = [];
  session.keep = [];
}
