// Obfuscator session: the key, the mapping from original values to their
// replacements, the pasted text and the manual selections. Kept in memory,
// so it survives switching tools. With "Keep results between sessions" on,
// part of it is saved so a reply can be restored after a restart: the key,
// the mapping without secret values, the selections that are not secrets,
// and the reply. The pasted text and the output are never saved.

import type { MappingEntry, RedactKind } from "$lib/report/redact";
import { registerResults, restoreFields } from "$lib/results.svelte";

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

/** Discard everything: the text, the output, the reply and the whole mapping. */
export function clearAll() {
  resetSession();
  session.input = "";
  session.reply = "";
}

registerResults({
  id: "obfuscator",
  label: "Obfuscator",
  clear: clearAll,
  snapshot: () => {
    if (!session.mapping.length && !session.manual.length && !session.keep.length && !session.reply) return null;
    return {
      key: session.key,
      // A secret's original is dropped: its entry keeps the token, so numbering
      // continues and the token is never reused for another value.
      mapping: session.mapping.map((m) => (m.kind === "secret" ? { ...m, original: m.token } : { ...m })),
      manual: session.manual.filter((m) => m.kind !== "secret").map((m) => ({ ...m })),
      keep: [...session.keep],
      reply: session.reply,
    };
  },
  restore: (d: Record<string, unknown>) => {
    restoreFields(session, d, ["key", "reply", "keep"]);
    if (Array.isArray(d.mapping)) {
      session.mapping = (d.mapping as MappingEntry[]).filter(
        (m) => m && typeof m.original === "string" && typeof m.token === "string" && typeof m.kind === "string",
      );
    }
    if (Array.isArray(d.manual)) {
      session.manual = (d.manual as ManualRule[]).filter((m) => m && typeof m.text === "string" && m.kind !== "secret");
    }
    session.keep = session.keep.filter((k) => typeof k === "string");
  },
});
