// LDAPS tester form and last log, kept outside the panel so they survive
// switching tools. The form (without passwords) is saved locally.

import { loadCollection, saveCollection } from "$lib/store";
import { newest, registerResults, restoreFields } from "$lib/results.svelte";

export type Level = "step" | "ok" | "warn" | "info" | "detail" | "fail";
export type CertFormat = "" | "pem" | "der" | "pkcs12";
export type Scope = "base" | "one" | "sub";

export interface LogLine {
  level: Level;
  text: string;
}

export interface Form {
  host: string;
  port: string;
  starttls: boolean;
  tlsName: string;
  certs: string[];
  certFormat: CertFormat;
  systemRoots: boolean;
  insecure: boolean;
  anonymous: boolean;
  bindDn: string;
  allowEmptyPassword: boolean;
  whoami: boolean;
  search: boolean;
  base: string;
  filter: string;
  scope: Scope;
  attrs: string;
  limit: number;
  timeout: number;
}

export const DEFAULT_FORM: Form = {
  host: "",
  port: "",
  starttls: false,
  tlsName: "",
  certs: [],
  certFormat: "",
  systemRoots: false,
  insecure: false,
  anonymous: false,
  bindDn: "",
  allowEmptyPassword: false,
  whoami: true,
  search: false,
  base: "",
  filter: "",
  scope: "sub",
  attrs: "",
  limit: 5,
  timeout: 10,
};

export const ldaps = $state<{
  form: Form;
  /** Never saved. */
  password: string;
  p12Password: string;
  log: LogLine[];
  running: boolean;
  runId: number;
  result: { ok: boolean; cancelled: boolean; error: string | null; elapsedMs: number } | null;
  /** When the last test started, for the report. */
  startedAt: string;
  loaded: boolean;
}>({
  form: { ...DEFAULT_FORM },
  password: "",
  p12Password: "",
  log: [],
  running: false,
  runId: 0,
  result: null,
  startedAt: "",
  loaded: false,
});

export async function loadForm() {
  if (ldaps.loaded) return;
  try {
    const { items } = await loadCollection<Partial<Form>>("ldaps_settings");
    if (items[0]) ldaps.form = { ...DEFAULT_FORM, ...items[0] };
  } catch {
    // Keep the defaults.
  }
  ldaps.loaded = true;
}

export function saveForm() {
  if (!ldaps.loaded) return;
  saveCollection("ldaps_settings", [$state.snapshot(ldaps.form)]).catch(() => {});
}

/** Back to a blank form: certificates, passwords, log and the saved settings. */
export function clearAll() {
  ldaps.form = { ...DEFAULT_FORM, certs: [] };
  ldaps.password = "";
  ldaps.p12Password = "";
  ldaps.log = [];
  ldaps.result = null;
  ldaps.startedAt = "";
  saveForm();
}

// With "Keep results between sessions" on, the last log (newest 500 lines)
// and its result are saved too. The form has its own collection; passwords
// are never saved.
const MAX_SAVED_LOG = 500;

registerResults({
  id: "ldaps-tester",
  label: "LDAPS Tester",
  busy: () => ldaps.running,
  clear: clearAll,
  snapshot: () => {
    if (!ldaps.log.length && !ldaps.result) return null;
    return {
      log: $state.snapshot(newest(ldaps.log, MAX_SAVED_LOG)),
      result: $state.snapshot(ldaps.result),
      startedAt: ldaps.startedAt,
    };
  },
  restore: (d: Record<string, unknown>) => {
    restoreFields(ldaps, d, ["log", "startedAt"]);
    if (d.result && typeof d.result === "object") ldaps.result = d.result as typeof ldaps.result;
  },
});
