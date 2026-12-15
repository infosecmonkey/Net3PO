// SIP tester state, kept outside the panel so a running reflector, a ping in
// progress and the last results survive switching tools. The REGISTER
// password lives in memory only and is never saved.

import { invoke, Channel } from "@tauri-apps/api/core";
import { ask } from "@tauri-apps/plugin-dialog";
import { registerResults } from "$lib/results.svelte";
import type {
  AlgReport,
  DnsChain,
  Hit,
  PingReport,
  ReflectorEvent,
  RegisterReport,
  ResolvedTarget,
  Transport,
  TryResult,
} from "./types";

export type Tab = "dns" | "ping" | "register" | "alg" | "reflector";

export const ui = $state({ tab: "dns" as Tab });

/** Target shared by the ping, REGISTER and ALG tabs. */
export const target = $state({
  host: "",
  transport: "udp" as Transport,
  port: "5060",
  ignoreTls: false,
});

export const dnsForm = $state({ domain: "", server: "" });
export const pingForm = $state({ count: 4, interval: 1, timeout: 4 });
export const regForm = $state({
  user: "",
  domain: "",
  authUser: "",
  // Memory only.
  password: "",
  expires: 60,
  unregister: true,
  timeout: 4,
});
export const algForm = $state({ sdp: true, timeout: 4 });
export const reflForm = $state({ bind: "0.0.0.0", ports: "5060", udp: true, tcp: true });

export const dns = $state({ busy: false, error: "", result: null as DnsChain | null });
export const ping = $state({
  busy: false,
  error: "",
  tries: [] as TryResult[],
  report: null as PingReport | null,
});
export const reg = $state({ busy: false, error: "", report: null as RegisterReport | null });
export const alg = $state({ busy: false, error: "", report: null as AlgReport | null });

/** Reflector log rows kept; older ones roll off. */
export const MAX_HITS = 500;

export const refl = $state({
  running: false,
  error: "",
  status: "",
  hits: [] as Hit[],
  answered: 0,
});

export function defaultPort(t: Transport): string {
  return t === "tls" ? "5061" : "5060";
}

/** Switch transport, moving the port along when it is still a default. */
export function setTransport(t: Transport) {
  if (target.port === defaultPort(target.transport) || target.port.trim() === "") {
    target.port = defaultPort(t);
  }
  target.transport = t;
}

function portValue(): number | null {
  const n = parseInt(target.port, 10);
  return n > 0 && n < 65536 ? n : null;
}

/** Fill the shared target from a DNS chain row. */
export function useTarget(host: string, port: number, transport: Transport, domain: string) {
  target.host = host;
  target.transport = transport;
  target.port = String(port);
  if (domain && !regForm.domain) regForm.domain = domain;
}

// Public hosts the user agreed to probe this session.
const approved = new Set<string>();

/**
 * Resolve the target and, for a public address, confirm once per host that
 * the user means to send to it.
 */
async function allowed(): Promise<boolean> {
  const r = await invoke<ResolvedTarget>("sip_resolve", {
    target: target.host,
    transport: target.transport,
    port: portValue(),
  });
  if (r.private || approved.has(r.host)) return true;
  const ok = await ask(
    `${r.host} (${r.address}) is a public address. Providers may rate-limit or block unknown sources that send SIP. Send anyway?`,
    { title: "SIP Tester", kind: "warning", okLabel: "Send", cancelLabel: "Cancel" },
  );
  if (ok) approved.add(r.host);
  return ok;
}

export async function runDns() {
  dns.busy = true;
  dns.error = "";
  try {
    dns.result = await invoke<DnsChain>("sip_dns_chain", { domain: dnsForm.domain, server: dnsForm.server });
  } catch (e) {
    dns.error = String(e);
    dns.result = null;
  } finally {
    dns.busy = false;
  }
}

let pingId = 0;

export async function runPing() {
  ping.error = "";
  try {
    if (!(await allowed())) return;
  } catch (e) {
    ping.error = String(e);
    return;
  }
  ping.busy = true;
  ping.tries = [];
  ping.report = null;
  pingId = Math.floor(Math.random() * 0x7fffffff);
  const channel = new Channel<TryResult>();
  channel.onmessage = (t) => {
    ping.tries = [...ping.tries, t];
  };
  try {
    const report = await invoke<PingReport>("sip_ping", {
      id: pingId,
      options: {
        target: target.host,
        transport: target.transport,
        port: portValue(),
        count: Math.round(Number(pingForm.count)) || 1,
        intervalMs: Math.round((Number(pingForm.interval) || 1) * 1000),
        timeoutMs: Math.round((Number(pingForm.timeout) || 4) * 1000),
        ignoreTlsErrors: target.ignoreTls,
      },
      onTry: channel,
    });
    ping.report = report;
    ping.tries = report.tries;
    if (report.error) ping.error = report.error;
  } catch (e) {
    ping.error = String(e);
  } finally {
    ping.busy = false;
  }
}

export async function stopPing() {
  try {
    await invoke("sip_stop", { id: pingId });
  } catch {
    // ignore
  }
}

export async function runRegister() {
  reg.error = "";
  try {
    if (!(await allowed())) return;
  } catch (e) {
    reg.error = String(e);
    return;
  }
  reg.busy = true;
  reg.report = null;
  try {
    reg.report = await invoke<RegisterReport>("sip_register", {
      options: {
        registrar: target.host,
        transport: target.transport,
        port: portValue(),
        user: regForm.user,
        domain: regForm.domain,
        authUser: regForm.authUser,
        password: regForm.password,
        expires: Math.max(0, Math.round(Number(regForm.expires) || 0)),
        unregister: regForm.unregister,
        timeoutMs: Math.round((Number(regForm.timeout) || 4) * 1000),
        ignoreTlsErrors: target.ignoreTls,
      },
    });
  } catch (e) {
    reg.error = String(e);
  } finally {
    reg.busy = false;
  }
}

export async function runAlg() {
  alg.error = "";
  try {
    if (!(await allowed())) return;
  } catch (e) {
    alg.error = String(e);
    return;
  }
  alg.busy = true;
  alg.report = null;
  try {
    alg.report = await invoke<AlgReport>("sip_alg_check", {
      options: {
        target: target.host,
        transport: target.transport,
        port: portValue(),
        timeoutMs: Math.round((Number(algForm.timeout) || 4) * 1000),
        ignoreTlsErrors: target.ignoreTls,
        sdp: algForm.sdp,
      },
    });
  } catch (e) {
    alg.error = String(e);
  } finally {
    alg.busy = false;
  }
}

let reflId = 0;
let hitKey = 0;

function onReflector(ev: ReflectorEvent) {
  switch (ev.type) {
    case "started": {
      const parts = [];
      if (ev.udpPorts.length) parts.push(`UDP ${ev.udpPorts.join(", ")}`);
      if (ev.tcpPorts.length) parts.push(`TCP ${ev.tcpPorts.join(", ")}`);
      refl.status = `Reflecting on ${ev.bind} (${parts.join("; ")})`;
      break;
    }
    case "hit":
      if (ev.action === "answered") refl.answered += 1;
      refl.hits = [{ ...ev, key: ++hitKey }, ...refl.hits].slice(0, MAX_HITS);
      break;
    case "stopped":
      refl.status = "Stopped.";
      break;
  }
}

export async function startReflector() {
  refl.error = "";
  refl.status = "";
  refl.hits = [];
  refl.answered = 0;
  refl.running = true;
  reflId = Math.floor(Math.random() * 0x7fffffff);
  const channel = new Channel<ReflectorEvent>();
  channel.onmessage = onReflector;
  try {
    await invoke("sip_reflector_start", {
      id: reflId,
      bind: reflForm.bind,
      ports: reflForm.ports,
      udp: reflForm.udp,
      tcp: reflForm.tcp,
      onEvent: channel,
    });
  } catch (e) {
    refl.error = String(e);
    refl.status = "";
  } finally {
    refl.running = false;
  }
}

export async function stopReflector() {
  try {
    await invoke("sip_stop", { id: reflId });
  } catch {
    // ignore
  }
}

function clearAll() {
  target.host = "";
  target.transport = "udp";
  target.port = "5060";
  target.ignoreTls = false;
  dnsForm.domain = "";
  dnsForm.server = "";
  regForm.user = "";
  regForm.domain = "";
  regForm.authUser = "";
  regForm.password = "";
  dns.result = null;
  dns.error = "";
  ping.tries = [];
  ping.report = null;
  ping.error = "";
  reg.report = null;
  reg.error = "";
  alg.report = null;
  alg.error = "";
  refl.hits = [];
}

// Kept between sessions when the setting is on: the target, DNS, ping and
// ALG results. Never the password, and never REGISTER results (a digest
// response with its nonce would allow an offline password guess).
registerResults({
  id: "sip-tester",
  label: "SIP Tester",
  busy: () => ping.busy || reg.busy || alg.busy || dns.busy || refl.running,
  clear: clearAll,
  snapshot: () => {
    if (!target.host && !dnsForm.domain && !dns.result && !ping.report && !alg.report) return null;
    return {
      target: { host: target.host, transport: target.transport, port: target.port },
      dnsForm: $state.snapshot(dnsForm),
      dns: $state.snapshot(dns.result),
      ping: $state.snapshot(ping.report),
      alg: $state.snapshot(alg.report),
    };
  },
  restore: (d: Record<string, unknown>) => {
    const t = d.target as Record<string, unknown> | undefined;
    if (t && typeof t === "object") {
      if (typeof t.host === "string") target.host = t.host;
      if (t.transport === "udp" || t.transport === "tcp" || t.transport === "tls") target.transport = t.transport;
      if (typeof t.port === "string") target.port = t.port;
    }
    const f = d.dnsForm as Record<string, unknown> | undefined;
    if (f && typeof f === "object") {
      if (typeof f.domain === "string") dnsForm.domain = f.domain;
      if (typeof f.server === "string") dnsForm.server = f.server;
    }
    if (d.dns && typeof d.dns === "object") dns.result = d.dns as DnsChain;
    if (d.ping && typeof d.ping === "object") {
      ping.report = d.ping as PingReport;
      ping.tries = Array.isArray(ping.report.tries) ? ping.report.tries : [];
    }
    if (d.alg && typeof d.alg === "object") alg.report = d.alg as AlgReport;
  },
});

export function fmtMs(v: number | null | undefined): string {
  if (v === null || v === undefined) return "-";
  return v < 10 ? v.toFixed(2) : v < 100 ? v.toFixed(1) : v.toFixed(0);
}

export function fmtTime(ms: number): string {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
}

export function statusClass(s: number | null): string {
  if (s === null) return "s0";
  if (s >= 500) return "s5";
  if (s >= 400) return "s4";
  if (s >= 300) return "s3";
  if (s >= 200) return "s2";
  return "s1";
}
