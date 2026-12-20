// Recognizes what a piece of selected text is (an IP, a MAC, a domain...) so
// the Send To menu can offer only the tools that take it. Pure functions, no
// Svelte or Tauri imports.

export type ValueKind =
  | "ipv4"
  | "ipv6"
  | "cidr4"
  | "cidr6"
  | "mac"
  | "domain"
  | "url"
  | "email"
  | "hash"
  | "epoch"
  | "asn"
  | "text";

/** One thing found in a selection. */
export interface Value {
  kind: ValueKind;
  value: string;
  /** A port that came with an address ("10.0.0.1:443", a URL). */
  port?: number;
}

export const KIND_LABEL: Record<ValueKind, string> = {
  ipv4: "IPv4 address",
  ipv6: "IPv6 address",
  cidr4: "IPv4 network",
  cidr6: "IPv6 network",
  mac: "MAC address",
  domain: "Domain",
  url: "URL",
  email: "Email address",
  hash: "Hash",
  epoch: "Timestamp",
  asn: "AS number",
  text: "Text",
};

/** Longest selection handed to a tool as text. */
export const MAX_TEXT = 200_000;
/** Longest selection that is checked for a single value. */
const MAX_VALUE = 2048;

/** Undo common defanging: hxxp, [.], (.), [:], [@]. */
export function refang(s: string): string {
  return s
    .replace(/^hxxp(s?):\/\//i, "http$1://")
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/gi, ".")
    .replace(/\[:\]/g, ":")
    .replace(/\[@\]|\[at\]/gi, "@");
}

/** Strip quotes, brackets and sentence punctuation around a value. */
function trimValue(s: string): string {
  let t = s.trim();
  for (let i = 0; i < 4; i++) {
    const before = t;
    t = t.replace(/^[("'<{`]+/, "").replace(/[)"'>}`,;!?]+$/, "");
    // A trailing dot ends a sentence and a trailing colon ends a label, but
    // "2001:db8::" is a whole IPv6 address.
    if (!isIpv6(t)) t = t.replace(/[.:]+$/, "");
    if (t === before) break;
  }
  return t;
}

export function isIpv4(s: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  return !!m && m.slice(1).every((o) => Number(o) <= 255 && (o === "0" || !o.startsWith("0")));
}

export function isIpv6(s: string): boolean {
  if (!s.includes(":") || !/^[0-9a-f:.]+$/i.test(s) || s.length > 45) return false;
  const halves = s.split("::");
  if (halves.length > 2) return false;
  const groups = (h: string) => (h === "" ? [] : h.split(":"));
  const parts = [...groups(halves[0]), ...(halves.length === 2 ? groups(halves[1]) : [])];
  let width = 0;
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    if (i === parts.length - 1 && p.includes(".")) {
      if (!isIpv4(p)) return false;
      width += 2;
    } else if (/^[0-9a-f]{1,4}$/i.test(p)) {
      width += 1;
    } else {
      return false;
    }
  }
  return halves.length === 2 ? width < 8 : width === 8;
}

function isDomain(s: string): boolean {
  if (s.length > 253 || !s.includes(".")) return false;
  const labels = s.replace(/\.$/, "").split(".");
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,63}$/i.test(tld) && !/^xn--[a-z0-9-]{1,59}$/i.test(tld)) return false;
  return labels.every((l) => /^(?!-)[a-z0-9_-]{1,63}(?<!-)$/i.test(l));
}

function macValue(s: string): string | null {
  const hex = /^[0-9a-f]{2}([:-])[0-9a-f]{2}(\1[0-9a-f]{2}){4}$/i.test(s)
    ? s.replace(/[:-]/g, "")
    : /^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/i.test(s)
      ? s.replace(/\./g, "")
      : /^[0-9a-f]{12}$/i.test(s)
        ? s
        : null;
  if (!hex) return null;
  return hex.toLowerCase().match(/../g)!.join(":");
}

function port(p: string | undefined): number | undefined {
  if (p === undefined) return undefined;
  const n = Number(p);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : undefined;
}

/** A host from a URL or host:port, as an ip or domain value. */
function hostValue(host: string, p?: number): Value | null {
  const h = host.replace(/^\[|\]$/g, "");
  if (isIpv4(h)) return { kind: "ipv4", value: h, port: p };
  if (isIpv6(h)) return { kind: "ipv6", value: h, port: p };
  if (isDomain(h)) return { kind: "domain", value: h.replace(/\.$/, "").toLowerCase(), port: p };
  return null;
}

/**
 * Everything a selection could be, most specific first. A URL also yields its
 * host and an email its domain. Text is always last, for tools that take any
 * text.
 */
export function classify(selection: string): Value[] {
  const out: Value[] = [];
  const raw = selection.length > MAX_TEXT ? selection.slice(0, MAX_TEXT) : selection;
  const text = raw.replace(/\r\n?/g, "\n");
  if (!text.trim()) return out;

  const s = trimValue(refang(text));
  if (s && s.length <= MAX_VALUE && !/\s/.test(s)) {
    out.push(...single(s));
  }
  out.push({ kind: "text", value: text });
  return out;
}

function single(s: string): Value[] {
  // URL
  const url = /^(https?|ftp|ldaps?):\/\/([^/?#\s]+)/i.exec(s);
  if (url) {
    const out: Value[] = [{ kind: "url", value: s }];
    try {
      const u = new URL(s);
      const h = hostValue(u.hostname, port(u.port || undefined));
      if (h) out.push(h);
    } catch {
      // Not a URL the browser accepts; keep the URL value only.
    }
    return out;
  }
  // Email
  const email = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@([^@\s]+)$/i.exec(s);
  if (email) {
    const d = hostValue(email[1]);
    return d?.kind === "domain" ? [{ kind: "email", value: s }, d] : [];
  }
  // CIDR
  const cidr = /^([^/]+)\/(\d{1,3})$/.exec(s);
  if (cidr) {
    const len = Number(cidr[2]);
    if (isIpv4(cidr[1]) && len <= 32) return [{ kind: "cidr4", value: s }, { kind: "ipv4", value: cidr[1] }];
    if (isIpv6(cidr[1]) && len <= 128) return [{ kind: "cidr6", value: s.toLowerCase() }, { kind: "ipv6", value: cidr[1] }];
    return [];
  }
  // Address with a port: 10.0.0.1:443, [2001:db8::1]:443, host.example.com:8443
  const v6port = /^\[([0-9a-f:.]+)\](?::(\d{1,5}))?$/i.exec(s);
  if (v6port) {
    const h = hostValue(v6port[1], port(v6port[2]));
    return h ? [h] : [];
  }
  if (isIpv4(s)) return [{ kind: "ipv4", value: s }];
  if (isIpv6(s)) return [{ kind: "ipv6", value: s }];
  // Link-local with a zone: fe80::1%en0
  const zone = /^([0-9a-f:.]+)%[\w.-]{1,32}$/i.exec(s);
  if (zone && isIpv6(zone[1])) return [{ kind: "ipv6", value: s }];
  const mac = macValue(s);
  if (mac) return [{ kind: "mac", value: mac }];
  const hostPort = /^([^:]+):(\d{1,5})$/.exec(s);
  if (hostPort) {
    const h = hostValue(hostPort[1], port(hostPort[2]));
    return h ? [h] : [];
  }
  const asn = /^AS(\d{1,10})$/i.exec(s);
  if (asn && Number(asn[1]) <= 4294967295) return [{ kind: "asn", value: `AS${Number(asn[1])}` }];
  if (/^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i.test(s)) return [{ kind: "hash", value: s.toLowerCase() }];
  // Unix time in seconds (2001 to 2286), milliseconds or microseconds.
  if (/^(\d{10}|\d{13}|\d{16})(\.\d+)?$/.test(s)) return [{ kind: "epoch", value: s }];
  if (isDomain(s)) return [{ kind: "domain", value: s.replace(/\.$/, "").toLowerCase() }];
  return [];
}
