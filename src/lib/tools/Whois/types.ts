// Shapes returned by the whois_lookup command (camelCase from Rust).

export interface RdapContact {
  handle: string;
  name: string;
  roles: string[];
  emails: string[];
  phones: string[];
}

export interface RdapEvent {
  action: string;
  date: string;
}

export interface Registration {
  object: string;
  handle: string;
  name: string;
  status: string[];
  events: RdapEvent[];
  registered: string;
  expires: string;
  lastChanged: string;
  nameservers: string[];
  dnssec: boolean | null;
  registrar: string;
  registrarIanaId: string;
  owner: string;
  country: string;
  range: string;
  abuse: RdapContact[];
  contacts: RdapContact[];
  remarks: string[];
  relatedUrl: string;
}

export interface RdapNetwork {
  handle: string;
  name: string;
  range: string;
  cidrs: string[];
  country: string;
  netType: string;
  owner: string;
  abuse: RdapContact[];
  registered: string;
  lastChanged: string;
}

export interface Roa {
  origin: string;
  prefix: string;
  maxLength: number | null;
  validity: string;
}

export interface RpkiResult {
  origin: number;
  prefix: string;
  status: string;
  roas: Roa[];
}

export interface Visibility {
  peersSeeing: number;
  totalPeers: number;
  firstSeen: string;
  firstOrigin: string;
  origins: number[];
  moreSpecifics: number;
}

export interface AsCount {
  asn: number;
  count: number;
}

export interface BgpSummary {
  collectors: number;
  peers: number;
  upstreams: AsCount[];
  paths: string[];
}

export interface Neighbours {
  upstreamCount: number;
  downstreamCount: number;
  upstreams: AsCount[];
}

export interface Routing {
  prefix: string;
  origins: number[];
  asName: string;
  announced: boolean | null;
  rpki: RpkiResult[];
  visibility: Visibility | null;
  bgp: BgpSummary | null;
  neighbours: Neighbours | null;
  note: string;
  errors: string[];
}

export interface LookupResult {
  query: string;
  kind: "domain" | "ip" | "prefix" | "asn";
  sourceUrl: string;
  registration: Registration | null;
  network: RdapNetwork | null;
  whois: string;
  whoisServer: string;
  routing: Routing | null;
  raw: string;
  sources: string[];
  errors: string[];
  lookedUpMs: number;
}

/** Plain-language RPKI status. */
export function rpkiLabel(status: string): { text: string; tone: "ok" | "warn" | "bad" } {
  switch (status) {
    case "valid":
      return { text: "Valid", tone: "ok" };
    case "invalid_asn":
      return { text: "Invalid: origin AS not authorized", tone: "bad" };
    case "invalid_length":
      return { text: "Invalid: more specific than the ROA allows", tone: "bad" };
    case "invalid":
      return { text: "Invalid", tone: "bad" };
    case "unknown":
    case "not-found":
    case "not_found":
      return { text: "Not found: no ROA covers this route", tone: "warn" };
    default:
      return { text: status || "Unknown", tone: "warn" };
  }
}

/** "2027-08-13T04:00:00Z" to "2027-08-13". */
export function day(iso: string): string {
  return /^\d{4}-\d{2}-\d{2}/.test(iso) ? iso.slice(0, 10) : iso;
}

/** Whole days from now until an ISO date; negative when past. */
export function daysUntil(iso: string, now = Date.now()): number | null {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : Math.floor((t - now) / 86_400_000);
}
