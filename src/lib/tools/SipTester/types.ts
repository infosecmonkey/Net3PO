// Types mirrored from src-tauri/src/tools/sip_tester.

export type Transport = "udp" | "tcp" | "tls";
export type Level = "info" | "warn" | "error";

export interface Flag {
  level: Level;
  message: string;
}

export interface NaptrRow {
  order: number;
  preference: number;
  flags: string;
  service: string;
  regexp: string;
  replacement: string;
  ttl: number;
}

export interface AddrRow {
  ip: string;
  ttl: number;
}

export interface SrvRow {
  priority: number;
  weight: number;
  port: number;
  target: string;
  ttl: number;
  addresses: AddrRow[];
  lookupMs: number;
  flags: Flag[];
}

export interface SrvSet {
  name: string;
  transport: Transport;
  naptrService: string | null;
  lookupMs: number;
  error: string | null;
  records: SrvRow[];
  flags: Flag[];
}

export interface DnsChain {
  domain: string;
  server: string;
  naptr: NaptrRow[];
  naptrMs: number;
  naptrError: string | null;
  srv: SrvSet[];
  fallback: AddrRow[];
  fallbackMs: number;
  flags: Flag[];
}

export interface TlsInfo {
  protocol: string;
  cipherSuite: string;
  subject: string;
  issuer: string;
  sans: string[];
  notAfterMs: number;
  daysLeft: number;
  verified: boolean;
  verifyError: string;
  verificationSkipped: boolean;
  store: string;
}

export interface TryResult {
  seq: number;
  status: number | null;
  reason: string;
  rttMs: number | null;
  sends: number;
  provisional: number[];
  error: string | null;
}

export interface PingStats {
  sent: number;
  answered: number;
  lossPct: number;
  minMs: number | null;
  avgMs: number | null;
  maxMs: number | null;
  jitterMs: number | null;
}

export interface PingReport {
  host: string;
  address: string;
  local: string;
  tls: TlsInfo | null;
  tries: TryResult[];
  stats: PingStats;
  server: string | null;
  userAgent: string | null;
  allow: string[];
  supported: string[];
  accept: string[];
  rawRequest: string;
  rawResponse: string;
  error: string | null;
  cancelled: boolean;
}

export interface Challenge {
  header: string;
  realm: string;
  nonce: string;
  opaque: string | null;
  algorithm: string;
  qop: string[];
  stale: boolean;
}

export interface DigestInfo {
  algorithm: string;
  username: string;
  realm: string;
  nonce: string;
  uri: string;
  method: string;
  qop: string | null;
  nc: string | null;
  cnonce: string | null;
  ha1Input: string;
  ha1: string;
  ha2Input: string;
  ha2: string;
  responseInput: string;
  response: string;
  headerName: string;
  headerValue: string;
}

export interface RegisterStep {
  label: string;
  request: string;
  response: string;
  status: number | null;
  reason: string;
  rttMs: number | null;
  sends: number;
  error: string | null;
}

export interface RegisterReport {
  address: string;
  local: string;
  tls: TlsInfo | null;
  steps: RegisterStep[];
  challenges: Challenge[];
  digest: DigestInfo | null;
  success: boolean;
  diagnosis: string;
  contacts: string[];
  grantedExpires: string | null;
  unregistered: boolean | null;
}

export type NatVerdict = "detected" | "notDetected" | "unknown";

export interface ViaCheck {
  sent: string;
  echoed: string;
  hostChanged: boolean;
  portChanged: boolean;
  transportChanged: boolean;
  paramsChanged: string[];
  received: string | null;
  rport: string | null;
  publicAddress: string | null;
  algSuspected: boolean;
  nat: NatVerdict;
  notes: string[];
}

export interface DiffLine {
  tag: "same" | "sent" | "echoed";
  text: string;
  field: string;
}

export interface EchoDiff {
  lines: DiffLine[];
  rewritten: string[];
  algDetected: boolean;
  notes: string[];
}

export interface AlgReport {
  address: string;
  local: string;
  tls: TlsInfo | null;
  status: number | null;
  reason: string;
  rttMs: number | null;
  via: ViaCheck | null;
  reflector: boolean;
  echo: EchoDiff | null;
  rawRequest: string;
  rawResponse: string;
  error: string | null;
}

export interface LocalAddr {
  ip: string;
  iface: string;
  v6: boolean;
}

export interface ResolvedTarget {
  host: string;
  address: string;
  private: boolean;
}

export type ReflectorEvent =
  | { type: "started"; bind: string; udpPorts: number[]; tcpPorts: number[] }
  | {
      type: "hit";
      timeMs: number;
      source: string;
      localPort: number;
      transport: string;
      method: string;
      action: string;
      detail: string;
    }
  | { type: "stopped" };

export type Hit = Extract<ReflectorEvent, { type: "hit" }> & { key: number };
