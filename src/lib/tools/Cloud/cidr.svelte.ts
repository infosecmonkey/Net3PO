// Cloud CIDR Planner state. It lives in this module so the plan survives
// switching tools.

export type Provider = "aws" | "azure" | "gcp" | "oci" | "generic";
export type Order = "tier" | "zone";

export interface TierRow {
  id: number;
  name: string;
  /** Hosts each subnet needs, as typed. */
  hosts: string;
  /** "" for auto, else a prefix length. */
  prefix: string;
  perZone: boolean;
  fixed: string;
  headroom: string;
}

/** A change to one planned subnet: its own prefix or a fixed CIDR. */
export interface SubnetEdit { prefix: string; fixed: string }

export interface ReservedIp { ip: string; role: string }
export interface Subnet {
  name: string; tier: string; zone: string; cidr: string; prefix: number; netmask: string;
  firstUsable: string; lastUsable: string; size: number; usable: number; hostsAsked: number;
  reserved: ReservedIp[]; fixed: boolean; overridden: boolean;
}
export interface Block { label: string; cidr: string; kind: "tier" | "zone" | "spare" }
export interface Conflict { entry: string; overlap: string }
export interface Plan {
  provider: Provider; providerLabel: string; vpc: string; vpcSize: number;
  subnets: Subnet[]; blocks: Block[]; free: string[]; freeTruncated: boolean; freeSize: number;
  allocated: number; conflicts: Conflict[]; warnings: string[]; ignored: string[];
}

export interface ProviderInfo {
  id: Provider;
  label: string;
  /** What a "zone" is for this provider. */
  zones: string;
  zonesHint: string;
  reserved: string;
}

export const PROVIDERS: ProviderInfo[] = [
  {
    id: "aws",
    label: "AWS",
    zones: "Availability zones",
    zonesHint: "us-east-1a, us-east-1b, us-east-1c",
    reserved: "AWS keeps 5 addresses in every subnet: the network address, .1 (VPC router), .2 (Amazon DNS), .3 (reserved) and the last address. VPCs are /16 to /28; subnets are /16 to /28.",
  },
  {
    id: "azure",
    label: "Azure",
    zones: "Zones (optional)",
    zonesHint: "Leave empty: Azure subnets span all zones",
    reserved: "Azure keeps 5 addresses in every subnet: the network address, .1 (default gateway), .2 and .3 (Azure DNS) and the last address. The smallest subnet is /29.",
  },
  {
    id: "gcp",
    label: "Google Cloud",
    zones: "Regions",
    zonesHint: "us-central1, us-east1",
    reserved: "Google Cloud keeps 4 addresses in every subnet: the network address, .1 (default gateway), the second-to-last and the last address. Subnets are regional and the smallest is /29.",
  },
  {
    id: "oci",
    label: "Oracle Cloud",
    zones: "Availability domains (optional)",
    zonesHint: "Leave empty for regional subnets",
    reserved: "Oracle Cloud keeps 3 addresses in every subnet: the network address, .1 (default gateway) and the last address. VCNs are /16 to /30.",
  },
  {
    id: "generic",
    label: "Generic",
    zones: "Sites or zones (optional)",
    zonesHint: "site-a, site-b",
    reserved: "Generic subnets lose only the network and broadcast addresses.",
  },
];

/** Azure subnets that need an exact name and a minimum size. */
export const AZURE_SPECIAL: { name: string; prefix: number }[] = [
  { name: "GatewaySubnet", prefix: 27 },
  { name: "AzureFirewallSubnet", prefix: 26 },
  { name: "AzureFirewallManagementSubnet", prefix: 26 },
  { name: "AzureBastionSubnet", prefix: 26 },
  { name: "RouteServerSubnet", prefix: 27 },
];

let nextId = 1;

export function newTier(name = "", hosts = "", perZone = true, prefix = ""): TierRow {
  return { id: nextId++, name, hosts, prefix, perZone, fixed: "", headroom: "" };
}

class CidrState {
  provider = $state<Provider>("aws");
  vpc = $state("");
  name = $state("");
  zones = $state("");
  order = $state<Order>("tier");
  spareZones = $state("");
  pattern = $state("");
  inUse = $state("");
  tiers = $state<TierRow[]>([newTier()]);
  /** Per-subnet changes, by subnet name. */
  edits = $state<Record<string, SubnetEdit>>({});
  plan = $state.raw<Plan | null>(null);
  error = $state("");

  /** The request the Rust planner takes. */
  request() {
    const num = (s: string) => {
      const n = Number.parseInt(s, 10);
      return Number.isFinite(n) && n > 0 ? n : 0;
    };
    return {
      provider: this.provider,
      vpc: this.vpc,
      name: this.name,
      zones: this.zones.split(/[,\n]/).map((z) => z.trim()).filter(Boolean),
      tiers: this.tiers
        .filter((t) => t.name.trim() || t.hosts.trim() || t.prefix || t.fixed.trim())
        .map((t) => ({
          name: t.name,
          hosts: Math.min(num(t.hosts), 4_294_967_295),
          prefix: t.prefix ? Number(t.prefix) : null,
          perZone: t.perZone,
          fixed: !t.perZone && t.fixed.trim() ? t.fixed.trim() : null,
          headroomPct: Math.min(num(t.headroom), 1000),
        })),
      order: this.order,
      spareZones: Math.min(num(this.spareZones), 32),
      overrides: Object.entries(this.edits)
        .filter(([, e]) => e.prefix || e.fixed.trim())
        .map(([name, e]) => ({ name, prefix: e.prefix ? Number(e.prefix) : null, fixed: e.fixed.trim() || null })),
      inUse: this.inUse,
      pattern: this.pattern,
    };
  }

  clear() {
    this.vpc = "";
    this.name = "";
    this.zones = "";
    this.order = "tier";
    this.spareZones = "";
    this.pattern = "";
    this.inUse = "";
    this.tiers = [newTier()];
    this.edits = {};
    this.plan = null;
    this.error = "";
  }
}

export const cidr = new CidrState();

/** IPv4 dotted quad to a number. */
export function ipNum(ip: string): number {
  return ip.split(".").reduce((n, o) => n * 256 + Number(o), 0);
}

/** Start and size of a CIDR string. */
export function span(c: string): { start: number; size: number } {
  const [ip, p] = c.split("/");
  return { start: ipNum(ip), size: 2 ** (32 - Number(p)) };
}
