// Types for the mDNS / UPnP browser. Mirrors `service_browser` in Rust.

export interface ServiceEntry {
  serviceType: string;
  label: string;
  instance: string;
  port: number | null;
  txt: string[];
  remoteAccess: boolean;
}

export interface UpnpInfo {
  friendlyName: string;
  manufacturer: string;
  modelName: string;
  modelNumber: string;
  modelDescription: string;
  deviceType: string;
  presentationUrl: string;
  services: string[];
  igd: boolean;
}

export interface Device {
  ip: string;
  hostnames: string[];
  model: string;
  services: ServiceEntry[];
  ssdpServer: string;
  ssdpTypes: string[];
  location: string;
  upnp: UpnpInfo | null;
  mdns: boolean;
  ssdp: boolean;
}

export type BrowseEvent =
  | { type: "started"; interface: string; address: string; listening: boolean }
  | { type: "device"; device: Device }
  | { type: "warning"; message: string }
  | { type: "stopped"; devices: number; packets: number; serviceTypes: string[]; error: string | null };

/** `_ipp._tcp.local` -> `_ipp._tcp` */
export function shortType(t: string): string {
  return t.replace(/\.local\.?$/, "");
}

/** The best display name for a device. */
export function deviceName(d: Device): string {
  if (d.upnp?.friendlyName) return d.upnp.friendlyName;
  const inst = d.services.find((s) => s.instance && !/^[0-9A-F-]{20,}$/i.test(s.instance));
  if (inst) return inst.instance.replace(/^[0-9A-F]{12}@/i, "");
  const host = d.hostnames.find((h) => !/^[0-9a-f-]{36}\.local$/i.test(h));
  return host ?? d.ip;
}

/** Sort IPv4 numerically, then anything else as text. */
export function ipKey(ip: string): string {
  const p = ip.split(".");
  if (p.length === 4 && p.every((x) => /^\d+$/.test(x))) return p.map((x) => x.padStart(3, "0")).join(".");
  return "~" + ip;
}

/** Any device field matching the filter text. */
export function matches(d: Device, q: string): boolean {
  if (!q) return true;
  const hay = [
    d.ip,
    d.model,
    d.ssdpServer,
    deviceName(d),
    ...d.hostnames,
    ...d.ssdpTypes,
    ...d.services.flatMap((s) => [s.serviceType, s.label, s.instance, String(s.port ?? "")]),
    d.upnp?.manufacturer ?? "",
    d.upnp?.modelName ?? "",
    d.upnp?.deviceType ?? "",
  ]
    .join("\n")
    .toLowerCase();
  return q
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((w) => hay.includes(w));
}
