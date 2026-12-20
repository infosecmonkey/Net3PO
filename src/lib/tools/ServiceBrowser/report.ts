// Export report for the mDNS / UPnP browser.

import type { Report } from "$lib/report/types";
import { deviceName, shortType, type Device } from "./types";

export function buildBrowseReport(iface: string, devices: Device[], serviceTypes: string[], warnings: string[]): Report {
  const services = devices.reduce((n, d) => n + d.services.length, 0);
  const remote = devices.filter((d) => d.services.some((s) => s.remoteAccess) || d.upnp?.igd);
  return {
    title: `mDNS / UPnP devices on ${iface || "the default interface"}`,
    subtitle: `${devices.length} device${devices.length === 1 ? "" : "s"}, ${services} service${services === 1 ? "" : "s"}`,
    tool: "mDNS / UPnP Browser",
    sections: [
      {
        title: "Devices",
        blocks: [
          {
            type: "table",
            headers: ["Address", "Name", "Model", "Host names", "Seen by", "Services", "UPnP"],
            rows: devices.map((d) => [
              d.ip,
              deviceName(d),
              d.model,
              d.hostnames.join(", "),
              [d.mdns ? "mDNS" : "", d.ssdp ? "SSDP" : ""].filter(Boolean).join(", "),
              d.services.map((s) => `${s.label || shortType(s.serviceType)}${s.port ? ` :${s.port}` : ""}`).join(", "),
              d.upnp ? [d.upnp.deviceType, d.upnp.igd ? "IGD (port mapping)" : ""].filter(Boolean).join(", ") : d.ssdpServer,
            ]),
          },
        ],
      },
      {
        title: "Exposure",
        blocks: remote.length
          ? [
              {
                type: "findings",
                items: remote.map((d) => ({
                  severity: "warn" as const,
                  title: `${d.ip} ${deviceName(d)}`,
                  detail: [
                    ...d.services.filter((s) => s.remoteAccess).map((s) => `${s.label} on port ${s.port ?? "?"}`),
                    d.upnp?.igd ? "UPnP Internet Gateway: hosts on this segment can open inbound ports" : "",
                  ]
                    .filter(Boolean)
                    .join("; "),
                })),
              },
            ]
          : [{ type: "paragraph", text: "No remote access services or UPnP gateways advertised." }],
      },
      {
        title: "Service types",
        blocks: [
          { type: "paragraph", text: serviceTypes.map(shortType).join(", ") || "(none announced)" },
          {
            type: "paragraph",
            text: "Only devices that answered during the browse are listed. Devices that do not advertise, or that a host firewall or client isolation hides, will not appear.",
          },
          ...warnings.map((w) => ({ type: "paragraph" as const, text: w })),
        ],
      },
    ],
  };
}
