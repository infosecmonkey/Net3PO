// Mirrors `tools::timestamp::core`.

export interface TsFormats {
  isoUtc: string;
  zoned: string;
  zone: string;
  /** In this computer's zone. */
  local: string | null;
  localZone: string | null;
  unixSeconds: string;
  unixMillis: string;
  filetime: string;
  ldap: string;
  rfc2822: string;
  /** Distance from the current time. */
  relative: string;
}

export interface TsReading {
  label: string;
  formats: TsFormats;
  notes: string[];
  plausible: boolean;
}

export interface TsConversion {
  readings: TsReading[];
  error: string | null;
}

type RowKey = Exclude<keyof TsFormats, "zone" | "localZone">;

export const FORMAT_ROWS: { key: RowKey; label: string }[] = [
  { key: "relative", label: "From now" },
  { key: "isoUtc", label: "UTC (ISO 8601)" },
  { key: "zoned", label: "Selected zone" },
  { key: "local", label: "This computer" },
  { key: "unixSeconds", label: "Unix seconds" },
  { key: "unixMillis", label: "Unix milliseconds" },
  { key: "filetime", label: "Windows FILETIME / AD" },
  { key: "ldap", label: "LDAP generalized time" },
  { key: "rfc2822", label: "RFC 2822" },
];

/** Rows to show for `f`: the local row only when it differs from the
    selected zone. Labels name the zones. */
export function visibleRows(f: TsFormats): { key: RowKey; label: string; value: string }[] {
  return FORMAT_ROWS.filter((r) => r.key !== "local" || (f.local && f.localZone !== f.zone)).map((r) => ({
    key: r.key,
    label:
      r.key === "zoned" ? `Selected zone (${f.zone})` : r.key === "local" ? `This computer (${f.localZone})` : r.label,
    value: f[r.key] ?? "",
  }));
}

/** IANA zones grouped by region (the part before the first slash). */
export function groupZones(zones: string[]): { region: string; zones: string[] }[] {
  const map = new Map<string, string[]>();
  for (const z of zones) {
    const region = z.includes("/") ? z.slice(0, z.indexOf("/")) : "Other";
    if (!map.has(region)) map.set(region, []);
    map.get(region)!.push(z);
  }
  return [...map.entries()]
    .sort(([a], [b]) => (a === "Other" ? 1 : b === "Other" ? -1 : a.localeCompare(b)))
    .map(([region, list]) => ({ region, zones: list.sort() }));
}
