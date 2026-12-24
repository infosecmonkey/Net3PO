// The time zones offered in every tab: this computer's zone, UTC, then the
// IANA list grouped by region.
import { groupZones } from "./types";

export const localZone = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";

export const zones: string[] = (() => {
  try {
    const list = (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.("timeZone") ?? [];
    return Array.from(new Set(["UTC", localZone, ...list]));
  } catch {
    return ["UTC", localZone];
  }
})();

export const zoneGroups = groupZones(zones.filter((z) => z !== "UTC" && z !== localZone));

/** Today's date in this computer's zone, `YYYY-MM-DD`. */
export function today(): string {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}
