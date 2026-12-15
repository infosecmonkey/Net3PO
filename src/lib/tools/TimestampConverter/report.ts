// Export report for the timestamp converter.

import type { Report } from "$lib/report/types";
import { visibleRows, type TsConversion } from "./types";

export function buildTimestampReport(input: string, zone: string, c: TsConversion): Report {
  const local = c.readings[0]?.formats.localZone;
  return {
    title: `Timestamp: ${input}`,
    subtitle: local && local !== zone ? `Shown in UTC, ${zone} and ${local} (this computer)` : `Shown in UTC and ${zone}`,
    tool: "Timestamp Converter",
    sections: c.readings.map((r) => ({
      title: `${r.label}${r.plausible ? "" : " (outside 1990 to 2100)"}`,
      blocks: [
        { type: "keyValues" as const, items: visibleRows(r.formats).map((f) => ({ key: f.label, value: f.value })) },
        ...r.notes.map((n) => ({ type: "paragraph" as const, text: n })),
      ],
    })),
  };
}
