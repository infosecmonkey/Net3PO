// Export report for a format validation.

import type { Report, ReportSeverity } from "$lib/report/types";
import { formatLabel, type Severity, type Validation } from "./types";

const SEV: Record<Severity, ReportSeverity> = { error: "fail", warning: "warn", info: "info" };

export function buildFormatReport(v: Validation, fileName: string): Report {
  const name = fileName || "pasted text";
  return {
    title: `Format validation: ${name}`,
    tool: "Format Validator",
    sections: [
      {
        title: "Summary",
        blocks: [
          {
            type: "keyValues",
            items: [
              { key: "Source", value: name },
              { key: "Format", value: formatLabel(v.format) },
              {
                key: "Result",
                value: `${v.valid ? "Valid" : "Invalid"}: ${v.errors} errors, ${v.warnings} warnings`,
              },
              { key: "Lines", value: String(v.lines) },
              ...v.summary.map((s) => ({ key: s.label, value: s.value })),
            ],
          },
        ],
      },
      {
        title: "Issues",
        subtitle: v.truncated ? "List cut at the first 500 issues." : undefined,
        blocks: v.issues.length
          ? [
              {
                type: "findings",
                items: v.issues.map((i) => ({
                  severity: SEV[i.severity],
                  category: i.rule,
                  title: `Line ${i.line}, column ${i.column}`,
                  detail: i.message,
                })),
              },
            ]
          : [{ type: "paragraph", text: "No issues found." }],
      },
      ...(v.outline.length
        ? [
            {
              title: v.outlineLabel || "Structure",
              blocks: [{ type: "paragraph" as const, text: v.outline.join(", ") }],
            },
          ]
        : []),
    ],
  };
}
