// Typed access to projects (collections of tool results, stored locally by
// the Rust side under the OS app data dir).

import { invoke } from "@tauri-apps/api/core";
import { openTool } from "$lib/nav.svelte";
import { generatedNow } from "$lib/report/export";
import type { RedactOptions, RedactPreview } from "$lib/report/redact";
import type { Report, ReportFormat } from "$lib/report/types";
import type { Checklist } from "$lib/runbooks";

export interface ProjectSummary {
  id: string;
  name: string;
  /** Unix seconds. */
  created: number;
  updated: number;
  items: number;
}

export interface ProjectItem {
  id: string;
  tool: string;
  title: string;
  note: string;
  added: number;
  addedLabel: string;
  sections: string[];
}

/** A timestamped note about one tool's work in a project. */
export interface ToolNote {
  id: string;
  tool: string;
  toolId: string;
  text: string;
  /** Unix milliseconds. */
  created: number;
  createdLabel: string;
  timeZone: string;
  edited: number | null;
  editedLabel: string;
  itemId: string | null;
}

export interface NoteInput {
  id: string;
  tool: string;
  toolId: string;
  text: string;
  created: number;
  createdLabel: string;
  timeZone: string;
  itemId: string | null;
}

export interface ProjectView {
  id: string;
  name: string;
  notes: string;
  created: number;
  updated: number;
  items: ProjectItem[];
  toolNotes: ToolNote[];
  checklists: Checklist[];
}

export interface ItemEdit {
  id: string;
  title: string;
  note: string;
}

export const listProjects = () => invoke<ProjectSummary[]>("project_list");

export const createProject = (name: string) => invoke<ProjectSummary>("project_create", { name });

export const getProject = (id: string) => invoke<ProjectView>("project_get", { id });

export const updateProject = (id: string, name: string, notes: string, items: ItemEdit[]) =>
  invoke<ProjectView>("project_update", { id, name, notes, items });

export const deleteProject = (id: string) => invoke<void>("project_delete", { id });

/** Local time with time zone, e.g. "Nov 14, 2026, 10:32 AM EST". */
export function stampNow(d = new Date()): string {
  // dateStyle/timeStyle cannot be combined with timeZoneName (TypeError in
  // Chromium/WebView2 and newer WebKit), so spell the fields out.
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
  });
}

export const saveNote = (id: string, note: NoteInput) =>
  invoke<ToolNote>("project_note_save", { id, note, editedLabel: stampNow() });

export const deleteNote = (id: string, noteId: string) =>
  invoke<void>("project_note_delete", { id, noteId });

/** Add a tool's report to a project, stamped with the current time. */
export function addToProject(id: string, report: Report): Promise<ProjectSummary> {
  const label = generatedNow();
  return invoke<ProjectSummary>("project_add", {
    id,
    tool: report.tool ?? "",
    addedLabel: label,
    report: { ...report, generated: report.generated ?? label },
  });
}

export const exportProject = (
  id: string,
  format: ReportFormat,
  path: string,
  redact: RedactOptions | null = null,
) => invoke<number>("project_export", { id, format, path, generated: generatedNow(), redact });

export const previewProjectRedaction = (id: string, opts: RedactOptions) =>
  invoke<RedactPreview>("project_redact_preview", { id, generated: generatedNow(), opts });

/** A project the Projects panel should select when it next mounts. */
let pendingSelect: string | null = null;

/** Open the Projects tool with a project selected. */
export function openProject(id: string) {
  pendingSelect = id;
  openTool("projects");
}

/** Take the project to select, if any, clearing it. */
export function takePendingProject(): string | null {
  const id = pendingSelect;
  pendingSelect = null;
  return id;
}
