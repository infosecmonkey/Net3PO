// MIB browser state, kept outside the panel so the open branches and the
// selected node survive switching tools. The library itself lives in the
// app data folder (Rust side). Types mirror `tools::mib_browser`.

import { invoke } from "@tauri-apps/api/core";

export interface TreeItem {
  name: string;
  oid: string;
  kind: string;
  access: string;
  module: string;
  hasChildren: boolean;
}

export interface EnumValue {
  value: number;
  name: string;
}

export interface NodeDetail {
  name: string;
  oid: string;
  path: string;
  module: string;
  kind: string;
  syntax: string;
  baseSyntax: string;
  displayHint: string;
  enums: EnumValue[];
  access: string;
  status: string;
  units: string;
  description: string;
  reference: string;
  index: string[];
  augments: string;
  objects: string[];
  defval: string;
  role: string;
  children: number;
}

export interface ModuleInfo {
  name: string;
  file: string;
  nodes: number;
  unplaced: number;
  missing: string[];
}

export interface LibraryView {
  modules: ModuleInfo[];
  nodes: number;
  folder: string;
}

export interface ImportReport {
  imported: string[];
  skipped: { file: string; reason: string }[];
  notMib: number;
  library: LibraryView;
}

export const mb = $state({
  library: null as LibraryView | null,
  roots: [] as TreeItem[],
  /** Loaded children by parent OID. */
  children: {} as Record<string, TreeItem[]>,
  expanded: {} as Record<string, boolean>,
  selected: "",
  detail: null as NodeDetail | null,
  /** The instance or OID the user asked for, when it differs from the node. */
  asked: "",
  query: "",
  descriptions: false,
  results: [] as TreeItem[],
  message: "",
  error: "",
  busy: false,
});

export async function refreshLibrary() {
  try {
    mb.library = await invoke<LibraryView>("mib_library");
    mb.roots = await invoke<TreeItem[]>("mib_children", { oid: "" });
    // Reload open branches: nodes may have moved after an import or remove.
    const open = Object.keys(mb.expanded).filter((k) => mb.expanded[k]);
    mb.children = {};
    for (const oid of open) await loadChildren(oid);
  } catch (e) {
    mb.error = String(e);
  }
}

export async function loadChildren(oid: string) {
  try {
    mb.children[oid] = await invoke<TreeItem[]>("mib_children", { oid });
  } catch (e) {
    mb.error = String(e);
  }
}

export async function toggle(item: TreeItem) {
  if (mb.expanded[item.oid]) {
    mb.expanded[item.oid] = false;
    return;
  }
  if (!mb.children[item.oid]) await loadChildren(item.oid);
  mb.expanded[item.oid] = true;
}

/** Open a node by name, `MODULE::name`, instance or OID, expanding the tree to it. */
export async function select(query: string) {
  mb.error = "";
  try {
    const r = await invoke<{ detail: NodeDetail | null; oid: string; ancestors: string[] }>("mib_detail", { query });
    mb.detail = r.detail;
    mb.selected = r.detail?.oid ?? r.oid;
    mb.asked = r.detail && r.detail.oid !== r.oid ? r.oid : "";
    for (const a of r.ancestors) {
      if (!mb.children[a]) await loadChildren(a);
      mb.expanded[a] = true;
    }
  } catch (e) {
    mb.error = String(e);
  }
}

let searchSeq = 0;
export async function search() {
  const q = mb.query.trim();
  const seq = ++searchSeq;
  if (!q) {
    mb.results = [];
    return;
  }
  const r = await invoke<TreeItem[]>("mib_search", { query: q, descriptions: mb.descriptions }).catch(() => []);
  if (seq === searchSeq) mb.results = r;
}

function summarize(r: ImportReport): string {
  const parts = [`Imported ${r.imported.length} module${r.imported.length === 1 ? "" : "s"}`];
  if (r.skipped.length) parts.push(`${r.skipped.length} skipped`);
  if (r.notMib) parts.push(`${r.notMib} file${r.notMib === 1 ? "" : "s"} were not MIBs`);
  return parts.join(", ") + ".";
}

export async function importFiles(paths: string[]) {
  mb.busy = true;
  mb.error = "";
  try {
    const r = await invoke<ImportReport>("mib_import", { paths });
    mb.message = summarize(r);
    if (r.skipped.length) mb.error = r.skipped.slice(0, 10).map((s) => `${s.file}: ${s.reason}`).join("\n");
    await refreshLibrary();
  } catch (e) {
    mb.error = String(e);
  } finally {
    mb.busy = false;
  }
}

export async function importFolder(path: string) {
  mb.busy = true;
  mb.error = "";
  try {
    const r = await invoke<ImportReport>("mib_import_folder", { path });
    mb.message = summarize(r);
    if (r.skipped.length) mb.error = r.skipped.slice(0, 10).map((s) => `${s.file}: ${s.reason}`).join("\n");
    await refreshLibrary();
  } catch (e) {
    mb.error = String(e);
  } finally {
    mb.busy = false;
  }
}

export async function removeModule(name: string) {
  try {
    mb.library = await invoke<LibraryView>("mib_remove", { module: name });
    mb.message = `Removed ${name}.`;
    if (mb.detail?.module === name) {
      mb.detail = null;
      mb.selected = "";
    }
    await refreshLibrary();
  } catch (e) {
    mb.error = String(e);
  }
}
