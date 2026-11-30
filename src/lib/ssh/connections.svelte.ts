// Saved SSH connections, shared by the SSH and SFTP tools. Both read and
// change the same list, so a connection or group added in one shows in the other.

import { confirm } from "@tauri-apps/plugin-dialog";
import { invoke } from "@tauri-apps/api/core";
import { loadCollection, saveCollection } from "$lib/store";
import type { SshConnection } from "./sessions.svelte";

export const savedConnections = $state<{ list: SshConnection[]; error: string }>({ list: [], error: "" });

/** Reload from disk (cheap; called when a panel opens). */
export async function loadConnections() {
  savedConnections.list = (await loadCollection<SshConnection>("ssh_connections")).items;
}

async function persist() {
  await saveCollection("ssh_connections", $state.snapshot(savedConnections.list));
}

/** Add or replace a connection and save. */
export async function upsertConnection(c: SshConnection) {
  const i = savedConnections.list.findIndex((x) => x.id === c.id);
  if (i >= 0) savedConnections.list[i] = c;
  else savedConnections.list.push(c);
  await persist();
}

/** Ask, then delete a connection and its saved secret. Returns true when deleted. */
export async function deleteConnection(c: SshConnection): Promise<boolean> {
  const ok = await confirm(`Delete connection "${c.name}"? Its saved password is removed from the keychain too.`, {
    title: "Delete connection",
    kind: "warning",
  });
  if (!ok) return false;
  savedConnections.list = savedConnections.list.filter((x) => x.id !== c.id);
  await invoke("ssh_secret_delete", { id: c.id }).catch(() => {});
  await persist();
  return true;
}

/** A group was deleted (and its members already moved on disk): mirror it here. */
export function groupDeleted(id: string) {
  for (const c of savedConnections.list) if (c.groupId === id) c.groupId = null;
}

/** A new, empty connection in a group. */
export function blankConnection(groupId: string | null): SshConnection {
  return { id: crypto.randomUUID(), groupId, name: "", host: "", port: 22, user: "", auth: "password", keyPath: "", notes: "" };
}

/** Parse quick connect input: `user@host` or `user@host:port`, IPv6 in brackets. */
export function parseQuick(text: string): SshConnection | null {
  const m = text.trim().match(/^([^@\s]+)@(\[[^\]]+\]|[^:\s]+)(?::(\d+))?$/);
  if (!m) return null;
  const port = m[3] ? Number(m[3]) : 22;
  if (port < 1 || port > 65535) return null;
  const host = m[2].replace(/^\[(.*)\]$/, "$1");
  return { ...blankConnection(null), name: `${m[1]}@${m[2]}`, host, port, user: m[1] };
}

/** `user@host:port`, with IPv6 hosts in brackets. */
export function endpoint(c: SshConnection): string {
  const host = c.host.includes(":") ? `[${c.host}]` : c.host;
  return `${c.user}@${host}:${c.port}`;
}
