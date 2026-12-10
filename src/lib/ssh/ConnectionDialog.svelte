<script lang="ts">
  // New or edit dialog for a saved SSH connection (shared by SSH and SFTP).
  // Also used to save an ad hoc quick connection into a group.
  import { untrack } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { open } from "@tauri-apps/plugin-dialog";
  import { homeDir, join } from "@tauri-apps/api/path";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import GroupDialog from "$lib/components/GroupDialog.svelte";
  import { sortedGroups } from "$lib/groups.svelte";
  import { upsertConnection } from "./connections.svelte";
  import KeyGenDialog from "./KeyGenDialog.svelte";
  import { keyLabel, listKeys, type KeyList } from "./keys";
  import type { SshConnection } from "./sessions.svelte";

  interface Props {
    mode: "new" | "edit" | "adhoc";
    conn: SshConnection;
    /** Password typed for an ad hoc connection, offered for the keychain. */
    secret?: string;
    onclose: (saved?: SshConnection) => void;
  }
  let { mode, conn: initial, secret: initialSecret = "", onclose }: Props = $props();

  // The dialog edits a copy of what it opened with.
  let conn = $state<SshConnection>(untrack(() => ({ ...initial })));
  let secret = $state(untrack(() => initialSecret));
  let saveSecret = $state(true);
  let hasSecret = $state(false);
  let error = $state("");
  let newGroup = $state(false);

  const NEW_GROUP = "__new__";

  // Private keys found in ~/.ssh, so the hidden folder never has to be
  // browsed to. Loaded when key auth is first shown.
  let keyList = $state<KeyList | null>(null);
  let keyGen = $state(false);

  async function refreshKeys() {
    try {
      keyList = await listKeys();
    } catch (e) {
      error = String(e);
    }
  }

  $effect(() => {
    if (conn.auth === "key" && untrack(() => keyList) === null) void refreshKeys();
  });

  /** The typed path with a leading ~ expanded, to match listed keys. */
  function expanded(p: string): string {
    const t = p.trim();
    if (!keyList || !/^~[\\/]/.test(t)) return t;
    const home = keyList.dir.replace(/[\\/]\.ssh$/, "");
    const sep = keyList.dir.includes("\\") ? "\\" : "/";
    return home + sep + t.slice(2).replace(/[\\/]/g, sep);
  }

  const selectedKey = $derived(keyList?.keys.find((k) => k.path === expanded(conn.keyPath)) ?? null);

  $effect(() => {
    if (untrack(() => mode) === "edit") {
      invoke<boolean>("ssh_secret_has", { id: untrack(() => conn.id) })
        .then((h) => (hasSecret = h))
        .catch(() => {});
    }
  });

  function pickGroup(e: Event) {
    const v = (e.currentTarget as HTMLSelectElement).value;
    if (v === NEW_GROUP) {
      newGroup = true;
      (e.currentTarget as HTMLSelectElement).value = conn.groupId ?? "";
    } else {
      conn.groupId = v || null;
    }
  }

  function pickKey(e: Event) {
    const v = (e.currentTarget as HTMLSelectElement).value;
    if (v) conn.keyPath = v;
  }

  async function browseKey() {
    // Start in ~/.ssh: macOS hides dot folders in the open panel.
    let defaultPath: string | undefined;
    try {
      defaultPath = keyList?.dir ?? (await join(await homeDir(), ".ssh"));
    } catch {
      defaultPath = undefined;
    }
    const path = await open({ multiple: false, defaultPath });
    if (typeof path === "string") conn.keyPath = path;
  }

  async function keyGenerated(path?: string) {
    keyGen = false;
    if (!path) return;
    conn.keyPath = path;
    await refreshKeys();
  }

  async function forgetSecret() {
    await invoke("ssh_secret_delete", { id: conn.id }).catch((e) => (error = String(e)));
    hasSecret = false;
  }

  async function save() {
    const c: SshConnection = { ...conn };
    c.name = c.name.trim() || c.host.trim();
    c.host = c.host.trim();
    c.user = c.user.trim();
    c.port = Number(c.port) || 22;
    if (!c.host || !c.user) {
      error = "Host and user are required.";
      return;
    }
    if (c.port < 1 || c.port > 65535) {
      error = "Port must be 1 to 65535.";
      return;
    }
    try {
      if (secret && saveSecret) await invoke("ssh_secret_set", { id: c.id, secret });
      await upsertConnection(c);
    } catch (e) {
      error = String(e);
      return;
    }
    onclose(c);
  }

  const title = $derived(mode === "edit" ? "Edit connection" : mode === "adhoc" ? "Save connection" : "New connection");
</script>

<div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && onclose()}>
  <div class="dialog" role="dialog" aria-modal="true" aria-label={title}>
    <h2>{title}</h2>
    {#if mode === "adhoc"}<p class="hint">Save this quick connection so it shows in SSH and SFTP.</p>{/if}
    {#if error}<div class="error mono">{error}</div>{/if}
    <div class="grid">
      <label>Name <input bind:value={conn.name} placeholder="Core switch" /></label>
      <label>
        Group
        <select value={conn.groupId ?? ""} onchange={pickGroup}>
          <option value="">Ungrouped</option>
          {#each sortedGroups() as g (g.id)}<option value={g.id}>{g.name}</option>{/each}
          <option value={NEW_GROUP}>New group...</option>
        </select>
      </label>
      <label class="wide">Host <input class="mono" bind:value={conn.host} placeholder="10.0.0.1 or fw01.example.com" spellcheck="false" autocapitalize="off" /></label>
      <label>Port <input class="mono" type="number" min="1" max="65535" bind:value={conn.port} use:selectOnFocus /></label>
      <label>User <input class="mono" bind:value={conn.user} placeholder="admin" spellcheck="false" autocapitalize="off" /></label>
      <label>
        Authentication
        <select bind:value={conn.auth}>
          <option value="password">Password</option>
          <option value="key">Private key</option>
        </select>
      </label>
      {#if conn.auth === "key"}
        <label class="wide">
          Key file
          {#if keyList && keyList.keys.length > 0}
            <select value={selectedKey?.path ?? ""} onchange={pickKey}>
              <option value="">{conn.keyPath.trim() && !selectedKey ? "Other file (below)" : "Choose a key in .ssh..."}</option>
              {#each keyList.keys as k (k.path)}
                <option value={k.path} disabled={!k.supported} title={k.note ?? k.fingerprint ?? ""}>{keyLabel(k)}</option>
              {/each}
            </select>
          {/if}
          <span class="inline">
            <input class="mono" bind:value={conn.keyPath} placeholder="~/.ssh/id_ed25519" spellcheck="false" />
            <button class="small" onclick={browseKey}>Browse...</button>
            <button class="small" onclick={() => (keyGen = true)} disabled={!keyList}>Generate...</button>
          </span>
          {#if selectedKey}
            <span class="keyinfo mono">
              {selectedKey.fingerprint ?? ""}{selectedKey.comment ? `  ${selectedKey.comment}` : ""}{selectedKey.encrypted
                ? "  (passphrase)"
                : ""}
            </span>
          {:else if keyList && keyList.keys.length === 0}
            <span class="keyinfo">No private keys in <span class="mono">{keyList.dir}</span>. Generate one or browse to a key file.</span>
          {/if}
          {#if keyList?.os === "macos"}
            <span class="keyinfo">Browse opens in .ssh. For other hidden folders press Cmd+Shift+. in the file panel.</span>
          {/if}
        </label>
      {/if}
      <label class="wide">
        {conn.auth === "key" ? "Key passphrase" : "Password"}
        <input
          type="password"
          bind:value={secret}
          placeholder={hasSecret ? "Saved in keychain (type to replace)" : conn.auth === "key" ? "Leave empty if the key has none" : "Asked on connect if not saved"}
          autocomplete="off"
        />
      </label>
      <div class="wide row">
        <label class="check"><input type="checkbox" bind:checked={saveSecret} /> Save in OS keychain</label>
        {#if hasSecret}<button class="link" onclick={forgetSecret}>Remove saved secret</button>{/if}
      </div>
      <label class="wide">Notes <textarea bind:value={conn.notes} rows="2" placeholder="Site, rack, ticket"></textarea></label>
    </div>
    <div class="dialog-actions">
      <button class="small" onclick={() => onclose()}>Cancel</button>
      <button class="primary" onclick={save}>Save</button>
    </div>
  </div>
</div>

{#if keyGen && keyList}
  <KeyGenDialog dir={keyList.dir} user={keyList.user} taken={keyList.keys.map((k) => k.name)} onclose={keyGenerated} />
{/if}

{#if newGroup}
  <GroupDialog
    group={null}
    onclose={(g) => {
      newGroup = false;
      if (g) conn.groupId = g.id;
    }}
  />
{/if}

<style>
  .overlay {
    position: fixed;
    inset: 0;
    background: rgb(0 0 0 / 0.45);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 50;
  }

  .dialog {
    width: min(34rem, calc(100vw - 2rem));
    max-height: calc(100vh - 2rem);
    overflow-y: auto;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1.1rem 1.2rem;
    box-shadow: 0 10px 30px rgb(0 0 0 / 0.3);
    font-size: 0.85rem;
  }

  .dialog h2 {
    margin: 0 0 0.7rem;
    font-size: 1rem;
  }

  input,
  select,
  textarea {
    box-sizing: border-box;
    width: 100%;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.82rem;
    padding: 0.35rem 0.5rem;
    font-family: inherit;
  }

  input:focus,
  select:focus,
  textarea:focus {
    outline: none;
    border-color: var(--accent);
  }

  .mono {
    font-family: var(--mono);
  }

  .grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 0.6rem 0.8rem;
  }

  .grid label {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    font-size: 0.76rem;
    color: var(--muted);
  }

  .wide {
    grid-column: 1 / -1;
  }

  .inline {
    display: flex;
    gap: 0.3rem;
  }

  .keyinfo {
    font-size: 0.72rem;
    color: var(--muted);
    word-break: break-all;
  }

  .row {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  label.check {
    display: flex;
    flex-direction: row;
    align-items: center;
    gap: 0.35rem;
    color: var(--fg);
    font-size: 0.8rem;
    margin: 0.5rem 0;
  }

  label.check input {
    width: auto;
  }

  .hint {
    font-size: 0.76rem;
    color: var(--muted);
    margin: 0 0 0.6rem;
  }

  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.5rem 0.7rem;
    font-size: 0.8rem;
    margin-bottom: 0.6rem;
    white-space: pre-wrap;
  }

  .link {
    background: none;
    border: none;
    color: var(--accent);
    cursor: pointer;
    font-size: 0.76rem;
    text-decoration: underline;
  }

  button.small {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.76rem;
    padding: 0.28rem 0.6rem;
    cursor: pointer;
    white-space: nowrap;
  }

  button.small:hover {
    background: var(--hover);
  }

  button.primary {
    border: none;
    border-radius: 6px;
    font-weight: 600;
    font-size: 0.82rem;
    padding: 0.4rem 0.9rem;
    cursor: pointer;
    background: var(--accent);
    color: var(--accent-fg);
  }

  .dialog-actions {
    display: flex;
    justify-content: flex-end;
    gap: 0.5rem;
    margin-top: 1rem;
  }
</style>
