<script lang="ts">
  // Generate a new SSH key pair in ~/.ssh, then show the public key to copy
  // to the server. Opened from the connection dialog's key field.
  import { untrack } from "svelte";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import { generateKey, type GeneratedKey, type KeyKind } from "./keys";

  interface Props {
    /** The .ssh folder, for display. */
    dir: string;
    /** Local user name, prefilled as the comment. */
    user: string;
    /** Names already in .ssh, so the default name does not collide. */
    taken: string[];
    /** Called with the new private key path, or nothing on cancel. */
    onclose: (path?: string) => void;
  }
  let { dir, user, taken, onclose }: Props = $props();

  const BASE: Record<KeyKind, string> = {
    ed25519: "id_ed25519",
    rsa3072: "id_rsa",
    rsa4096: "id_rsa",
    ecdsaP256: "id_ecdsa",
  };

  function freeName(kind: KeyKind): string {
    const base = `${BASE[kind]}_net3po`;
    const used = new Set(untrack(() => taken));
    if (!used.has(base)) return base;
    for (let i = 2; i < 100; i++) if (!used.has(`${base}_${i}`)) return `${base}_${i}`;
    return base;
  }

  let kind = $state<KeyKind>("ed25519");
  let comment = $state(untrack(() => user));
  let passphrase = $state("");
  let confirm = $state("");
  let fileName = $state(freeName("ed25519"));
  let nameTouched = $state(false);
  let busy = $state(false);
  let error = $state("");
  let result = $state<GeneratedKey | null>(null);
  let copied = $state("");

  const NAME_RE = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/;
  const sep = $derived(dir.includes("\\") ? "\\" : "/");
  const mismatch = $derived(confirm.length > 0 && passphrase !== confirm);

  function pickKind(e: Event) {
    kind = (e.currentTarget as HTMLSelectElement).value as KeyKind;
    if (!nameTouched) fileName = freeName(kind);
  }

  async function generate() {
    error = "";
    const name = fileName.trim();
    if (!NAME_RE.test(name) || name.endsWith(".pub")) {
      error = "File name: letters, digits, dot, dash or underscore, at most 64 characters, not starting with a dot.";
      return;
    }
    if (passphrase !== confirm) {
      error = "Passphrases do not match.";
      return;
    }
    busy = true;
    try {
      result = await generateKey({ kind, comment: comment.trim(), passphrase, fileName: name });
      passphrase = "";
      confirm = "";
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  const installLine = $derived(
    result
      ? `mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '${result.publicKey.replaceAll("'", "'\\''")}' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys`
      : "",
  );

  async function copy(what: "key" | "line") {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(what === "key" ? result.publicKey : installLine);
      copied = what;
      setTimeout(() => (copied = ""), 1500);
    } catch (e) {
      error = String(e);
    }
  }

  function close() {
    onclose(result?.path);
  }
</script>

<div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && !busy && close()}>
  <div class="dialog" role="dialog" aria-modal="true" aria-label="Generate key pair">
    <h2>{result ? "Key pair created" : "Generate key pair"}</h2>
    {#if error}<div class="error mono">{error}</div>{/if}

    {#if !result}
      <div class="grid">
        <label>
          Type
          <select value={kind} onchange={pickKind} disabled={busy}>
            <option value="ed25519">Ed25519 (recommended)</option>
            <option value="rsa3072">RSA 3072</option>
            <option value="rsa4096">RSA 4096</option>
            <option value="ecdsaP256">ECDSA P-256</option>
          </select>
        </label>
        <label>
          Comment
          <input class="mono" bind:value={comment} placeholder="user@host" spellcheck="false" autocapitalize="off" disabled={busy} />
        </label>
        <label class="wide">
          File name
          <input
            class="mono"
            bind:value={fileName}
            oninput={() => (nameTouched = true)}
            use:selectOnFocus
            spellcheck="false"
            autocapitalize="off"
            disabled={busy}
          />
          <span class="hint mono">{dir}{sep}{fileName.trim() || "..."} and .pub</span>
        </label>
        <label>
          Passphrase
          <input type="password" bind:value={passphrase} placeholder="Optional" autocomplete="new-password" disabled={busy} />
        </label>
        <label>
          Confirm
          <input type="password" bind:value={confirm} autocomplete="new-password" disabled={busy} class:bad={mismatch} />
        </label>
      </div>
      <p class="hint">
        Private key is written in OpenSSH format, readable only by you. Existing files are never overwritten.
        {#if kind.startsWith("rsa")}RSA generation can take a few seconds.{/if}
      </p>
      <div class="dialog-actions">
        <button class="small" onclick={() => onclose()} disabled={busy}>Cancel</button>
        <button class="primary" onclick={generate} disabled={busy || mismatch}>{busy ? "Generating..." : "Generate"}</button>
      </div>
    {:else}
      <p class="hint">
        {result.kind}{result.encrypted ? ", passphrase protected" : ""}. Fingerprint
        <span class="mono">{result.fingerprint}</span>
      </p>
      <p class="hint mono">{result.path}</p>
      <div class="block">
        <div class="block-head">
          <span>Public key</span>
          <button class="small" onclick={() => copy("key")}>{copied === "key" ? "Copied" : "Copy"}</button>
        </div>
        <code class="mono">{result.publicKey}</code>
      </div>
      <div class="block">
        <div class="block-head">
          <span>Run on the server as the login user</span>
          <button class="small" onclick={() => copy("line")}>{copied === "line" ? "Copied" : "Copy"}</button>
        </div>
        <code class="mono">{installLine}</code>
      </div>
      <p class="hint">
        Network devices usually take the public key in their admin user config instead of authorized_keys.
      </p>
      <div class="dialog-actions">
        <button class="primary" onclick={close}>Use this key</button>
      </div>
    {/if}
  </div>
</div>

<style>
  .overlay {
    position: fixed;
    inset: 0;
    background: rgb(0 0 0 / 0.45);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 60;
  }

  .dialog {
    width: min(36rem, calc(100vw - 2rem));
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
  select {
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
  select:focus {
    outline: none;
    border-color: var(--accent);
  }

  input.bad {
    border-color: var(--error-border);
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

  .hint {
    font-size: 0.74rem;
    color: var(--muted);
    margin: 0.5rem 0 0;
    word-break: break-all;
  }

  .grid .hint {
    margin: 0;
  }

  .block {
    margin-top: 0.7rem;
  }

  .block-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: 0.76rem;
    color: var(--muted);
    margin-bottom: 0.25rem;
  }

  code {
    display: block;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.55rem;
    font-size: 0.74rem;
    word-break: break-all;
    white-space: pre-wrap;
    user-select: text;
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

  button:disabled {
    opacity: 0.6;
    cursor: default;
  }

  .dialog-actions {
    display: flex;
    justify-content: flex-end;
    gap: 0.5rem;
    margin-top: 1rem;
  }
</style>
