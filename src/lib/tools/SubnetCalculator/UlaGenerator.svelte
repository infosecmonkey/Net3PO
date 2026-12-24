<script lang="ts">
  // IPv6 unique local prefix (RFC 4193): generate a /48 and list its /64s.
  import { invoke } from "@tauri-apps/api/core";

  interface UlaPrefix {
    prefix: string;
    globalId: string;
    method: string;
  }
  interface UlaSubnets {
    prefix: string;
    subnets: { subnetId: string; cidr: string }[];
    truncated: boolean;
  }

  let { onopen }: { onopen: (prefix: string) => void } = $props();

  let mac = $state("");
  let prefix = $state("");
  let generated = $state<UlaPrefix | null>(null);
  let start = $state("");
  let count = $state<number | null>(null);
  let list = $state<UlaSubnets | null>(null);
  let error = $state("");
  let copied = $state("");

  async function generate() {
    error = "";
    list = null;
    try {
      generated = await invoke<UlaPrefix>("ula_generate", { mac: mac.trim() || null });
      prefix = generated.prefix;
      await listSubnets();
    } catch (e) {
      generated = null;
      error = String(e);
    }
  }

  async function listSubnets() {
    error = "";
    try {
      list = await invoke<UlaSubnets>("ula_subnets", { prefix, start, count: count ?? 16 });
    } catch (e) {
      list = null;
      error = String(e);
    }
  }

  async function copy(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      copied = key;
      setTimeout(() => (copied = ""), 1500);
    } catch {
      copied = "";
    }
  }

  // A pasted prefix no longer matches the generated card.
  const shown = $derived(generated && generated.prefix === prefix.trim() ? generated : null);
</script>

<p class="intro">
  A unique local address (ULA) prefix is IPv6's private range: a /48 in fd00::/8 with a random 40-bit Global ID, so two
  networks joined later are very unlikely to overlap. Each /48 holds 65,536 /64 subnets.
</p>

<div class="controls">
  <input
    class="mac"
    bind:value={mac}
    maxlength="64"
    placeholder="MAC (optional, for the RFC 4193 SHA-1 method)"
    spellcheck="false"
    autocapitalize="off"
    autocomplete="off"
  />
  <button class="primary" onclick={generate}>Generate ULA</button>
</div>

{#if shown}
  <section class="card">
    <div class="big mono">{shown.prefix}</div>
    <button class="mini" onclick={() => copy("prefix", shown.prefix)}>{copied === "prefix" ? "Copied" : "Copy"}</button>
    <dl>
      <dt>Global ID</dt>
      <dd class="mono">{shown.globalId}</dd>
      <dt>Method</dt>
      <dd>{shown.method}</dd>
    </dl>
  </section>
{/if}

<div class="controls">
  <input
    class="prefix"
    bind:value={prefix}
    maxlength="64"
    placeholder="ULA /48, generated or pasted (fdxx:xxxx:xxxx::/48)"
    spellcheck="false"
    autocapitalize="off"
    autocomplete="off"
    onkeydown={(e) => e.key === "Enter" && listSubnets()}
  />
  <label>first subnet ID <input class="small mono" bind:value={start} maxlength="6" placeholder="0" /></label>
  <label>count <input class="small" type="number" min="1" max="4096" bind:value={count} placeholder="16" /></label>
  <button onclick={listSubnets}>List /64s</button>
  <button disabled={!prefix.trim()} onclick={() => onopen(prefix.trim())}>Open in calculator</button>
</div>

{#if error}
  <div class="error">{error}</div>
{/if}

{#if list}
  <section class="list">
    <div class="list-head">
      <strong>{list.prefix}</strong>
      <span class="muted">{list.subnets.length.toLocaleString()} /64 subnet{list.subnets.length === 1 ? "" : "s"}</span>
      <button class="mini" onclick={() => copy("list", list!.subnets.map((s) => s.cidr).join("\n"))}>
        {copied === "list" ? "Copied" : "Copy all"}
      </button>
    </div>
    {#if list.truncated}
      <p class="note">The list stops at subnet ID ffff or at 4,096 entries.</p>
    {/if}
    <div class="table-scroll">
      <table>
        <thead><tr><th>Subnet ID</th><th>Prefix</th></tr></thead>
        <tbody>
          {#each list.subnets as s (s.subnetId)}
            <tr><td class="mono">{s.subnetId}</td><td class="mono">{s.cidr}</td></tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>
{/if}

<style>
  .intro {
    font-size: 0.82rem;
    color: var(--muted);
    margin: 0 0 1rem;
    max-width: 720px;
  }
  .controls {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.6rem;
    margin-bottom: 1rem;
  }
  label {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    font-size: 0.82rem;
    color: var(--muted);
  }
  input {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.6rem;
    color: var(--fg);
    font-size: 0.9rem;
  }
  input:focus {
    outline: none;
    border-color: var(--accent);
  }
  .mac {
    flex: 0 1 340px;
    font-family: var(--mono);
  }
  .prefix {
    flex: 1 1 280px;
    font-family: var(--mono);
  }
  .small {
    width: 5rem;
  }
  button {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.9rem;
    color: var(--fg);
    font-size: 0.85rem;
    cursor: pointer;
  }
  button:hover:not(:disabled) {
    border-color: var(--accent);
  }
  button:disabled {
    opacity: 0.5;
    cursor: default;
  }
  button.primary {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--accent-fg);
    font-weight: 600;
  }
  .mini {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    font-size: 0.72rem;
    padding: 0.1rem 0.5rem;
  }
  .card {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.9rem 1rem;
    margin-bottom: 1rem;
    display: grid;
    grid-template-columns: 1fr auto;
    gap: 0.5rem 1rem;
    align-items: center;
  }
  .big {
    font-size: 1.25rem;
    font-weight: 600;
  }
  dl {
    grid-column: 1 / -1;
    display: grid;
    grid-template-columns: 110px 1fr;
    gap: 0.25rem 0.75rem;
    margin: 0;
    font-size: 0.82rem;
  }
  dt {
    color: var(--muted);
  }
  dd {
    margin: 0;
  }
  .mono {
    font-family: var(--mono);
  }
  .muted {
    color: var(--muted);
    font-size: 0.8rem;
  }
  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-size: 0.85rem;
    margin-bottom: 1rem;
  }
  .list-head {
    display: flex;
    align-items: baseline;
    gap: 0.6rem;
    margin-bottom: 0.4rem;
  }
  .note {
    font-size: 0.76rem;
    color: #b7791f;
    margin: 0.3rem 0;
  }
  .table-scroll {
    max-height: 420px;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: 6px;
  }
  table {
    border-collapse: collapse;
    width: 100%;
    font-size: 0.82rem;
  }
  th {
    text-align: left;
    color: var(--muted);
    font-weight: 500;
    padding: 0.4rem 0.75rem;
    border-bottom: 1px solid var(--border);
    position: sticky;
    top: 0;
    background: var(--sidebar-bg);
  }
  td {
    padding: 0.3rem 0.75rem;
    border-bottom: 1px solid var(--border);
  }
</style>
