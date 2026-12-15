<script lang="ts">
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import { target, setTransport } from "./state.svelte";
  import type { Transport } from "./types";

  let { disabled = false, label = "Target" }: { disabled?: boolean; label?: string } = $props();

  const TRANSPORTS: { id: Transport; label: string }[] = [
    { id: "udp", label: "UDP" },
    { id: "tcp", label: "TCP" },
    { id: "tls", label: "TLS" },
  ];
</script>

<div class="row">
  <div class="field grow">
    <label for="sip-target">{label}</label>
    <input
      id="sip-target"
      class="mono"
      bind:value={target.host}
      placeholder="host, IP or sip: URI, optional :port"
      spellcheck="false"
      autocomplete="off"
      {disabled}
    />
  </div>
  <div class="field">
    <span class="lbl">Transport</span>
    <div class="seg" role="radiogroup" aria-label="Transport">
      {#each TRANSPORTS as t (t.id)}
        <button
          role="radio"
          aria-checked={target.transport === t.id}
          class:on={target.transport === t.id}
          onclick={() => setTransport(t.id)}
          {disabled}>{t.label}</button
        >
      {/each}
    </div>
  </div>
  <div class="field">
    <label for="sip-port">Port</label>
    <input id="sip-port" class="mono num-in" bind:value={target.port} placeholder="port" use:selectOnFocus {disabled} />
  </div>
  {#if target.transport === "tls"}
    <label class="opt"><input type="checkbox" bind:checked={target.ignoreTls} {disabled} /> Ignore certificate errors</label>
  {/if}
</div>

<style>
  .seg {
    display: flex;
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: hidden;
  }

  .seg button {
    background: var(--input-bg);
    border: none;
    border-right: 1px solid var(--border);
    color: var(--muted);
    padding: 0.45rem 0.75rem;
    font-size: 0.82rem;
    cursor: pointer;
  }

  .seg button:last-child {
    border-right: none;
  }

  .seg button.on {
    background: var(--accent);
    color: var(--accent-fg);
  }

  .seg button:disabled {
    cursor: default;
  }
</style>
