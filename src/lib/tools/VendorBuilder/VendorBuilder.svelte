<script lang="ts">
  // Generic vendor command builder (Cisco IOS, Cisco FTD, PAN-OS): area tabs
  // from a spec, plus saved commands. Same look and output box as the
  // Fortinet builder; form styles apply to the tab components through
  // :global under .fb.
  import { loadCollection, saveCollection } from "$lib/store";
  import type { SavedCommand } from "$lib/tools/types";
  import SavedCommands from "../FortinetBuilder/SavedCommands.svelte";
  import AreaForm from "./AreaForm.svelte";
  import type { VendorSpec } from "./spec";
  import { vendorState } from "./state.svelte";

  interface Props {
    spec: VendorSpec;
  }
  let { spec }: Props = $props();

  // Each wrapper passes a fixed spec, so reading it once is intended.
  // svelte-ignore state_referenced_locally
  const st = vendorState(spec);
  let saved = $state<SavedCommand[]>([]);
  let storeError = $state("");

  $effect(() => {
    loadCollection<SavedCommand>(spec.collection)
      .then((l) => {
        saved = l.items;
        if (l.recoveredTo) {
          storeError = `The saved commands file was unreadable and was moved aside as ${l.recoveredTo}.`;
        }
      })
      .catch((e) => (storeError = String(e)));
  });

  async function persist(next: SavedCommand[]) {
    try {
      await saveCollection(spec.collection, next);
      saved = next;
      storeError = "";
    } catch (e) {
      storeError = `Could not save: ${e}`;
    }
  }

  function add(category: string, title: string, notes: string, command: string) {
    const item: SavedCommand = {
      id: crypto.randomUUID(),
      title,
      category,
      command,
      notes,
      createdAt: new Date().toISOString(),
    };
    persist([item, ...saved]);
  }
</script>

<div class="panel fb">
  <header>
    <h1>{spec.name}</h1>
    <p class="sub">{spec.sub}</p>
  </header>

  <p class="draft">
    Draft command set, pending validation on real devices. Check each command against your software version
    (for example with <code>?</code>) before running it in production.
  </p>

  {#if spec.platform}
    <div class="platform">
      <label for="{spec.id}-platform">{spec.platform.label}</label>
      <select id="{spec.id}-platform" bind:value={st.platform}>
        {#each spec.platform.options as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
      </select>
    </div>
  {/if}

  <div class="tabs" role="tablist">
    {#each spec.areas as a (a.id)}
      <button role="tab" aria-selected={st.tab === a.id} class:active={st.tab === a.id} onclick={() => (st.tab = a.id)}>{a.label}</button>
    {/each}
    <button role="tab" aria-selected={st.tab === "saved"} class:active={st.tab === "saved"} onclick={() => (st.tab = "saved")}>
      Saved{#if saved.length > 0}<span class="count">{saved.length}</span>{/if}
    </button>
  </div>

  {#if storeError}<div class="error">{storeError}</div>{/if}

  <!-- Keep every form mounted so switching tabs never loses input. -->
  {#each spec.areas as a (a.id)}
    <div hidden={st.tab !== a.id}>
      <AreaForm {spec} area={a} onsave={(t, n, c) => add(a.id, t, n, c)} />
    </div>
  {/each}
  <div hidden={st.tab !== "saved"}>
    <SavedCommands items={saved} onchange={persist} exportName="{spec.filePrefix}-commands.txt" />
  </div>
</div>

<style>
  .panel {
    padding: 1.5rem 2rem 2rem;
    box-sizing: border-box;
    width: 100%;
    max-width: 1100px;
  }

  header h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }

  .sub {
    margin: 0 0 1rem;
    color: var(--muted);
    font-size: 0.85rem;
  }

  .tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 0.25rem;
    border-bottom: 1px solid var(--border);
    margin-bottom: 1rem;
  }

  .tabs button {
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    padding: 0.45rem 0.9rem;
    font-size: 0.86rem;
    cursor: pointer;
  }

  .tabs button.active {
    color: var(--fg);
    border-bottom-color: var(--accent);
  }

  .count {
    margin-left: 0.35rem;
    font-size: 0.7rem;
    background: var(--accent);
    color: var(--accent-fg);
    border-radius: 0.6rem;
    padding: 0 0.35rem;
  }

  /* Shared form styles for the tab components. */
  .fb :global(.help) {
    font-size: 0.84rem;
    margin: 0 0 0.9rem;
    color: var(--fg);
  }

  .fb :global(.grid) {
    display: flex;
    flex-wrap: wrap;
    gap: 0.75rem;
    margin-bottom: 0.75rem;
  }

  .fb :global(.field) {
    display: flex;
    flex-direction: column;
    flex: 2 1 200px;
    min-width: 0;
  }

  .fb :global(.field.small) {
    flex: 1 1 120px;
  }

  .fb :global(label) {
    font-size: 0.78rem;
    color: var(--muted);
    margin-bottom: 0.3rem;
  }

  .fb :global(input:not([type="checkbox"]):not([type="radio"])),
  .fb :global(select),
  .fb :global(textarea) {
    width: 100%;
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.55rem;
    color: var(--fg);
    font-size: 0.88rem;
  }

  .fb :global(input:focus),
  .fb :global(select:focus),
  .fb :global(textarea:focus) {
    outline: none;
    border-color: var(--accent);
  }

  .fb :global(input:disabled),
  .fb :global(select:disabled) {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .fb :global(.bad) {
    border-color: var(--error-border) !important;
    background: var(--error-bg) !important;
  }

  .fb :global(input[type="checkbox"]),
  .fb :global(input[type="radio"]) {
    margin: 0 0.3rem 0 0;
    accent-color: var(--accent);
  }

  .fb :global(.checks) {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.6rem 1.1rem;
    margin: 0.2rem 0 0.6rem;
  }

  .fb :global(.check) {
    display: inline-flex;
    align-items: center;
    font-size: 0.82rem;
    margin: 0;
    color: var(--fg);
  }

  .fb :global(.mono) {
    font-family: var(--mono);
  }

  .fb :global(.muted) {
    color: var(--muted);
  }

  .fb :global(.note) {
    font-size: 0.78rem;
    margin: 0.2rem 0 0.4rem;
  }

  .fb :global(code) {
    font-family: var(--mono);
    font-size: 0.82em;
    background: var(--sidebar-bg);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 0 0.25rem;
  }

  .fb :global(.warnline) {
    font-size: 0.8rem;
    border-left: 3px solid #c69026;
    padding: 0.2rem 0.6rem;
    margin: 0.2rem 0 0.6rem;
  }

  .fb :global(.action) {
    background: var(--accent);
    border: 1px solid var(--accent);
    border-radius: 6px;
    padding: 0.45rem 1.1rem;
    color: var(--accent-fg);
    font-weight: 600;
    font-size: 0.84rem;
    cursor: pointer;
  }

  .fb :global(.secondary) {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.4rem 0.85rem;
    color: var(--fg);
    font-size: 0.82rem;
    cursor: pointer;
    white-space: nowrap;
  }

  .fb :global(.sm) {
    padding: 0.25rem 0.6rem;
    font-size: 0.78rem;
  }

  .fb :global(button:disabled) {
    opacity: 0.5;
    cursor: default;
  }

  .fb :global(.link) {
    background: none;
    border: none;
    padding: 0;
    color: var(--accent);
    cursor: pointer;
    font-size: inherit;
    text-decoration: underline;
  }

  .fb :global(.error) {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.55rem 0.8rem;
    font-size: 0.82rem;
    margin-bottom: 0.8rem;
    white-space: pre-wrap;
  }

  .draft {
    font-size: 0.78rem;
    border-left: 3px solid #c69026;
    padding: 0.25rem 0.6rem;
    margin: 0 0 0.9rem;
    color: var(--muted);
  }

  .platform {
    display: flex;
    align-items: center;
    gap: 0.6rem;
    margin-bottom: 0.8rem;
  }

  .platform label {
    margin: 0;
  }

  .platform select {
    width: auto;
    min-width: 16rem;
  }
</style>
