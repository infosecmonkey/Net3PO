<script lang="ts">
  // One area tab of a vendor builder: the form from the spec, the FortiOS
  // equivalent, notes, and the shared command box.
  import { invoke } from "@tauri-apps/api/core";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import type { BuildError } from "$lib/tools/types";
  import CommandOutput from "../FortinetBuilder/CommandOutput.svelte";
  import { hintText, segments, visible, type Area, type Field, type VendorSpec } from "./spec";
  import { vendorState } from "./state.svelte";

  interface Props {
    spec: VendorSpec;
    area: Area;
    onsave: (title: string, notes: string, command: string) => void;
  }
  let { spec, area, onsave }: Props = $props();

  // Form values live in the module store (they survive tool switches), so
  // they are read from there rather than passed down and mutated as a prop.
  const st = $derived(vendorState(spec));
  const values = $derived(st.values[area.id]);
  const platform = $derived(st.platform);

  let command = $state("");
  let error = $state<BuildError | null>(null);

  type Group = { kind: "inputs" | "checks"; fields: Field[] } | { kind: "heading"; label: string };

  // Consecutive inputs share a grid row, consecutive checkboxes a checks row.
  const groups = $derived.by(() => {
    const out: Group[] = [];
    for (const f of area.fields) {
      if (!visible(f, values, platform)) continue;
      if (f.type === "heading") {
        out.push({ kind: "heading", label: f.label });
        continue;
      }
      const kind = f.type === "check" ? "checks" : "inputs";
      const last = out[out.length - 1];
      if (last && last.kind === kind) last.fields.push(f);
      else out.push({ kind, fields: [f] });
    }
    return out;
  });

  $effect(() => {
    // Only visible fields are sent; hidden ones fall back to the Rust
    // defaults, so a stale value in a hidden field can never cause an error.
    const input: Record<string, unknown> = { kind: area.id };
    if (spec.platform) input.platform = platform;
    for (const f of area.fields) {
      if (f.type !== "heading" && visible(f, values, platform)) input[f.key] = values[f.key];
    }
    invoke<string>(spec.command, { input })
      .then((c) => {
        command = c;
        error = null;
      })
      .catch((e) => (error = e as BuildError));
  });

  const bad = (k: string) => error?.field === k;
  const hints = $derived(area.hints.map((h) => hintText(h, platform)).filter((h): h is string => h !== null));
  const warns = $derived((area.warns ?? []).filter((w) => w.when(values, platform)));
  const id = (k: string) => `${spec.id}-${area.id}-${k}`;
  const str = (k: string) => String(values[k] ?? "");
</script>

{#snippet rich(text: string)}
  {#each segments(text) as s, i (i)}{#if s.code}<code>{s.text}</code>{:else}{s.text}{/if}{/each}
{/snippet}

<p class="help">{@render rich(area.help)}</p>

<div class="forti">
  <span class="forti-label">FortiOS equivalent</span>
  {#each area.forti.split("\n") as l, i (i)}<code>{l}</code>{/each}
</div>

{#each groups as g, gi (gi)}
  {#if g.kind === "heading"}
    <h3 class="subhead">{g.label}</h3>
  {:else if g.kind === "inputs"}
    <div class="grid">
      {#each g.fields as f (f.type === "heading" ? f.label : f.key)}
        {#if f.type === "text"}
          <div class="field" class:small={f.small}>
            <label for={id(f.key)}>{f.label}</label>
            {#if f.default}
              <input
                id={id(f.key)}
                class="mono"
                class:bad={bad(f.key)}
                value={str(f.key)}
                oninput={(e) => (values[f.key] = e.currentTarget.value)}
                placeholder={f.placeholder}
                spellcheck="false"
                autocomplete="off"
                use:selectOnFocus
              />
            {:else}
              <input
                id={id(f.key)}
                class="mono"
                class:bad={bad(f.key)}
                value={str(f.key)}
                oninput={(e) => (values[f.key] = e.currentTarget.value)}
                placeholder={f.placeholder}
                spellcheck="false"
                autocomplete="off"
              />
            {/if}
          </div>
        {:else if f.type === "select"}
          <div class="field" class:small={f.small}>
            <label for={id(f.key)}>{f.label}</label>
            <select id={id(f.key)} value={str(f.key)} onchange={(e) => (values[f.key] = e.currentTarget.value)}>
              {#each f.options as o (o.value)}<option value={o.value}>{o.label}</option>{/each}
            </select>
          </div>
        {/if}
      {/each}
    </div>
  {:else}
    <div class="checks">
      {#each g.fields as f (f.type === "heading" ? f.label : f.key)}
        {#if f.type === "check"}
          <label class="check" class:bad-check={bad(f.key)}>
            <input
              type="checkbox"
              checked={values[f.key] === true}
              onchange={(e) => (values[f.key] = e.currentTarget.checked)}
            />
            {@render rich(f.label)}
          </label>
        {/if}
      {/each}
    </div>
  {/if}
{/each}

{#each warns as w (w.text)}
  <p class="warnline">{@render rich(w.text)}</p>
{/each}

{#if hints.length > 0}
  <ul class="hints">
    {#each hints as h (h)}<li>{@render rich(h)}</li>{/each}
  </ul>
{/if}

{#if !command && !error}
  <p class="note muted">Tick at least one command (and fill in what it needs) to build output.</p>
{/if}

<CommandOutput
  category={area.id}
  filePrefix={spec.filePrefix}
  defaultTitle={area.title(values)}
  {command}
  {error}
  onsave={(t, n) => onsave(t, n, command)}
/>

<style>
  .forti {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 0.35rem 0.5rem;
    font-size: 0.78rem;
    margin: -0.4rem 0 0.9rem;
    color: var(--muted);
  }

  .forti-label {
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
  }

  .subhead {
    font-size: 0.8rem;
    font-weight: 600;
    margin: 0.6rem 0 0.4rem;
    color: var(--fg);
  }

  .hints {
    margin: 0.4rem 0 0.2rem;
    padding-left: 1.1rem;
    font-size: 0.78rem;
    color: var(--muted);
  }

  .hints li {
    margin: 0.15rem 0;
  }

  .bad-check {
    color: var(--error-fg);
  }
</style>
