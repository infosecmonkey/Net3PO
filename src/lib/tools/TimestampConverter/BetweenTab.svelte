<script lang="ts">
  // Time between two timestamps: exact elapsed time, calendar breakdown in a
  // chosen zone, weeks, Monday to Friday days and clock changes in between.
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import ZoneSelect from "./ZoneSelect.svelte";
  import { between as st } from "./state.svelte";
  import { localZone } from "./zones";
  import type { TsBetween } from "./types";

  let result = $state<TsBetween | null>(null);
  let error = $state("");
  let copied = $state("");
  let timer: ReturnType<typeof setTimeout> | undefined;

  async function run() {
    if (!st.from.trim() || !st.to.trim()) {
      result = null;
      error = "";
      return;
    }
    try {
      result = await invoke<TsBetween>("ts_between", { from: st.from, to: st.to, zone: st.zone, business: st.business });
      error = "";
    } catch (e) {
      result = null;
      error = String(e);
    }
  }

  function changed() {
    clearTimeout(timer);
    timer = setTimeout(() => void run(), 200);
  }

  function swap() {
    [st.from, st.to] = [st.to, st.from];
    void run();
  }

  async function copy(key: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      copied = key;
      setTimeout(() => (copied = ""), 1200);
    } catch {
      copied = "";
    }
  }

  const rows = $derived.by(() => {
    if (!result) return [];
    const r = result;
    const out: { key: string; label: string; value: string }[] = [
      { key: "cal", label: `Calendar (${st.zone})`, value: r.calendar },
      { key: "weeks", label: "Weeks", value: r.weeks },
      { key: "days", label: "Days", value: r.elapsed.days },
      { key: "hours", label: "Hours", value: r.elapsed.hours },
      { key: "minutes", label: "Minutes", value: r.elapsed.minutes },
      { key: "seconds", label: "Seconds", value: r.elapsed.seconds },
      { key: "clock", label: "HH:MM:SS", value: r.elapsed.clock },
      { key: "iso", label: "ISO 8601", value: r.elapsed.iso },
    ];
    if (r.businessDays !== null) out.splice(2, 0, { key: "biz", label: "Business days (Mon to Fri)", value: String(r.businessDays) });
    return out;
  });

  // Run once on open if the inputs survived a tab or tool switch.
  onMount(() => void run());
</script>

<div class="row">
  <label class="field grow">From
    <span class="pair">
      <input class="mono grow" bind:value={st.from} oninput={changed} spellcheck="false" autocapitalize="off" placeholder="2026-01-15 09:00, a Unix time or 30 days ago" />
      <button class="second" onclick={() => { st.from = "now"; void run(); }}>Now</button>
    </span>
  </label>
  <button class="second swap" onclick={swap} title="Swap From and To" aria-label="Swap From and To">⇄</button>
  <label class="field grow">To
    <span class="pair">
      <input class="mono grow" bind:value={st.to} oninput={changed} spellcheck="false" autocapitalize="off" placeholder="2026-03-01T17:30:00Z or in 6 months" />
      <button class="second" onclick={() => { st.to = "now"; void run(); }}>Now</button>
    </span>
  </label>
</div>
<div class="row">
  <label class="zone">Zone for dates without an offset and calendar math
    <ZoneSelect value={st.zone} onchange={(z) => { st.zone = z; void run(); }} />
  </label>
  <button class="link" onclick={() => { st.zone = localZone; void run(); }}>This computer</button>
  <button class="link" onclick={() => { st.zone = "UTC"; void run(); }}>UTC</button>
  <label class="check"><input type="checkbox" bind:checked={st.business} onchange={() => void run()} /> Business days</label>
</div>

{#if error}<div class="error">{error}</div>{/if}

{#if result}
  {@const r = result}
  <div class="card">
    <div class="ends">
      <div><span class="muted">From</span> <span class="mono">{r.from.zoned}</span> <span class="muted">({r.from.label})</span></div>
      <div><span class="muted">To</span> <span class="mono">{r.to.zoned}</span> <span class="muted">({r.to.label})</span></div>
    </div>
    {#each [...r.from.notes.map((n) => `From: ${n}`), ...r.to.notes.map((n) => `To: ${n}`), ...r.notes] as n (n)}
      <div class="note">{n}</div>
    {/each}
    <div class="big">{r.negative ? "-" : ""}{r.calendar}</div>
    <table>
      <tbody>
        {#each rows as f (f.key)}
          <tr>
            <th>{f.label}</th>
            <td class="mono">{f.value}</td>
            <td><button class="mini" onclick={() => copy(f.key, f.value)}>{copied === f.key ? "Copied" : "Copy"}</button></td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if r.businessDays !== null}
      <p class="hint">Business days count Monday to Friday dates from the From date up to the To date: the start day is counted, the end day is not. Holidays are not known.</p>
    {/if}
    {#if r.transitions.length}
      <h3>Clock changes in {st.zone}</h3>
      <ul class="mono small">
        {#each r.transitions as t (t)}<li>{t}</li>{/each}
      </ul>
      {#if r.moreTransitions}<p class="hint">and {r.moreTransitions} more</p>{/if}
    {/if}
  </div>
{/if}

<style>
  .field {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    font-size: 0.78rem;
    color: var(--muted);
    min-width: 16rem;
  }

  .pair {
    display: flex;
    gap: 0.4rem;
  }

  .swap {
    align-self: flex-end;
    padding: 0.5rem 0.7rem;
  }

  .check {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    font-size: 0.82rem;
  }

  .ends {
    display: flex;
    flex-direction: column;
    gap: 0.2rem;
    font-size: 0.84rem;
    margin-bottom: 0.4rem;
  }

  .big {
    font-size: 1.15rem;
    font-weight: 600;
    margin: 0.5rem 0 0.6rem;
  }

  h3 {
    font-size: 0.86rem;
    margin: 0.9rem 0 0.3rem;
  }

  .small {
    font-size: 0.8rem;
    margin: 0;
    padding-left: 1.2rem;
  }
</style>
