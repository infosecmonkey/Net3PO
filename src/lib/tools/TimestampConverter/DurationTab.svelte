<script lang="ts">
  // Durations: one value in every notation, and the total and average of a
  // list of durations in mixed notations.
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { durations as st } from "./state.svelte";
  import { DURATION_ROWS, type TsDuration, type TsSum } from "./types";

  let result = $state<TsDuration | null>(null);
  let error = $state("");
  let sum = $state<TsSum | null>(null);
  let sumError = $state("");
  let copied = $state("");
  let timer: ReturnType<typeof setTimeout> | undefined;
  let sumTimer: ReturnType<typeof setTimeout> | undefined;

  async function run() {
    if (!st.input.trim()) {
      result = null;
      error = "";
      return;
    }
    try {
      result = await invoke<TsDuration>("ts_duration", { input: st.input });
      error = "";
    } catch (e) {
      result = null;
      error = String(e);
    }
  }

  async function runSum() {
    if (!st.sum.trim()) {
      sum = null;
      sumError = "";
      return;
    }
    try {
      sum = await invoke<TsSum>("ts_duration_sum", { text: st.sum });
      sumError = "";
    } catch (e) {
      sum = null;
      sumError = String(e);
    }
  }

  function changed() {
    clearTimeout(timer);
    timer = setTimeout(() => void run(), 200);
  }

  function sumChanged() {
    clearTimeout(sumTimer);
    sumTimer = setTimeout(() => void runSum(), 250);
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

  // Run once on open if the inputs survived a tab or tool switch.
  onMount(() => {
    void run();
    void runSum();
  });
</script>

<div class="row">
  <input class="mono grow" bind:value={st.input} oninput={changed} spellcheck="false" autocapitalize="off" placeholder="93784, 1d 2h 3m 4s, 26:03:04, 1-02:03:04, 1.5h or PT2H30M" aria-label="Duration" />
</div>
<p class="hint">
  A bare number is seconds. Units: ms, s, m (minutes), h, d, w, or the words. Clock forms: HH:MM:SS, MM:SS,
  D-HH:MM:SS (ps), d.HH:MM:SS (.NET). ISO 8601 with days, hours, minutes and seconds.
</p>

{#if error}<div class="error">{error}</div>{/if}

{#if result}
  {@const r = result}
  <div class="card">
    <div class="head">Read as <strong>{r.label}</strong></div>
    {#each r.notes as n (n)}<div class="note">{n}</div>{/each}
    <table>
      <tbody>
        {#each DURATION_ROWS as f (f.key)}
          {@const v = String(r[f.key])}
          <tr>
            <th>{f.label}</th>
            <td class="mono">{v}</td>
            <td><button class="mini" onclick={() => copy(f.key, v)}>{copied === f.key ? "Copied" : "Copy"}</button></td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

<h3>Sum</h3>
<div class="sumgrid">
  <textarea class="mono" bind:value={st.sum} oninput={sumChanged} spellcheck="false" rows="8" placeholder={"one duration per line, any notation\n1h 20m\n00:45:30\n95m"} aria-label="Durations to add"></textarea>
  <div>
    {#if sumError}<div class="error">{sumError}</div>{/if}
    {#if sum}
      {@const s = sum}
      {#if s.total && s.average}
        <table>
          <tbody>
            <tr><th>Lines added</th><td class="mono">{s.count}</td><td></td></tr>
            {#each [["Total", s.total.short, "ts"], ["Total HH:MM:SS", s.total.clock, "tc"], ["Total hours", s.total.hours, "th"], ["Average", s.average.short, "as"], ["Average HH:MM:SS", s.average.clock, "ac"]] as [label, value, key] (key)}
              <tr>
                <th>{label}</th>
                <td class="mono">{value}</td>
                <td><button class="mini" onclick={() => copy(key, value)}>{copied === key ? "Copied" : "Copy"}</button></td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
      {#each s.errors as e (e.line)}
        <div class="note">Line {e.line} skipped (<span class="mono">{e.text}</span>): {e.message}</div>
      {/each}
    {/if}
  </div>
</div>

<style>
  h3 {
    font-size: 0.92rem;
    margin: 1.2rem 0 0.5rem;
  }

  .sumgrid {
    display: grid;
    grid-template-columns: minmax(14rem, 1fr) minmax(14rem, 1.2fr);
    gap: 1rem;
    align-items: start;
  }

  textarea {
    width: 100%;
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.6rem;
    color: var(--fg);
    font-size: 0.85rem;
    resize: vertical;
  }

  textarea:focus {
    outline: none;
    border-color: var(--accent);
  }
</style>
