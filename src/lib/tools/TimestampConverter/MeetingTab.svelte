<script lang="ts">
  // Meeting grid: 24 one-hour slots from midnight in the first zone, shown
  // in every chosen zone, with working hours shaded and the hours where
  // everyone is working highlighted. Click a slot to copy it in every zone.
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import ZoneSelect from "./ZoneSelect.svelte";
  import { meeting as st, saveMeeting } from "./state.svelte";
  import { today } from "./zones";
  import type { TsMeeting } from "./types";

  const MAX_ZONES = 12;
  const HOURS = Array.from({ length: 25 }, (_, i) => i);

  let result = $state<TsMeeting | null>(null);
  let error = $state("");
  let copied = $state(-1);

  async function run() {
    if (!st.zones.length) {
      result = null;
      error = "";
      return;
    }
    try {
      result = await invoke<TsMeeting>("ts_meeting", {
        date: st.date || today(),
        zones: st.zones,
        workStart: st.start,
        workEnd: st.end,
        weekdaysOnly: st.weekdaysOnly,
      });
      error = "";
    } catch (e) {
      result = null;
      error = String(e);
    }
  }

  function changed() {
    saveMeeting();
    void run();
  }

  function addZone(z: string) {
    if (!z || st.zones.includes(z) || st.zones.length >= MAX_ZONES) return;
    st.zones = [...st.zones, z];
    changed();
  }

  function removeZone(z: string) {
    st.zones = st.zones.filter((x) => x !== z);
    changed();
  }

  function makeFirst(z: string) {
    st.zones = [z, ...st.zones.filter((x) => x !== z)];
    changed();
  }

  async function copySlot(i: number) {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(result.copy[i]);
      copied = i;
      setTimeout(() => (copied = -1), 1200);
    } catch {
      copied = -1;
    }
  }

  const label = (h: number) => `${String(h).padStart(2, "0")}:00`;

  onMount(() => void run());
</script>

<div class="row">
  <label class="field">Date (in the first zone)
    <input type="date" class="mono" bind:value={st.date} onchange={() => void run()} placeholder="today" />
  </label>
  <label class="field">Working hours
    <span class="pair">
      <select bind:value={st.start} onchange={changed} aria-label="Working hours start">
        {#each HOURS.slice(0, 24) as h (h)}<option value={h}>{label(h)}</option>{/each}
      </select>
      <span class="muted">to</span>
      <select bind:value={st.end} onchange={changed} aria-label="Working hours end">
        {#each HOURS.slice(1) as h (h)}<option value={h}>{label(h)}</option>{/each}
      </select>
    </span>
  </label>
  <label class="check"><input type="checkbox" bind:checked={st.weekdaysOnly} onchange={changed} /> Monday to Friday only</label>
  <button class="link" onclick={() => { st.date = ""; void run(); }}>Today</button>
</div>

<div class="row zones">
  {#each st.zones as z, i (z)}
    <span class="chip" class:first={i === 0}>
      {#if i > 0}
        <button class="chipbtn" onclick={() => makeFirst(z)} title="Use as the grid's reference zone">{z}</button>
      {:else}
        <span title="Reference zone: the date and the overlap times are in this zone">{z}</span>
      {/if}
      <button class="x" onclick={() => removeZone(z)} aria-label={`Remove ${z}`}>×</button>
    </span>
  {/each}
  {#if st.zones.length < MAX_ZONES}
    <ZoneSelect value="" placeholder="add a time zone" label="Add a time zone" onchange={addZone} />
  {/if}
</div>

{#if error}<div class="error">{error}</div>{/if}

{#if result}
  {@const r = result}
  {#each r.notes as n (n)}<div class="note">{n}</div>{/each}
  <p class="summary" class:none={!r.overlap.some(Boolean)}>{r.summary}</p>
  <div class="gridwrap">
    <table class="grid">
      <tbody>
        {#each r.rows as row (row.zone)}
          <tr>
            <th class="zname"><span class="mono">{row.zone}</span><span class="off">{row.offset}</span></th>
            {#each row.cells as c, i (i)}
              <td
                class:work={c.working}
                class:overlap={r.overlap[i]}
                class:copied={copied === i}
                title={`${c.weekday} ${c.date} ${c.time}. Click to copy this time in every zone.`}
              >
                <button class="slot mono" onclick={() => copySlot(i)}>
                  {c.time.endsWith(":00") ? c.time.slice(0, 2) : c.time}
                  {#if c.dayShift !== 0}<sup>{c.dayShift > 0 ? `+${c.dayShift}` : c.dayShift}</sup>{/if}
                </button>
              </td>
            {/each}
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <p class="hint">
    Shaded: working hours. Highlighted: everyone is working. +1 or -1: the next or previous day. Click any hour to
    copy that time in every zone. Click a zone name to make it the reference zone.
    {#if copied >= 0}<strong>Copied.</strong>{/if}
  </p>
{/if}

<style>
  .field {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    font-size: 0.78rem;
    color: var(--muted);
  }

  .pair {
    display: flex;
    align-items: center;
    gap: 0.4rem;
  }

  .check {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    font-size: 0.82rem;
    align-self: flex-end;
    padding-bottom: 0.5rem;
  }

  .zones {
    gap: 0.4rem;
  }

  .chip {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 0.15rem 0.3rem 0.15rem 0.7rem;
    font-size: 0.8rem;
    font-family: var(--mono);
  }

  .chip.first {
    border-color: var(--accent);
  }

  .chipbtn,
  .x {
    background: none;
    border: none;
    color: var(--fg);
    cursor: pointer;
    font: inherit;
    padding: 0;
  }

  .x {
    color: var(--muted);
    padding: 0 0.3rem;
  }

  .summary {
    font-size: 0.88rem;
    font-weight: 600;
    margin: 0.6rem 0;
  }

  .summary.none {
    color: var(--muted);
  }

  .gridwrap {
    overflow-x: auto;
    border: 1px solid var(--border);
    border-radius: 8px;
  }

  .grid {
    border-collapse: collapse;
    width: auto;
  }

  .grid th.zname {
    position: sticky;
    left: 0;
    background: var(--bg, var(--input-bg));
    padding: 0.3rem 0.7rem;
    width: auto;
    border-right: 1px solid var(--border);
    z-index: 1;
  }

  .zname span {
    display: block;
  }

  .off {
    font-size: 0.7rem;
    color: var(--muted);
    font-weight: 400;
  }

  .grid td {
    padding: 0;
    text-align: center;
    border-left: 1px solid color-mix(in srgb, var(--border) 50%, transparent);
    width: auto;
  }

  .grid td.work {
    background: color-mix(in srgb, var(--accent) 14%, transparent);
  }

  .grid td.overlap {
    background: color-mix(in srgb, #15935a 38%, transparent);
  }

  .grid td.copied {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }

  .slot {
    background: none;
    border: none;
    color: var(--fg);
    cursor: pointer;
    font-size: 0.78rem;
    padding: 0.45rem 0.35rem;
    min-width: 2.1rem;
  }

  sup {
    font-size: 0.6rem;
    color: var(--muted);
  }
</style>
