<script lang="ts">
  import { receive } from "$lib/sendto/sendto.svelte";
  // Timestamp converter: paste any common timestamp, see every reading of it
  // in UTC, a chosen zone and this computer's zone. Inferred units, years and
  // zones are stated. The chosen zone is remembered in localStorage.
  import { invoke } from "@tauri-apps/api/core";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { buildTimestampReport } from "./report";
  import { visibleRows, type TsConversion } from "./types";
  import { localZone, zones, zoneGroups } from "./zones";
  import { ui, type Tab } from "./state.svelte";
  import BetweenTab from "./BetweenTab.svelte";
  import DurationTab from "./DurationTab.svelte";
  import MeetingTab from "./MeetingTab.svelte";

  const TABS: { id: Tab; label: string }[] = [
    { id: "convert", label: "Convert" },
    { id: "between", label: "Between" },
    { id: "duration", label: "Duration" },
    { id: "meeting", label: "Meeting grid" },
  ];


  const ZONE_KEY = "net3po.timestamp.zone";
  function savedZone(): string {
    try {
      const z = localStorage.getItem(ZONE_KEY);
      return z && zones.includes(z) ? z : localZone;
    } catch {
      return localZone;
    }
  }

  let input = $state("");
  let zone = $state(savedZone());
  let result = $state<TsConversion | null>(null);
  let copied = $state("");
  let timer: ReturnType<typeof setTimeout> | undefined;

  // Date math: builds an expression the converter reads, so it can be edited.
  const UNITS = ["minutes", "hours", "days", "weeks", "months", "years"];
  let amount = $state("");
  let unit = $state("days");
  let dir = $state<"after-now" | "before-now" | "after-ts" | "before-ts">("after-now");
  const amountOk = $derived(/^\d{1,6}$/.test(amount.trim()));

  function applyMath() {
    if (!amountOk) return;
    const n = amount.trim();
    const u = n === "1" ? unit.replace(/s$/, "") : unit;
    const base = input.trim();
    if (dir === "after-now") input = `${n} ${u} from now`;
    else if (dir === "before-now") input = `${n} ${u} ago`;
    else if (!base) return;
    else if (dir === "after-ts") input = `${base} + ${n} ${u}`;
    else input = `${base} - ${n} ${u}`;
    void convert();
  }

  async function convert() {
    if (!input.trim()) {
      result = null;
      return;
    }
    result = await invoke<TsConversion>("ts_convert", { input, zone, local: localZone });
  }

  function setZone(z: string) {
    zone = z;
    try {
      if (z === localZone) localStorage.removeItem(ZONE_KEY);
      else localStorage.setItem(ZONE_KEY, z);
    } catch {
      // Storage can be unavailable; the choice just is not remembered.
    }
    void convert();
  }

  function changed() {
    clearTimeout(timer);
    timer = setTimeout(() => void convert(), 200);
  }

  async function now() {
    result = await invoke<TsConversion>("ts_now", { zone, local: localZone });
    input = result.readings[0]?.formats.unixSeconds ?? "";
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

  // Send To: offline, so convert right away.
  receive("timestamp-converter", (v) => {
    ui.tab = "convert";
    input = v.value;
    void convert();
  });
</script>

<div class="panel">
  <header>
    <h1>Timestamp Converter</h1>
    <p class="sub">
      Unix seconds, milliseconds, microseconds or nanoseconds, Windows FILETIME and AD timestamps,
      LDAP generalized time, ISO 8601, RFC 2822 and syslog dates, and date math from now or from a timestamp. Time
      between two dates, durations in every notation, and a meeting grid across time zones. Offline.
    </p>
  </header>

  <div class="tabs" role="tablist">
    {#each TABS as t (t.id)}
      <button role="tab" aria-selected={ui.tab === t.id} class:active={ui.tab === t.id} onclick={() => (ui.tab = t.id)}>{t.label}</button>
    {/each}
  </div>

  {#if ui.tab === "between"}
    <BetweenTab />
  {:else if ui.tab === "duration"}
    <DurationTab />
  {:else if ui.tab === "meeting"}
    <MeetingTab />
  {:else}

  <div class="row">
    <input class="mono grow" bind:value={input} oninput={changed} spellcheck="false" autocapitalize="off" placeholder="paste a timestamp" aria-label="Timestamp" />
    <button class="second" onclick={now}>Now</button>
  </div>
  <div class="row math">
    <input class="mono amount" bind:value={amount} inputmode="numeric" placeholder="30" aria-label="Amount" onkeydown={(e) => e.key === "Enter" && applyMath()} />
    <select bind:value={unit} aria-label="Unit">
      {#each UNITS as u (u)}<option value={u}>{u}</option>{/each}
    </select>
    <select bind:value={dir} aria-label="Direction">
      <option value="after-now">from now</option>
      <option value="before-now">before now</option>
      <option value="after-ts" disabled={!input.trim()}>after the timestamp above</option>
      <option value="before-ts" disabled={!input.trim()}>before the timestamp above</option>
    </select>
    <button class="second" onclick={applyMath} disabled={!amountOk || ((dir === "after-ts" || dir === "before-ts") && !input.trim())}>Calculate</button>
    <span class="hint">or type <span class="mono">90 days ago</span>, <span class="mono">in 6 months</span>, <span class="mono">&lt;timestamp&gt; + 30d</span></span>
  </div>
  <div class="row">
    <label class="zone">Show in
      <select class="mono" value={zone} onchange={(e) => setZone(e.currentTarget.value)} aria-label="Time zone">
        <optgroup label="Common">
          <option value={localZone}>{localZone} (this computer)</option>
          {#if localZone !== "UTC"}<option value="UTC">UTC</option>{/if}
        </optgroup>
        {#each zoneGroups as g (g.region)}
          <optgroup label={g.region}>
            {#each g.zones as z (z)}<option value={z}>{z}</option>{/each}
          </optgroup>
        {/each}
      </select>
    </label>
    <button class="link" onclick={() => setZone(localZone)}>This computer ({localZone})</button>
    <button class="link" onclick={() => setZone("UTC")}>UTC</button>
    <span class="spacer"></span>
    {#if result?.readings.length}
      <ExportMenu build={() => (result ? buildTimestampReport(input, zone, result) : null)} name="timestamp" />
    {/if}
  </div>

  {#if result?.error}<div class="error">{result.error}</div>{/if}

  {#if result?.readings.length}
    {@const likely = result.readings.filter((r) => r.plausible)}
    {@const unlikely = result.readings.filter((r) => !r.plausible)}
    {#each likely as r, i (i)}
      <div class="card">
        <div class="head">Read as <strong>{r.label}</strong></div>
        {#each r.notes as n (n)}<div class="note">{n}</div>{/each}
        <table>
          <tbody>
            {#each visibleRows(r.formats) as f (f.key)}
              <tr>
                <th>{f.label}</th>
                <td class="mono">{f.value}</td>
                <td><button class="mini" onclick={() => copy(`${i}${f.key}`, f.value)}>{copied === `${i}${f.key}` ? "Copied" : "Copy"}</button></td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/each}
    {#if unlikely.length}
      <details open={likely.length === 0}>
        <summary>{unlikely.length} other reading{unlikely.length === 1 ? "" : "s"} outside 1990 to 2100</summary>
        <table class="others">
          <tbody>
            {#each unlikely as r, i (i)}
              <tr><th>{r.label}</th><td class="mono">{r.formats.isoUtc}</td></tr>
            {/each}
          </tbody>
        </table>
      </details>
    {/if}
  {/if}
{/if}
</div>

<style>
  .panel {
    padding: 1.5rem 2rem;
    max-width: 1150px;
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

  .panel :global(.row) {
    display: flex;
    align-items: center;
    gap: 0.6rem;
    margin-bottom: 0.7rem;
    flex-wrap: wrap;
  }

  .panel :global(input),
  .panel :global(select) {
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.6rem;
    color: var(--fg);
    font-size: 0.9rem;
  }

  .panel :global(input:focus),
  .panel :global(select:focus) {
    outline: none;
    border-color: var(--accent);
  }

  .panel :global(.grow) {
    flex: 1;
    min-width: 0;
  }

  .panel :global(.mono) {
    font-family: var(--mono);
  }

  .panel :global(.zone) {
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.82rem;
    color: var(--muted);
  }

  .panel :global(.zone) :global(select) {
    max-width: 20rem;
    font-size: 0.82rem;
    padding: 0.35rem 0.5rem;
  }

  .panel :global(.spacer) {
    flex: 1;
  }

  .panel :global(.math) :global(select) {
    font-size: 0.85rem;
    padding: 0.4rem 0.5rem;
  }

  .panel :global(.amount) {
    width: 6rem;
  }

  .panel :global(.hint) {
    font-size: 0.76rem;
    color: var(--muted);
  }

  .panel :global(.second) {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 1rem;
    color: var(--fg);
    font-size: 0.85rem;
    cursor: pointer;
  }

  .panel :global(.link) {
    background: none;
    border: none;
    color: var(--accent);
    font-size: 0.78rem;
    cursor: pointer;
    padding: 0;
  }

  .panel :global(.error) {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-size: 0.82rem;
  }

  .panel :global(.card) {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.7rem 0.9rem;
    margin-bottom: 0.7rem;
  }

  .panel :global(.head) {
    font-size: 0.86rem;
    margin-bottom: 0.4rem;
  }

  .panel :global(.note) {
    border-left: 3px solid #b7791f;
    padding: 0.2rem 0.6rem;
    font-size: 0.8rem;
    margin: 0.3rem 0;
  }

  .panel :global(table) {
    border-collapse: collapse;
    width: 100%;
  }

  .panel :global(th) {
    text-align: left;
    font-weight: 500;
    color: var(--muted);
    font-size: 0.8rem;
    padding: 0.22rem 1rem 0.22rem 0;
    white-space: nowrap;
    width: 1%;
  }

  .panel :global(td) {
    font-size: 0.84rem;
    padding: 0.22rem 0;
  }

  .panel :global(td:last-child) {
    text-align: right;
    width: 1%;
    white-space: nowrap;
    padding-left: 0.6rem;
  }

  .panel :global(.mini) {
    white-space: nowrap;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    color: var(--fg);
    font-size: 0.7rem;
    padding: 0.08rem 0.45rem;
    cursor: pointer;
  }

  .panel :global(summary) {
    font-size: 0.8rem;
    color: var(--muted);
    cursor: pointer;
  }

  .panel :global(.others) :global(td) {
    color: var(--muted);
  }

  .panel :global(.muted) {
    color: var(--muted);
  }

  .tabs {
    display: flex;
    gap: 0.25rem;
    border-bottom: 1px solid var(--border);
    margin-bottom: 1rem;
    flex-wrap: wrap;
  }

  .tabs button {
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    padding: 0.4rem 0.8rem;
    font-size: 0.85rem;
    cursor: pointer;
  }

  .tabs button.active {
    color: var(--fg);
    border-bottom-color: var(--accent);
  }
</style>
