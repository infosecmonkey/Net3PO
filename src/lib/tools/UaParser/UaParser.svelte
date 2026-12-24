<script lang="ts">
  // User-Agent Parser. Paste one User-Agent, a request's headers (with
  // Client Hints) or web server log lines. Parsed offline with built-in
  // rules; nothing is looked up.
  import { invoke } from "@tauri-apps/api/core";
  import { open, save } from "@tauri-apps/plugin-dialog";
  import { receive } from "$lib/sendto/sendto.svelte";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import {
    buildReport,
    catLabel,
    CATEGORY_ORDER,
    clientName,
    countBy,
    detailRows,
    deviceName,
    groupValue,
    osName,
    toCsv,
    type Analysis,
    type Entry,
    type GroupKey,
  } from "./model";

  const MAX_ROWS = 500;

  let text = $state("");
  let result = $state<Analysis | null>(null);
  let error = $state("");
  let notice = $state("");
  let copied = $state("");
  let filter = $state("");
  let category = $state("");
  let flaggedOnly = $state(false);
  let pick = $state<{ key: GroupKey; value: string } | null>(null);
  let expanded = $state<string | null>(null);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let seq = 0;

  const entries = $derived(result?.entries ?? []);
  const single = $derived(entries.length === 1 ? entries[0] : null);
  const shown = $derived.by(() => {
    const f = filter.trim().toLowerCase();
    return entries.filter(
      (e) =>
        (!category || e.info.category === category) &&
        (!flaggedOnly || e.info.flagged) &&
        (!pick || groupValue(e, pick.key) === pick.value) &&
        (!f || e.ua.toLowerCase().includes(f) || clientName(e.info).toLowerCase().includes(f) || osName(e.info).toLowerCase().includes(f)),
    );
  });
  const shownRequests = $derived(shown.reduce((s, e) => s + e.count, 0));
  const flaggedCount = $derived(entries.filter((e) => e.info.flagged).reduce((s, e) => s + e.count, 0));
  const categories = $derived(CATEGORY_ORDER.filter((c) => entries.some((e) => e.info.category === c)));
  const groups: { key: GroupKey; title: string }[] = [
    { key: "category", title: "Category" },
    { key: "browser", title: "Client" },
    { key: "os", title: "Operating system" },
    { key: "device", title: "Device" },
  ];

  async function run() {
    clearTimeout(timer);
    error = "";
    const mine = ++seq;
    if (!text.trim()) {
      result = null;
      return;
    }
    try {
      const r = await invoke<Analysis>("ua_parse", { text });
      if (mine !== seq) return;
      result = r;
      if (r.error) error = r.error;
      expanded = null;
    } catch (e) {
      error = String(e);
    }
  }

  function onInput() {
    clearTimeout(timer);
    timer = setTimeout(() => void run(), 300);
  }

  function clearAll() {
    text = "";
    result = null;
    error = "";
    notice = "";
    filter = "";
    category = "";
    flaggedOnly = false;
    pick = null;
  }

  async function openFile() {
    error = "";
    notice = "";
    try {
      const path = await open({ multiple: false, filters: [{ name: "Logs and text", extensions: ["log", "txt", "csv", "json", "*"] }] });
      if (!path || Array.isArray(path)) return;
      const f = await invoke<{ text: string; cut: boolean }>("ua_read_file", { path });
      text = f.text;
      if (f.cut) notice = "The file is larger than 5 MB; only the first 5 MB were read.";
      await run();
    } catch (e) {
      error = String(e);
    }
  }

  async function saveCsv() {
    error = "";
    try {
      const path = await save({ defaultPath: "user-agents.csv", filters: [{ name: "CSV", extensions: ["csv"] }] });
      if (!path) return;
      await invoke("ua_save_file", { path, text: toCsv(shown) });
      notice = "Saved.";
    } catch (e) {
      error = String(e);
    }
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

  function togglePick(key: GroupKey, value: string) {
    pick = pick && pick.key === key && pick.value === value ? null : { key, value };
  }

  // Send To: offline, so parse right away.
  receive("ua-parser", (v) => {
    text = v.value;
    void run();
  });
</script>

{#snippet detail(e: Entry)}
  <table class="kv">
    <tbody>
      {#each detailRows(e.info) as r (r.key)}
        <tr><th>{r.key}</th><td>{r.value}</td></tr>
      {/each}
    </tbody>
  </table>
  {#if e.info.notes.length}
    <ul class="notes">
      {#each e.info.notes as n, k (k)}<li class:warn={e.info.flagged}>{n}</li>{/each}
    </ul>
  {/if}
{/snippet}

<div class="panel">
  <header>
    <h1>User-Agent Parser</h1>
    <p class="sub">
      Browser, engine, OS and device from a User-Agent, with crawlers, HTTP tools and security scanners called out. Paste one
      string, a request's headers (Client Hints included) or web server logs. Offline.
    </p>
  </header>

  <textarea
    class="mono"
    rows="7"
    bind:value={text}
    oninput={onInput}
    spellcheck="false"
    placeholder="paste a User-Agent, request headers, or access log lines (combined, JSON or IIS)"
  ></textarea>
  <div class="row">
    <button class="primary" onclick={run}>Parse</button>
    <button class="second" onclick={openFile}>Open log file</button>
    <button class="second" onclick={clearAll} disabled={!text && !result}>Clear</button>
    {#if notice}<span class="muted">{notice}</span>{/if}
  </div>
  {#if error}<div class="error">{error}</div>{/if}

  {#if result && !result.error && entries.length}
    <div class="bar">
      <span class="muted">
        {result.requests} User-Agent{result.requests === 1 ? "" : "s"} read, {entries.length} distinct{result.source && result.source !== "list" ? `, read as ${result.source}` : ""}{result.skipped
          ? `, ${result.skipped} other line${result.skipped === 1 ? "" : "s"} skipped`
          : ""}
      </span>
      {#if flaggedCount}<span class="flag bad">{flaggedCount} flagged</span>{/if}
      <span class="spacer"></span>
      {#if !single}
        <button class="mini" onclick={() => copy("csv", toCsv(shown))}>{copied === "csv" ? "Copied" : "Copy CSV"}</button>
        <button class="mini" onclick={saveCsv}>Save CSV</button>
      {/if}
      <ExportMenu build={() => (result ? buildReport(result, single ? [single] : shown) : null)} name="user-agents" />
    </div>
    {#each result.notes as n, k (k)}<p class="muted small">{n}</p>{/each}

    {#if single}
      <section class="card">
        <div class="ghead">
          <span class="flag" class:bad={single.info.flagged}>{catLabel(single.info.category)}</span>
          <h2>{clientName(single.info)}</h2>
          <span class="spacer"></span>
          <button class="mini" onclick={() => copy("ua", single.ua)}>{copied === "ua" ? "Copied" : "Copy User-Agent"}</button>
        </div>
        <p class="mono ua">{single.ua}</p>
        {@render detail(single)}
        {#if result.hints}
          <p class="muted small">
            Client Hints: {result.hints.brands.map(([n, v]) => `${n} ${v}`).join(", ") || "no brands"}{result.hints.platform
              ? `; platform ${result.hints.platform} ${result.hints.platformVersion}`
              : ""}{result.hints.mobile === null ? "" : result.hints.mobile ? "; mobile" : "; not mobile"}{result.hints.model ? `; model ${result.hints.model}` : ""}
          </p>
        {/if}
      </section>
    {:else}
      <div class="groups">
        {#each groups as g (g.key)}
          <div class="group">
            <h3>{g.title}</h3>
            {#each countBy(entries, g.key).slice(0, 8) as r (r.value)}
              <button class="gitem" class:on={pick?.key === g.key && pick.value === r.value} onclick={() => togglePick(g.key, r.value)}>
                <span class="gv">{r.value}</span><span class="muted">{r.count}</span>
              </button>
            {/each}
          </div>
        {/each}
      </div>

      <div class="row">
        <input class="filter" bind:value={filter} placeholder="filter by text in the User-Agent, client or OS" />
        <select bind:value={category}>
          <option value="">All categories</option>
          {#each categories as c (c)}<option value={c}>{catLabel(c)}</option>{/each}
        </select>
        <label class="check"><input type="checkbox" bind:checked={flaggedOnly} /> Flagged only</label>
        {#if pick}<button class="mini" onclick={() => (pick = null)}>{pick.value} ×</button>{/if}
        <span class="muted">{shown.length} shown, {shownRequests} request{shownRequests === 1 ? "" : "s"}</span>
      </div>

      <table class="list">
        <thead>
          <tr><th class="n">Count</th><th>Category</th><th>Client</th><th>OS</th><th>Device</th><th>User-Agent</th></tr>
        </thead>
        <tbody>
          {#each shown.slice(0, MAX_ROWS) as e (e.ua)}
            <tr class="click" class:bad={e.info.flagged} onclick={() => (expanded = expanded === e.ua ? null : e.ua)}>
              <td class="n">{e.count}</td>
              <td class="nowrap">{catLabel(e.info.category)}</td>
              <td>{clientName(e.info)}</td>
              <td>{osName(e.info)}</td>
              <td>{deviceName(e.info)}</td>
              <td class="mono ua-cell" title={e.ua}>{e.ua}</td>
            </tr>
            {#if expanded === e.ua}
              <tr class="exp">
                <td colspan="6">
                  <p class="mono ua">{e.ua}</p>
                  <p class="muted small">First seen on line {e.line}.</p>
                  {@render detail(e)}
                  <button class="mini" onclick={() => copy("row", e.ua)}>{copied === "row" ? "Copied" : "Copy User-Agent"}</button>
                </td>
              </tr>
            {/if}
          {/each}
        </tbody>
      </table>
      {#if shown.length > MAX_ROWS}
        <p class="muted small">Showing the first {MAX_ROWS} of {shown.length}. Narrow the filter, or save the CSV for all of them.</p>
      {/if}
    {/if}
    <p class="muted small">A User-Agent is set by the client and can claim anything. Verify crawlers by reverse DNS before trusting them.</p>
  {:else if result && !result.error}
    <p class="muted">No User-Agent found in the text.</p>
  {/if}
</div>

<style>
  .panel {
    padding: 1.5rem 2rem;
    max-width: 1200px;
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

  textarea,
  .filter,
  select {
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.6rem;
    color: var(--fg);
    font-size: 0.8rem;
  }

  textarea {
    width: 100%;
    resize: vertical;
  }

  .filter {
    flex: 1;
    min-width: 220px;
  }

  textarea:focus,
  .filter:focus {
    outline: none;
    border-color: var(--accent);
  }

  .mono {
    font-family: var(--mono);
  }

  .row,
  .bar,
  .ghead {
    display: flex;
    align-items: center;
    gap: 0.7rem;
    margin: 0.7rem 0;
    flex-wrap: wrap;
  }

  .spacer {
    flex: 1;
  }

  .primary {
    background: var(--accent);
    color: var(--accent-fg);
    border: 1px solid var(--accent);
    border-radius: 6px;
    padding: 0.45rem 1rem;
    font-weight: 600;
    cursor: pointer;
  }

  .second {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.9rem;
    color: var(--fg);
    cursor: pointer;
    font-size: 0.84rem;
  }

  .second:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .mini {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    color: var(--fg);
    font-size: 0.72rem;
    padding: 0.12rem 0.5rem;
    cursor: pointer;
  }

  .check {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    font-size: 0.8rem;
  }

  .muted {
    color: var(--muted);
    font-size: 0.8rem;
    font-weight: normal;
  }

  .small {
    font-size: 0.74rem;
  }

  .error {
    color: var(--error-fg);
    font-size: 0.82rem;
  }

  .card {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.4rem 1rem 0.8rem;
  }

  h2 {
    font-size: 1rem;
    margin: 0;
  }

  h3 {
    font-size: 0.78rem;
    margin: 0 0 0.3rem;
    color: var(--muted);
    font-weight: 600;
  }

  .ua {
    font-size: 0.78rem;
    overflow-wrap: anywhere;
    margin: 0.3rem 0 0.6rem;
  }

  .flag {
    display: inline-block;
    font-size: 0.72rem;
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 0.05rem 0.4rem;
    color: var(--muted);
  }

  .flag.bad {
    color: var(--error-fg);
    border-color: var(--error-fg);
  }

  .kv {
    border-collapse: collapse;
    font-size: 0.82rem;
  }

  .kv th {
    text-align: left;
    font-weight: 600;
    padding: 0.15rem 1rem 0.15rem 0;
    color: var(--muted);
    white-space: nowrap;
  }

  .kv td {
    padding: 0.15rem 0;
  }

  .notes {
    margin: 0.6rem 0 0.4rem;
    padding-left: 1.1rem;
    font-size: 0.8rem;
  }

  .notes li {
    margin: 0.2rem 0;
  }

  .notes li.warn {
    color: var(--warn-fg);
  }

  .groups {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 0.8rem;
    margin: 0.6rem 0;
  }

  .group {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.6rem;
  }

  .gitem {
    display: flex;
    width: 100%;
    gap: 0.5rem;
    justify-content: space-between;
    background: none;
    border: 1px solid transparent;
    border-radius: 4px;
    padding: 0.1rem 0.3rem;
    color: var(--fg);
    font-size: 0.78rem;
    cursor: pointer;
    text-align: left;
  }

  .gitem:hover {
    border-color: var(--border);
  }

  .gitem.on {
    border-color: var(--accent);
  }

  .gv {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .list {
    border-collapse: collapse;
    width: 100%;
    table-layout: fixed;
  }

  .list th {
    text-align: left;
    font-size: 0.74rem;
    color: var(--muted);
    font-weight: 600;
    padding: 0.2rem 0.6rem 0.2rem 0;
    border-bottom: 1px solid var(--border);
  }

  .list td {
    padding: 0.2rem 0.6rem 0.2rem 0;
    font-size: 0.78rem;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
    overflow-wrap: anywhere;
  }

  .list th.n,
  .list td.n {
    width: 3.5rem;
    text-align: right;
  }

  .list th:nth-child(2) {
    width: 9rem;
  }

  .list th:last-child {
    width: 35%;
  }

  td.ua-cell {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    font-size: 0.72rem;
  }

  td.nowrap {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  tr.click {
    cursor: pointer;
  }

  tr.click:hover td {
    background: var(--input-bg);
  }

  tr.bad td {
    color: var(--error-fg);
  }

  tr.exp td {
    background: var(--input-bg);
    padding: 0.5rem 0.8rem;
  }
</style>
