<script lang="ts">
  // List Tools: clean, sort, dedupe and count a pasted list, or compare two
  // lists. The work is done by `list_tools::core` in Rust.
  import { invoke } from "@tauri-apps/api/core";
  import { save } from "@tauri-apps/plugin-dialog";
  import { receive } from "$lib/sendto/sendto.svelte";
  import { lists } from "./lists.svelte";
  import "../Wireless/wireless.css";

  type Delim = "newline" | "comma" | "commaSpace" | "semicolon" | "tab" | "space" | "pipe" | "custom";
  type Sort = "none" | "alpha" | "natural" | "numeric" | "length" | "ip" | "reverse" | "shuffle";
  type Case = "keep" | "upper" | "lower" | "title";
  type QuoteKind = "none" | "single" | "double";
  interface CountRow { item: string; count: number }
  interface Processed {
    output: string; itemsIn: number; itemsOut: number; blanksRemoved: number; duplicatesRemoved: number;
    counts: CountRow[]; notes: string[];
  }
  interface Compared { onlyA: string[]; onlyB: string[]; both: string[]; uniqueA: number; uniqueB: number }

  const SPLITS: [Delim, string][] = [
    ["newline", "New line"], ["comma", "Comma"], ["semicolon", "Semicolon"], ["tab", "Tab"],
    ["space", "Spaces"], ["pipe", "Pipe |"], ["custom", "Custom..."],
  ];
  const JOINS: [Delim, string][] = [
    ["newline", "New line"], ["comma", "Comma"], ["commaSpace", "Comma and space"], ["semicolon", "Semicolon"],
    ["tab", "Tab"], ["space", "Space"], ["pipe", "Pipe |"], ["custom", "Custom..."],
  ];
  const SORTS: [Sort, string][] = [
    ["none", "Keep order"], ["alpha", "A to Z"], ["natural", "Natural (port2 before port10)"], ["numeric", "Numeric"],
    ["length", "Length"], ["ip", "IP address / prefix"], ["reverse", "Reverse"], ["shuffle", "Shuffle"],
  ];

  interface Settings {
    split: Delim; splitCustom: string; trim: boolean; dropBlank: boolean; dedupe: boolean; ignoreCase: boolean;
    count: boolean; sort: Sort; descending: boolean; case: Case; prefix: string; suffix: string; quote: QuoteKind;
    join: Delim; joinCustom: string; cmpTrim: boolean; cmpIgnoreCase: boolean;
  }
  const KEY = "net3po.listtools.settings";
  const DEFAULTS: Settings = {
    split: "newline", splitCustom: "", trim: true, dropBlank: true, dedupe: false, ignoreCase: false, count: false,
    sort: "none", descending: false, case: "keep", prefix: "", suffix: "", quote: "none", join: "newline", joinCustom: "",
    cmpTrim: true, cmpIgnoreCase: true,
  };
  function load(): Settings {
    try {
      return { ...DEFAULTS, ...(JSON.parse(localStorage.getItem(KEY) ?? "{}") as Partial<Settings>) };
    } catch {
      return { ...DEFAULTS };
    }
  }
  const s = $state<Settings>(load());
  $effect(() => localStorage.setItem(KEY, JSON.stringify($state.snapshot(s))));

  /** Quick conversions: a column becomes `a, b, c`, and back. */
  function toOneLine() {
    Object.assign(s, { split: "newline", join: "commaSpace", trim: true, dropBlank: true, count: false });
  }
  function toLines() {
    Object.assign(s, { split: "comma", join: "newline", trim: true, dropBlank: true, count: false });
  }

  let seed = $state(Math.floor(Math.random() * 2 ** 32));
  let result = $state<Processed | null>(null);
  let compared = $state<Compared | null>(null);
  let error = $state("");
  let note = $state("");

  receive("list-tools", (v) => {
    lists.mode = "process";
    lists.input = v.value;
  });

  let timer: ReturnType<typeof setTimeout> | undefined;
  $effect(() => {
    const req = { ...$state.snapshot(s), text: lists.input, seed };
    const mode = lists.mode;
    clearTimeout(timer);
    if (mode !== "process") return;
    if (!req.text) {
      result = null;
      error = "";
      return;
    }
    timer = setTimeout(() => {
      invoke<Processed>("list_process", { req })
        .then((r) => {
          result = r;
          error = "";
        })
        .catch((e) => {
          result = null;
          error = String(e);
        });
    }, 150);
  });

  $effect(() => {
    const req = { a: lists.a, b: lists.b, split: s.split, splitCustom: s.splitCustom, trim: s.cmpTrim, ignoreCase: s.cmpIgnoreCase };
    if (lists.mode !== "compare") return;
    if (!req.a && !req.b) {
      compared = null;
      error = "";
      return;
    }
    clearTimeout(timer);
    timer = setTimeout(() => {
      invoke<Compared>("list_compare", { req })
        .then((r) => {
          compared = r;
          error = "";
        })
        .catch((e) => {
          compared = null;
          error = String(e);
        });
    }, 150);
  });

  const sortHasDirection = $derived(!["none", "reverse", "shuffle"].includes(s.sort));

  function flash(t: string) {
    note = t;
    setTimeout(() => (note = ""), 1500);
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      flash("Copied");
    } catch {
      flash("Clipboard unavailable");
    }
  }

  async function saveAs(text: string, name: string) {
    try {
      const path = await save({ defaultPath: name, filters: [{ name: "Text", extensions: ["txt"] }, { name: "All files", extensions: ["*"] }] });
      if (!path) return;
      await invoke("list_save_text", { path, contents: text });
      flash("Saved");
    } catch (e) {
      error = String(e);
    }
  }

  function useAsInput() {
    if (result) lists.input = result.output;
  }

  function clearAll() {
    lists.input = "";
    lists.a = "";
    lists.b = "";
    result = null;
    compared = null;
    error = "";
  }

  const lineList = (xs: string[]) => xs.join("\n");
  const groups = $derived(
    compared
      ? [
          { label: "Only in A", file: "only-in-a.txt", items: compared.onlyA },
          { label: "Only in B", file: "only-in-b.txt", items: compared.onlyB },
          { label: "In both", file: "in-both.txt", items: compared.both },
        ]
      : [],
  );
</script>

<div class="wl">
  <h1>List Tools</h1>
  <p class="wl-sub">Clean, sort, dedupe and count a list, or compare two lists. Natural and IP-aware sorting for interface names, hosts and prefixes.</p>

  <div class="wl-row">
    <div class="wl-seg">
      <button class:on={lists.mode === "process"} onclick={() => (lists.mode = "process")}>Process</button>
      <button class:on={lists.mode === "compare"} onclick={() => (lists.mode = "compare")}>Compare two lists</button>
    </div>
    <label class="wl-field">
      <span>Split on</span>
      <select bind:value={s.split}>{#each SPLITS as [v, l] (v)}<option value={v}>{l}</option>{/each}</select>
    </label>
    {#if s.split === "custom"}
      <label class="wl-field"><span>Custom delimiter</span><input class="mono short" bind:value={s.splitCustom} placeholder="e.g. :: or \t" spellcheck="false" /></label>
    {/if}
    {#if lists.mode === "process"}
      <button class="btn" title="Split on new lines, join with a comma and a space" onclick={() => toOneLine()}>List to one line</button>
      <button class="btn" title="Split on commas, one item per line" onclick={() => toLines()}>One line to list</button>
    {/if}
    <span class="grow"></span>
    {#if note}<span class="muted small">{note}</span>{/if}
    <button class="btn" onclick={clearAll}>Clear all</button>
  </div>

  {#if lists.mode === "process"}
    <div class="wl-box opts">
      <div class="wl-row">
        <label class="wl-check"><input type="checkbox" bind:checked={s.trim} /> Trim spaces</label>
        <label class="wl-check"><input type="checkbox" bind:checked={s.dropBlank} /> Remove blank lines</label>
        <label class="wl-check"><input type="checkbox" bind:checked={s.dedupe} disabled={s.count} /> Remove duplicates</label>
        <label class="wl-check"><input type="checkbox" bind:checked={s.count} /> Count occurrences</label>
        <label class="wl-check"><input type="checkbox" bind:checked={s.ignoreCase} /> Ignore case (duplicates, counts)</label>
      </div>
      <div class="wl-row">
        <label class="wl-field">
          <span>Sort</span>
          <select bind:value={s.sort} disabled={s.count}>{#each SORTS as [v, l] (v)}<option value={v}>{l}</option>{/each}</select>
        </label>
        {#if sortHasDirection && !s.count}
          <label class="wl-check"><input type="checkbox" bind:checked={s.descending} /> Descending</label>
        {/if}
        {#if s.sort === "shuffle" && !s.count}
          <button class="btn" onclick={() => (seed = Math.floor(Math.random() * 2 ** 32))}>Shuffle again</button>
        {/if}
        <label class="wl-field">
          <span>Case</span>
          <select bind:value={s.case}>
            <option value="keep">Keep</option><option value="lower">lower</option><option value="upper">UPPER</option><option value="title">Title Case</option>
          </select>
        </label>
        <label class="wl-field"><span>Prefix</span><input class="mono short" bind:value={s.prefix} disabled={s.count} spellcheck="false" placeholder="none" /></label>
        <label class="wl-field"><span>Suffix</span><input class="mono short" bind:value={s.suffix} disabled={s.count} spellcheck="false" placeholder="none" /></label>
        <label class="wl-field">
          <span>Quotes</span>
          <select bind:value={s.quote} disabled={s.count}><option value="none">None</option><option value="single">'single'</option><option value="double">"double"</option></select>
        </label>
        <label class="wl-field">
          <span>Join output with</span>
          <select bind:value={s.join} disabled={s.count}>{#each JOINS as [v, l] (v)}<option value={v}>{l}</option>{/each}</select>
        </label>
        {#if s.join === "custom" && !s.count}
          <label class="wl-field"><span>Custom joiner</span><input class="mono short" bind:value={s.joinCustom} placeholder="e.g. ' OR ' or \n" spellcheck="false" /></label>
        {/if}
      </div>
    </div>

    {#if error}<div class="wl-error">{error}</div>{/if}

    <div class="two">
      <div class="col">
        <div class="head"><strong>Input</strong>{#if result}<span class="muted small">{result.itemsIn} items</span>{/if}</div>
        <textarea bind:value={lists.input} rows="18" spellcheck="false" placeholder="Paste a list, one item per line (or pick another delimiter above)"></textarea>
      </div>
      <div class="col">
        <div class="head">
          <strong>{s.count ? "Counts" : "Output"}</strong>
          {#if result}<span class="muted small">{result.itemsOut} {s.count ? "distinct" : "items"}</span>{/if}
          <span class="grow"></span>
          <button class="btn" disabled={!result} onclick={() => result && copy(result.output)}>Copy</button>
          <button class="btn" disabled={!result} onclick={() => result && saveAs(result.output, s.count ? "counts.txt" : "list.txt")}>Save as</button>
          <button class="btn" disabled={!result || s.count} onclick={useAsInput}>Use as input</button>
        </div>
        {#if s.count && result}
          <div class="counts">
            <table>
              <thead><tr><th class="r">Count</th><th>Item</th></tr></thead>
              <tbody>{#each result.counts as r, i (i)}<tr><td class="r mono">{r.count}</td><td class="mono">{r.item}</td></tr>{/each}</tbody>
            </table>
          </div>
        {:else}
          <textarea readonly value={result?.output ?? ""} rows="18" spellcheck="false"></textarea>
        {/if}
      </div>
    </div>
    {#if result}
      <p class="muted small">
        {result.itemsIn} in, {result.itemsOut} out{#if result.blanksRemoved}, {result.blanksRemoved} blank removed{/if}{#if result.duplicatesRemoved}, {result.duplicatesRemoved} duplicate{result.duplicatesRemoved === 1 ? "" : "s"} removed{/if}.
      </p>
      {#if result.notes.length}<ul class="wl-notes">{#each result.notes as n (n)}<li class="warn">{n}</li>{/each}</ul>{/if}
    {/if}
  {:else}
    <div class="wl-row">
      <label class="wl-check"><input type="checkbox" bind:checked={s.cmpTrim} /> Trim spaces</label>
      <label class="wl-check"><input type="checkbox" bind:checked={s.cmpIgnoreCase} /> Ignore case</label>
    </div>
    {#if error}<div class="wl-error">{error}</div>{/if}
    <div class="two">
      <div class="col">
        <div class="head"><strong>List A</strong>{#if compared}<span class="muted small">{compared.uniqueA} distinct</span>{/if}</div>
        <textarea bind:value={lists.a} rows="12" spellcheck="false" placeholder="First list, e.g. hosts in the inventory"></textarea>
      </div>
      <div class="col">
        <div class="head"><strong>List B</strong>{#if compared}<span class="muted small">{compared.uniqueB} distinct</span>{/if}</div>
        <textarea bind:value={lists.b} rows="12" spellcheck="false" placeholder="Second list, e.g. hosts seen on the network"></textarea>
      </div>
    </div>
    {#if compared}
      <div class="three">
        {#each groups as g (g.label)}
          <div class="col">
            <div class="head">
              <strong>{g.label}</strong><span class="muted small">{g.items.length}</span>
              <span class="grow"></span>
              <button class="btn" disabled={!g.items.length} onclick={() => copy(lineList(g.items))}>Copy</button>
              <button class="btn" disabled={!g.items.length} onclick={() => saveAs(lineList(g.items), g.file)}>Save as</button>
            </div>
            <textarea readonly value={lineList(g.items)} rows="10" spellcheck="false"></textarea>
          </div>
        {/each}
      </div>
    {/if}
  {/if}
</div>

<style>
  .grow {
    flex: 1;
  }
  .short {
    width: 9rem;
  }
  .opts .wl-row:last-child {
    margin-bottom: 0;
  }
  .two,
  .three {
    display: grid;
    gap: 1rem;
    margin-bottom: 0.6rem;
  }
  .two {
    grid-template-columns: 1fr 1fr;
  }
  .three {
    grid-template-columns: 1fr 1fr 1fr;
  }
  .col {
    min-width: 0;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    margin-bottom: 0.35rem;
    font-size: 0.85rem;
    min-height: 1.9rem;
  }
  .counts {
    max-height: 26rem;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: 6px;
  }
  .btn {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    padding: 0.3rem 0.65rem;
    font-size: 0.8rem;
    cursor: pointer;
  }
  .btn:disabled {
    opacity: 0.5;
    cursor: default;
  }
</style>
