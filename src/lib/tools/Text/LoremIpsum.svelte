<script lang="ts">
  // Lorem Ipsum: placeholder text by words, sentences or paragraphs, or an
  // exact number of characters for field-length tests. Generated in Rust.
  import { invoke } from "@tauri-apps/api/core";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import "../Wireless/wireless.css";

  type Unit = "words" | "sentences" | "paragraphs" | "characters";
  interface Result { text: string; words: number; characters: number }
  interface Settings { unit: Unit; count: number; startWithLorem: boolean; html: boolean }

  const UNITS: [Unit, string][] = [["paragraphs", "Paragraphs"], ["sentences", "Sentences"], ["words", "Words"], ["characters", "Characters"]];
  const DEFAULT_COUNT: Record<Unit, number> = { paragraphs: 3, sentences: 5, words: 50, characters: 255 };
  const KEY = "net3po.lorem.settings";

  function load(): Settings {
    const d: Settings = { unit: "paragraphs", count: 3, startWithLorem: true, html: false };
    try {
      return { ...d, ...(JSON.parse(localStorage.getItem(KEY) ?? "{}") as Partial<Settings>) };
    } catch {
      return d;
    }
  }
  const s = $state<Settings>(load());
  $effect(() => localStorage.setItem(KEY, JSON.stringify($state.snapshot(s))));

  let seed = $state(Math.floor(Math.random() * 2 ** 32));
  let result = $state<Result | null>(null);
  let error = $state("");
  let note = $state("");

  $effect(() => {
    const req = { unit: s.unit, count: Math.floor(Number(s.count)) || 0, startWithLorem: s.startWithLorem, html: s.html, seed };
    invoke<Result>("lorem_generate", { req })
      .then((r) => {
        result = r;
        error = "";
      })
      .catch((e) => {
        result = null;
        error = String(e);
      });
  });

  function setUnit(u: Unit) {
    if (u === s.unit) return;
    s.unit = u;
    s.count = DEFAULT_COUNT[u];
  }

  async function copy() {
    if (!result) return;
    try {
      await navigator.clipboard.writeText(result.text);
      note = "Copied";
    } catch {
      note = "Clipboard unavailable";
    }
    setTimeout(() => (note = ""), 1500);
  }
</script>

<div class="wl">
  <h1>Lorem Ipsum</h1>
  <p class="wl-sub">Placeholder text for mockups, templates and forms. Characters mode gives exactly that many, for testing field limits.</p>

  <div class="wl-row">
    <div class="wl-seg">
      {#each UNITS as [v, l] (v)}<button class:on={s.unit === v} onclick={() => setUnit(v)}>{l}</button>{/each}
    </div>
    <label class="wl-field">
      <span>How many</span>
      <input class="wl-num" type="number" min="1" bind:value={s.count} use:selectOnFocus />
    </label>
    {#if s.unit === "characters"}
      <span class="presets">
        {#each [64, 255, 256, 1024, 4096] as n (n)}<button class="wl-link" onclick={() => (s.count = n)}>{n}</button>{/each}
      </span>
    {/if}
    <label class="wl-check"><input type="checkbox" bind:checked={s.startWithLorem} /> Start with "Lorem ipsum dolor sit amet"</label>
    <label class="wl-check" title={s.unit === "characters" ? "Not used for an exact character count" : ""}>
      <input type="checkbox" bind:checked={s.html} disabled={s.unit === "characters"} /> Wrap in &lt;p&gt; tags
    </label>
  </div>

  {#if error}<div class="wl-error">{error}</div>{/if}

  <div class="head">
    {#if result}<span class="muted small">{result.words.toLocaleString()} words, {result.characters.toLocaleString()} characters</span>{/if}
    <span class="grow"></span>
    {#if note}<span class="muted small">{note}</span>{/if}
    <button class="btn" onclick={() => (seed = Math.floor(Math.random() * 2 ** 32))}>New text</button>
    <button class="btn" disabled={!result} onclick={copy}>Copy</button>
  </div>
  <textarea class="prose" readonly value={result?.text ?? ""} rows="20"></textarea>
</div>

<style>
  .grow {
    flex: 1;
  }
  .presets {
    display: inline-flex;
    gap: 0.6rem;
    align-self: center;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    margin-bottom: 0.35rem;
  }
  .prose {
    font-family: inherit;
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
