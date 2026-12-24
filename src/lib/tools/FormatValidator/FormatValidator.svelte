<script lang="ts">
  // Format Validator: syntax checks with line and column for YAML, JSON,
  // TOML, XML, CSV/TSV, INI and .env, plus pretty-print, minify and
  // YAML/JSON/TOML conversion. Parsing runs in Rust; nothing leaves the machine.
  import { onDestroy, onMount, tick } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { getCurrentWebview } from "@tauri-apps/api/webview";
  import { open, save } from "@tauri-apps/plugin-dialog";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { clearText, fv } from "./state.svelte";
  import { buildFormatReport } from "./report";
  import {
    CONVERT,
    FORMATS,
    MINIFY,
    PRETTY,
    formatLabel,
    type Format,
    type Issue,
    type OpenedFile,
    type Transformed,
    type Validation,
  } from "./types";

  // Fixed metrics so a line number maps straight to a pixel offset.
  const LINE_PX = 20;
  const PAD_PX = 8;
  const BIG_TEXT = 1_000_000;

  let result = $state<Validation | null>(null);
  let error = $state("");
  let notice = $state("");
  let busy = $state(false);
  let dragging = $state(false);
  let activeLine = $state<number | null>(null);
  let scrollTop = $state(0);
  let convertTo = $state<Format | "">("");
  // CSV and TSV to JSON or YAML: rows as arrays instead of objects.
  let rowsAsArrays = $state(false);

  let ta = $state<HTMLTextAreaElement | null>(null);
  let unlisten: (() => void) | null = null;
  let debounce: ReturnType<typeof setTimeout> | undefined;
  let runId = 0;

  let format = $derived<Format>(fv.choice === "auto" ? fv.detected : fv.choice);
  let targets = $derived(CONVERT[format] ?? []);

  let lineCount = $derived.by(() => {
    let n = 1;
    for (let i = fv.text.indexOf("\n"); i !== -1; i = fv.text.indexOf("\n", i + 1)) n++;
    return n;
  });
  let gutter = $derived(Array.from({ length: lineCount }, (_, i) => i + 1).join("\n"));

  // One marker per line with issues, worst severity wins.
  let markers = $derived.by(() => {
    const m = new Map<number, Issue["severity"]>();
    for (const i of result?.issues ?? []) {
      const prev = m.get(i.line);
      if (!prev || i.severity === "error" || (i.severity === "warning" && prev === "info")) {
        m.set(i.line, i.severity);
      }
    }
    return [...m.entries()];
  });

  $effect(() => {
    void fv.text;
    void fv.choice;
    void fv.fileName;
    void JSON.stringify(fv.options);
    clearTimeout(debounce);
    debounce = setTimeout(run, fv.text.length > BIG_TEXT ? 1200 : 300);
    return () => clearTimeout(debounce);
  });

  $effect(() => {
    if (convertTo && !targets.includes(convertTo)) convertTo = "";
  });

  async function run() {
    const id = ++runId;
    const text = fv.text;
    if (text.length === 0) {
      result = null;
      error = "";
      return;
    }
    try {
      if (fv.choice === "auto") {
        const d = await invoke<Format>("fv_detect", { text, fileName: fv.fileName || null });
        if (id !== runId) return;
        fv.detected = d;
      }
      const f = fv.choice === "auto" ? fv.detected : fv.choice;
      const r = await invoke<Validation>("fv_validate", { text, format: f, options: fv.options });
      if (id !== runId) return;
      result = r;
      error = "";
    } catch (e) {
      if (id !== runId) return;
      result = null;
      error = String(e);
    }
  }

  function validateNow() {
    clearTimeout(debounce);
    void run();
  }

  onMount(async () => {
    try {
      unlisten = await getCurrentWebview().onDragDropEvent((e) => {
        const p = e.payload;
        if (p.type === "enter" || p.type === "over") dragging = true;
        else if (p.type === "leave") dragging = false;
        else if (p.type === "drop") {
          dragging = false;
          if (p.paths.length > 0) void loadPath(p.paths[0]);
        }
      });
    } catch {
      // Drag and drop is optional.
    }
  });

  onDestroy(() => {
    unlisten?.();
    clearTimeout(debounce);
  });

  async function loadPath(path: string) {
    error = "";
    notice = "";
    try {
      const f = await invoke<OpenedFile>("fv_read_file", { path });
      fv.text = f.text;
      fv.fileName = f.name;
      fv.detected = f.format;
      fv.undo = null;
      fv.output = null;
      activeLine = null;
      if (f.lossy) notice = "File is not valid UTF-8; invalid bytes were replaced.";
    } catch (e) {
      error = String(e);
    }
  }

  async function openFile() {
    const path = await open({
      multiple: false,
      directory: false,
      title: "Open a file to validate",
      filters: [
        {
          name: "Structured text",
          extensions: ["yaml", "yml", "json", "jsonc", "toml", "xml", "csv", "tsv", "ini", "cfg", "conf", "env"],
        },
        { name: "All files", extensions: ["*"] },
      ],
    });
    if (typeof path === "string") await loadPath(path);
  }

  function baseName(path: string): string {
    return path.split(/[\\/]/).pop() ?? path;
  }

  function extFor(f: Format): string {
    return FORMATS.find((x) => x.id === f)?.ext ?? "txt";
  }

  async function saveText(text: string, f: Format, suggested: string) {
    notice = "";
    try {
      const path = await save({
        defaultPath: suggested,
        filters: [
          { name: formatLabel(f), extensions: [extFor(f)] },
          { name: "All files", extensions: ["*"] },
        ],
      });
      if (!path) return;
      await invoke("fv_save_file", { path, text });
      notice = `Saved ${baseName(path)}.`;
    } catch (e) {
      error = String(e);
    }
  }

  function stem(): string {
    return fv.fileName ? fv.fileName.replace(/\.[^.]+$/, "") : "document";
  }

  async function copy(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text);
      notice = `Copied ${what}.`;
    } catch {
      notice = "Clipboard unavailable.";
    }
  }

  async function transform(cmd: "fv_format" | "fv_minify") {
    busy = true;
    error = "";
    notice = "";
    try {
      const args = cmd === "fv_format" ? { text: fv.text, format, indent: fv.indent } : { text: fv.text, format };
      const r = await invoke<Transformed>(cmd, args);
      fv.undo = fv.text;
      fv.text = r.text;
      if (fv.choice === "auto") fv.choice = format; // keep the type after rewriting
      activeLine = null;
      notice = r.note ?? "";
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  function undo() {
    if (fv.undo === null) return;
    fv.text = fv.undo;
    fv.undo = null;
    notice = "";
  }

  async function convert() {
    if (!convertTo) return;
    busy = true;
    error = "";
    notice = "";
    try {
      const r = await invoke<Transformed>("fv_convert", {
        text: fv.text,
        from: format,
        to: convertTo,
        indent: fv.indent,
        arrays: rowsAsArrays,
      });
      fv.output = { ...r, format: convertTo };
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  function useOutput() {
    if (!fv.output) return;
    fv.undo = fv.text;
    fv.text = fv.output.text;
    fv.choice = fv.output.format;
    fv.fileName = fv.fileName ? `${stem()}.${extFor(fv.output.format)}` : "";
    fv.output = null;
  }

  function clearAll() {
    clearText();
    activeLine = null;
    notice = "";
    error = "";
  }

  /** Character offset of the start of a 1-based line. */
  function lineStart(line: number): number {
    let off = 0;
    for (let l = 1; l < line; l++) {
      const nl = fv.text.indexOf("\n", off);
      if (nl === -1) return fv.text.length;
      off = nl + 1;
    }
    return off;
  }

  async function jump(issue: Issue) {
    if (!ta) return;
    activeLine = issue.line;
    const start = lineStart(issue.line);
    let end = fv.text.indexOf("\n", start);
    if (end === -1) end = fv.text.length;
    // Columns count characters; JS strings index UTF-16 units.
    const cps = [...fv.text.slice(start, end)];
    const colOff = cps.slice(0, Math.max(0, issue.column - 1)).join("").length;
    ta.focus();
    ta.setSelectionRange(Math.min(start + colOff, end), end);
    await tick();
    ta.scrollTop = Math.max(0, (issue.line - 1) * LINE_PX - ta.clientHeight / 3);
  }

  function onScroll() {
    if (ta) scrollTop = ta.scrollTop;
  }

  function sevLabel(s: Issue["severity"]): string {
    return s === "error" ? "error" : s === "warning" ? "warn" : "info";
  }
</script>

<div class="panel" class:dragging>
  <header>
    <h1>Format Validator</h1>
    <p class="sub">
      Check YAML, JSON, TOML, XML, CSV, INI and .env syntax with line and column. Paste, open or
      drop a file. Parsing stays on this computer.
    </p>
  </header>

  <div class="toolbar">
    <label>
      type
      <select bind:value={fv.choice}>
        <option value="auto">Auto ({formatLabel(fv.detected)})</option>
        {#each FORMATS as f (f.id)}
          <option value={f.id}>{f.label}</option>
        {/each}
      </select>
    </label>
    <button class="small" onclick={openFile}>Open file</button>
    <button class="small" onclick={validateNow} disabled={!fv.text}>Validate</button>
    <span class="name mono" title={fv.fileName}>{fv.fileName}</span>
    <div class="spacer"></div>
    <button class="small" onclick={() => copy(fv.text, "input")} disabled={!fv.text}>Copy</button>
    <button class="small" onclick={() => saveText(fv.text, format, fv.fileName || `document.${extFor(format)}`)} disabled={!fv.text}>Save as</button>
    <button class="small" onclick={clearAll} disabled={!fv.text}>Clear</button>
  </div>

  <div class="editor">
    <pre class="gutter mono" aria-hidden="true"><span style="transform: translateY({-scrollTop}px)">{gutter}</span></pre>
    <div class="code">
      <div class="marks" aria-hidden="true">
        <div style="transform: translateY({-scrollTop}px)">
          {#each markers as [line, sev] (line)}
            <div class="mark {sev}" style="top: {PAD_PX + (line - 1) * LINE_PX}px"></div>
          {/each}
          {#if activeLine !== null}
            <div class="mark active" style="top: {PAD_PX + (activeLine - 1) * LINE_PX}px"></div>
          {/if}
        </div>
      </div>
      <textarea
        class="mono"
        bind:this={ta}
        bind:value={fv.text}
        onscroll={onScroll}
        spellcheck="false"
        autocapitalize="off"
        autocomplete="off"
        wrap="off"
        placeholder="Paste YAML, JSON, TOML, XML, CSV, INI or .env, or drop a file here"
      ></textarea>
    </div>
  </div>

  <div class="actions">
    <label>
      indent
      <select bind:value={fv.indent}>
        <option value={2}>2 spaces</option>
        <option value={4}>4 spaces</option>
        <option value={0} disabled={format === "yaml"}>tab</option>
      </select>
    </label>
    <button class="small" onclick={() => transform("fv_format")} disabled={!fv.text || busy || !PRETTY.includes(format)}>Format</button>
    <button class="small" onclick={() => transform("fv_minify")} disabled={!fv.text || busy || !MINIFY.includes(format)}>Minify</button>
    <button class="small" onclick={undo} disabled={fv.undo === null}>Undo</button>
    {#if targets.length > 0}
      <label>
        convert to
        <select bind:value={convertTo}>
          <option value="">choose</option>
          {#each targets as t (t)}
            <option value={t}>{formatLabel(t)}</option>
          {/each}
        </select>
      </label>
      {#if format === "csv" || format === "tsv"}
        <label class="check" title="Each row as an array of fields, instead of an object keyed by the header row">
          <input type="checkbox" bind:checked={rowsAsArrays} /> rows as arrays
        </label>
      {/if}
      <button class="small" onclick={convert} disabled={!fv.text || busy || !convertTo}>Convert</button>
    {/if}
    <div class="spacer"></div>
    <label class="check" title="YAML: values like no, on, 08, 1e3 that some parsers read as another type">
      <input type="checkbox" bind:checked={fv.options.typeWarnings} /> type warnings
    </label>
    <label class="check" title="YAML: indentation steps that differ through the file">
      <input type="checkbox" bind:checked={fv.options.indentWarnings} /> indent warnings
    </label>
    <label class="check"><input type="checkbox" bind:checked={fv.options.trailingSpaces} /> trailing spaces</label>
  </div>

  {#if notice}
    <p class="hint">{notice}</p>
  {/if}
  {#if error}
    <div class="error mono">{error}</div>
  {/if}

  {#if fv.output}
    <div class="output">
      <div class="out-head">
        <strong>{formatLabel(fv.output.format)} output</strong>
        {#if fv.output.note}<span class="muted">{fv.output.note}</span>{/if}
        <div class="spacer"></div>
        <button class="small" onclick={useOutput}>Use as input</button>
        <button class="small" onclick={() => fv.output && copy(fv.output.text, "output")}>Copy</button>
        <button class="small" onclick={() => fv.output && saveText(fv.output.text, fv.output.format, `${stem()}.${extFor(fv.output.format)}`)}>Save as</button>
        <button class="small" onclick={() => (fv.output = null)}>Close</button>
      </div>
      <pre class="mono">{fv.output.text}</pre>
    </div>
  {/if}

  {#if result}
    <div class="summary">
      {#if result.valid}
        <span class="badge ok">Valid {formatLabel(result.format)}</span>
      {:else}
        <span class="badge bad">Invalid {formatLabel(result.format)}</span>
      {/if}
      <span class="stat">{result.errors} errors</span>
      <span class="stat">{result.warnings} warnings</span>
      <span class="muted">{result.lines.toLocaleString()} lines</span>
      {#each result.summary as s (s.label)}
        <span class="kv"><span class="muted">{s.label}</span> {s.value}</span>
      {/each}
      <div class="spacer"></div>
      <ExportMenu build={() => (result ? buildFormatReport(result, fv.fileName) : null)} name={stem()} />
    </div>

    {#if result.issues.length > 0}
      <ul class="issues">
        {#each result.issues as i, n (n)}
          <li>
            <button class="issue" class:current={activeLine === i.line} onclick={() => jump(i)}>
              <span class="sev {i.severity}">{sevLabel(i.severity)}</span>
              <span class="pos mono">{i.line}:{i.column}</span>
              <span class="msg">{i.message}</span>
              <span class="rule mono">{i.rule}</span>
            </button>
          </li>
        {/each}
      </ul>
      {#if result.truncated}
        <p class="hint">Showing the first 500 issues. Fix these and validate again for the rest.</p>
      {/if}
    {/if}

    {#if result.outline.length > 0}
      <div class="outline">
        <span class="label">{result.outlineLabel}</span>
        <div class="chips">
          {#each result.outline as o, n (n)}
            <span class="chip mono">{o}</span>
          {/each}
        </div>
      </div>
    {/if}
  {/if}
</div>

<style>
  .panel {
    padding: 1.5rem 2rem;
    max-width: 1200px;
    min-height: 100%;
    box-sizing: border-box;
  }

  .panel.dragging {
    outline: 2px dashed var(--accent);
    outline-offset: -8px;
  }

  header h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }

  .sub {
    margin: 0 0 1.25rem;
    color: var(--muted);
    font-size: 0.85rem;
  }

  .mono {
    font-family: var(--mono);
  }

  label,
  .label {
    font-size: 0.8rem;
    color: var(--muted);
  }

  .toolbar,
  .actions,
  .summary,
  .out-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.5rem 0.7rem;
  }

  .toolbar {
    margin-bottom: 0.5rem;
  }

  .actions {
    margin: 0.6rem 0 0.8rem;
  }

  .spacer {
    flex: 1 1 auto;
  }

  .name {
    font-size: 0.75rem;
    color: var(--muted);
    max-width: 22rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  select {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.8rem;
    padding: 0.25rem 0.4rem;
    margin-left: 0.3rem;
  }

  label.check {
    display: flex;
    align-items: center;
    gap: 0.35rem;
    color: var(--fg);
  }

  button.small {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.78rem;
    padding: 0.3rem 0.7rem;
    cursor: pointer;
    white-space: nowrap;
  }

  button.small:hover:not(:disabled) {
    background: var(--hover);
  }

  button.small:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .editor {
    display: flex;
    height: 22rem;
    min-height: 8rem;
    resize: vertical;
    overflow: hidden;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--input-bg);
  }

  .editor:focus-within {
    border-color: var(--accent);
  }

  .gutter {
    margin: 0;
    padding: 8px 0.5rem 8px 0.6rem;
    min-width: 2.5rem;
    text-align: right;
    color: var(--muted);
    font-size: 13px;
    line-height: 20px;
    overflow: hidden;
    user-select: none;
    border-right: 1px solid var(--border);
    background: var(--sidebar-bg);
  }

  .gutter span {
    display: block;
  }

  .code {
    position: relative;
    flex: 1 1 auto;
    min-width: 0;
  }

  .marks {
    position: absolute;
    inset: 0;
    overflow: hidden;
    pointer-events: none;
  }

  .mark {
    position: absolute;
    left: 0;
    right: 0;
    height: 20px;
  }

  .mark.error {
    background: color-mix(in srgb, var(--st-bad) 18%, transparent);
  }

  .mark.warning {
    background: color-mix(in srgb, var(--st-warn) 16%, transparent);
  }

  .mark.info {
    background: color-mix(in srgb, var(--st-info) 10%, transparent);
  }

  .mark.active {
    border-top: 1px solid var(--accent);
    border-bottom: 1px solid var(--accent);
    box-sizing: border-box;
  }

  textarea {
    position: relative;
    box-sizing: border-box;
    width: 100%;
    height: 100%;
    margin: 0;
    padding: 8px 0.6rem;
    border: none;
    outline: none;
    resize: none;
    background: transparent;
    color: var(--fg);
    font-size: 13px;
    line-height: 20px;
    white-space: pre;
    overflow: auto;
    tab-size: 4;
  }

  .hint {
    margin: 0.4rem 0;
    font-size: 0.75rem;
    color: var(--muted);
  }

  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-size: 0.82rem;
    margin-bottom: 0.9rem;
    white-space: pre-wrap;
  }

  .output {
    border: 1px solid var(--border);
    border-radius: 6px;
    margin-bottom: 0.9rem;
  }

  .out-head {
    padding: 0.4rem 0.6rem;
    border-bottom: 1px solid var(--border);
    background: var(--sidebar-bg);
    font-size: 0.82rem;
  }

  .output pre {
    margin: 0;
    padding: 0.5rem 0.6rem;
    max-height: 18rem;
    overflow: auto;
    font-size: 13px;
    line-height: 20px;
  }

  .summary {
    font-size: 0.85rem;
    margin-bottom: 0.6rem;
  }

  .badge {
    font-weight: 600;
    padding: 0.15rem 0.6rem;
    border-radius: 999px;
    font-size: 0.8rem;
  }

  .badge.ok {
    color: var(--st-ok);
    border: 1px solid var(--st-ok);
  }

  .badge.bad {
    color: var(--st-bad);
    border: 1px solid var(--st-bad);
  }

  .stat {
    font-weight: 600;
  }

  .muted {
    color: var(--muted);
    font-size: 0.8rem;
  }

  .kv {
    font-size: 0.8rem;
  }

  .issues {
    list-style: none;
    margin: 0 0 0.9rem;
    padding: 0;
    border: 1px solid var(--border);
    border-radius: 6px;
    max-height: 18rem;
    overflow: auto;
  }

  .issues li + li {
    border-top: 1px solid var(--border);
  }

  .issue {
    display: flex;
    align-items: baseline;
    gap: 0.6rem;
    width: 100%;
    text-align: left;
    background: none;
    border: none;
    color: var(--fg);
    padding: 0.35rem 0.6rem;
    cursor: pointer;
    font-size: 0.82rem;
  }

  .issue:hover,
  .issue.current {
    background: var(--hover);
  }

  .sev {
    flex: 0 0 3rem;
    font-size: 0.72rem;
    font-weight: 600;
    text-transform: uppercase;
  }

  .sev.error {
    color: var(--st-bad);
  }

  .sev.warning {
    color: var(--st-warn);
  }

  .sev.info {
    color: var(--st-info);
  }

  .pos {
    flex: 0 0 4.5rem;
    color: var(--muted);
    font-size: 0.78rem;
  }

  .msg {
    flex: 1 1 auto;
  }

  .rule {
    color: var(--muted);
    font-size: 0.72rem;
  }

  .outline {
    margin-bottom: 1rem;
  }

  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3rem;
    margin-top: 0.35rem;
  }

  .chip {
    font-size: 0.75rem;
    padding: 0.1rem 0.45rem;
    border: 1px solid var(--border);
    border-radius: 4px;
  }
</style>
