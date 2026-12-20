<script lang="ts">
  // Config Templates: a Jinja template rendered once per row of CSV, YAML or
  // JSON variables, with common variables and network filters. Save one file
  // per row, one combined file, or copy a row.
  import { invoke } from "@tauri-apps/api/core";
  import { ask, open, save } from "@tauri-apps/plugin-dialog";
  import { EXAMPLES, tpl as st, type RenderResult, type RowsFormat } from "./templates.svelte";
  import "../Wireless/wireless.css";

  const FORMATS: { id: RowsFormat; label: string; hint: string }[] = [
    { id: "csv", label: "CSV", hint: "hostname,mgmt_ip,vlan\nsw1,192.0.2.11/24,10" },
    { id: "yaml", label: "YAML", hint: "- hostname: sw1\n  vlans: [10, 20]" },
    { id: "json", label: "JSON", hint: '[{"hostname": "sw1", "vlans": [10, 20]}]' },
  ];

  let note = $state("");
  let libName = $state("");
  let busy = $state(false);

  const result = $derived(st.result);
  const current = $derived(result?.rows.find((r) => r.index === st.selected) ?? result?.rows[0] ?? null);
  const fmt = $derived(FORMATS.find((f) => f.id === st.rowsFormat) ?? FORMATS[0]);

  void st.loadLibrary();

  // Render as you type.
  $effect(() => {
    const req = st.request();
    if (!req.template.trim()) {
      st.result = null;
      st.error = "";
      return;
    }
    const timer = setTimeout(() => {
      invoke<RenderResult>("templates_render", { request: req })
        .then((r) => {
          st.result = r;
          st.error = "";
          if (!r.rows.some((x) => x.index === st.selected)) st.selected = 1;
        })
        .catch((e) => {
          st.result = null;
          st.error = String(e);
        });
    }, 300);
    return () => clearTimeout(timer);
  });

  function loadExample(name: string) {
    const e = EXAMPLES.find((x) => x.name === name);
    if (!e) return;
    st.template = e.template;
    st.rows = e.rows;
    st.rowsFormat = e.rowsFormat;
    st.common = e.common;
    st.namePattern = e.namePattern;
    st.savedId = null;
    libName = "";
    note = `Loaded the "${e.name}" example. Check the commands against your devices before use.`;
  }

  function loadSaved(id: string) {
    const s = st.library.find((x) => x.id === id);
    if (!s) return;
    st.template = s.template;
    st.namePattern = s.namePattern;
    st.savedId = s.id;
    libName = s.name;
    note = `Opened "${s.name}" from the library.`;
  }

  async function saveToLibrary() {
    const name = libName.trim();
    if (!name || !st.template.trim()) {
      note = "Name the template first.";
      return;
    }
    const existing = st.library.find((x) => x.name === name);
    const item = { id: existing?.id ?? crypto.randomUUID(), name: name.slice(0, 200), template: st.template, namePattern: st.namePattern, updated: Date.now() };
    st.library = [...st.library.filter((x) => x.id !== item.id), item].sort((a, b) => a.name.localeCompare(b.name));
    st.savedId = item.id;
    try {
      await st.saveLibrary();
      note = `Saved "${name}" to the library.`;
    } catch (e) {
      note = String(e);
    }
  }

  async function deleteSaved() {
    const s = st.library.find((x) => x.id === st.savedId);
    if (!s) return;
    if (!(await ask(`Delete "${s.name}" from the library?`, { title: "Config Templates", kind: "warning" }))) return;
    st.library = st.library.filter((x) => x.id !== s.id);
    st.savedId = null;
    await st.saveLibrary();
    note = `Deleted "${s.name}".`;
  }

  async function openFile(into: "template" | "rows" | "common") {
    const filters =
      into === "template"
        ? [{ name: "Jinja template", extensions: ["j2", "jinja", "jinja2", "txt", "tmpl"] }]
        : [{ name: "Variables", extensions: ["csv", "yaml", "yml", "json", "txt"] }];
    const path = await open({ multiple: false, directory: false, filters });
    if (typeof path !== "string") return;
    try {
      const text = await invoke<string>("templates_read_file", { path });
      if (into === "template") {
        st.template = text;
        st.savedId = null;
      } else if (into === "common") {
        st.common = text;
      } else {
        st.rows = text;
        const ext = path.split(".").pop()?.toLowerCase() ?? "";
        if (ext === "csv") st.rowsFormat = "csv";
        else if (ext === "json") st.rowsFormat = "json";
        else if (ext === "yaml" || ext === "yml") st.rowsFormat = "yaml";
      }
      note = `Opened ${path}`;
    } catch (e) {
      note = String(e);
    }
  }

  async function saveTemplateFile() {
    const path = await save({ defaultPath: `${(libName.trim() || "template").replace(/[^\w.-]+/g, "-")}.j2`, filters: [{ name: "Jinja template", extensions: ["j2"] }] });
    if (!path) return;
    try {
      await invoke("templates_save_text", { path, contents: st.template });
      note = `Saved ${path}`;
    } catch (e) {
      note = String(e);
    }
  }

  const goodRows = $derived((result?.rows ?? []).filter((r) => !r.error));

  function combined(): string {
    const sep = st.separator.trim() ? st.separator : "! ===== {name} =====";
    return goodRows.map((r) => `${sep.replaceAll("{name}", r.fileName)}\n${r.output.replace(/\n?$/, "\n")}`).join("\n");
  }

  async function copy(text: string, what: string) {
    await navigator.clipboard.writeText(text);
    note = `Copied ${what}.`;
  }

  async function saveCombined() {
    const path = await save({ defaultPath: "configs.txt", filters: [{ name: "Text", extensions: ["txt", "conf", "cfg"] }] });
    if (!path) return;
    try {
      await invoke("templates_save_text", { path, contents: combined() });
      note = `Saved ${goodRows.length} configs to ${path}`;
    } catch (e) {
      note = String(e);
    }
  }

  async function saveEach() {
    if (!goodRows.length) return;
    const dir = await open({ directory: true, multiple: false, title: "Folder for the configs" });
    if (typeof dir !== "string") return;
    busy = true;
    try {
      const names = goodRows.map((r) => r.fileName);
      const existing = await invoke<string[]>("templates_existing", { dir, names });
      let overwrite = false;
      if (existing.length) {
        const list = existing.slice(0, 12).join("\n") + (existing.length > 12 ? `\n...and ${existing.length - 12} more` : "");
        overwrite = await ask(`${existing.length} of these files already exist in the folder:\n\n${list}\n\nOverwrite them, or keep them and save only the new files?`, {
          title: "Config Templates",
          kind: "warning",
          okLabel: "Overwrite",
          cancelLabel: "Keep existing",
        });
      }
      const res = await invoke<{ written: number; skipped: string[] }>("templates_write", {
        dir,
        files: goodRows.map((r) => ({ name: r.fileName, contents: r.output })),
        overwrite,
      });
      note = `Saved ${res.written} files to ${dir}${res.skipped.length ? `; kept ${res.skipped.length} existing` : ""}.`;
    } catch (e) {
      note = String(e);
    } finally {
      busy = false;
    }
  }

  /** Variables a row needs: what the template reads, less the common ones. */
  const rowVars = $derived((result?.used ?? []).filter((v) => !result?.commonKeys.includes(v)));

  async function downloadRowsTemplate() {
    const vars = rowVars;
    if (!vars.length) return;
    const yaml = st.rowsFormat !== "csv";
    const ext = st.rowsFormat === "json" ? "json" : yaml ? "yaml" : "csv";
    const contents =
      st.rowsFormat === "json"
        ? JSON.stringify([Object.fromEntries(vars.map((v) => [v, ""]))], null, 2) + "\n"
        : yaml
          ? vars.map((v, i) => `${i ? "  " : "- "}${v}: `).join("\n") + "\n"
          : vars.join(",") + "\n" + ",".repeat(vars.length - 1) + "\n";
    const stem = (libName.trim() || "template").replace(/[^\w.-]+/g, "-");
    const path = await save({ defaultPath: `${stem}-rows.${ext}`, filters: [{ name: ext.toUpperCase(), extensions: [ext] }] });
    if (!path) return;
    try {
      await invoke("templates_save_text", { path, contents });
      note = `Saved a ${ext.toUpperCase()} template with ${vars.length} ${vars.length === 1 ? "column" : "columns"} to ${path}`;
    } catch (e) {
      note = String(e);
    }
  }

  const lineCount = $derived(st.template.split("\n").length);
  const errLine = $derived(result?.templateError?.line ?? current?.error?.line ?? null);
</script>

<div class="wl">
  <header>
    <h1>Config Templates</h1>
    <p class="wl-sub">Render a Jinja template once per row of CSV, YAML or JSON variables, with network filters for masks and wildcards. Save one file per device, one combined file, or copy a single config.</p>
  </header>

  <div class="wl-row">
    <label class="wl-field">
      <span>Library</span>
      <select value={st.savedId ?? ""} onchange={(e) => loadSaved(e.currentTarget.value)}>
        <option value="">{st.library.length ? "Open a saved template" : "No saved templates"}</option>
        {#each st.library as s (s.id)}<option value={s.id}>{s.name}</option>{/each}
      </select>
    </label>
    <label class="wl-field">
      <span>Name</span>
      <input style="width: 12rem" bind:value={libName} placeholder="Access switch base" maxlength="200" />
    </label>
    <button class="btn" onclick={saveToLibrary} disabled={!st.template.trim()}>Save to library</button>
    {#if st.savedId}<button class="wl-link" onclick={deleteSaved}>Delete</button>{/if}
    <label class="wl-field">
      <span>Examples</span>
      <select value="" onchange={(e) => { loadExample(e.currentTarget.value); e.currentTarget.value = ""; }}>
        <option value="">Load an example</option>
        {#each EXAMPLES as e (e.name)}<option value={e.name}>{e.name}</option>{/each}
      </select>
    </label>
  </div>

  {#if note}<p class="small muted">{note}</p>{/if}

  <div class="cols">
    <section>
      <div class="head">
        <h2>Template</h2>
        <button class="wl-link" onclick={() => openFile("template")}>Open .j2</button>
        <button class="wl-link" onclick={saveTemplateFile} disabled={!st.template.trim()}>Save .j2</button>
      </div>
      <div class="editor">
        <div class="gutter" aria-hidden="true">{#each Array.from({ length: lineCount }) as _, i (i)}<div class:err={errLine === i + 1}>{i + 1}</div>{/each}</div>
        <textarea class="code" bind:value={st.template} spellcheck="false" placeholder={"hostname {{ hostname }}\ninterface Vlan{{ vlan }}\n ip address {{ mgmt_ip | address }} {{ mgmt_ip | netmask }}"}></textarea>
      </div>
      <div class="opts">
        <label class="wl-check"><input type="checkbox" bind:checked={st.strict} /> Strict: fail a row that is missing a variable</label>
        <label class="wl-check"><input type="checkbox" bind:checked={st.trimBlocks} /> Trim block lines</label>
      </div>
      <details class="small">
        <summary class="muted">Filters</summary>
        <p class="muted">
          <code>netmask</code>, <code>wildcard</code>, <code>network</code>, <code>broadcast</code>, <code>prefixlen</code>, <code>address</code>, <code>cidr</code>, <code>nthhost(1)</code> on values like <code>10.1.1.5/24</code> or <code>10.1.1.5 255.255.255.0</code>;
          Ansible style <code>ipaddr('netmask')</code>, <code>ipaddr('network/prefix')</code>, <code>ipaddr(1)</code>; <code>is ip</code>;
          <code>split(";")</code> for lists in a CSV cell; <code>default("x")</code>, <code>upper</code>, <code>lower</code>, <code>replace</code>, <code>join</code>.
          <code>row["mgmt ip"]</code> reads a column whose name has spaces; <code>_index</code> is the row number.
        </p>
      </details>
    </section>

    <section>
      <div class="head">
        <h2>Rows</h2>
        <div class="wl-seg">
          {#each FORMATS as f (f.id)}<button class:on={st.rowsFormat === f.id} onclick={() => (st.rowsFormat = f.id)}>{f.label}</button>{/each}
        </div>
        <button class="wl-link" onclick={() => openFile("rows")}>Open file</button>
        <button
          class="wl-link"
          onclick={downloadRowsTemplate}
          disabled={!rowVars.length}
          title={rowVars.length ? `Columns: ${rowVars.join(", ")}` : "Write a template first; its variables become the columns"}
        >Download {fmt.label} template</button>
      </div>
      <textarea class="code rows" bind:value={st.rows} spellcheck="false" placeholder={fmt.hint}></textarea>
      <div class="head">
        <h2>Common variables</h2>
        <span class="small muted">YAML or JSON, for every row</span>
        <button class="wl-link" onclick={() => openFile("common")}>Open file</button>
      </div>
      <textarea class="code common" bind:value={st.common} spellcheck="false" placeholder={"ntp: 192.0.2.123\nsyslog: 192.0.2.50"}></textarea>
      <label class="wl-field" style="margin-top: 0.5rem">
        <span>File name for each row</span>
        <input class="mono" bind:value={st.namePattern} placeholder={"{{ hostname }}.conf  (default: hostname, name or device column)"} spellcheck="false" maxlength="1000" />
      </label>
    </section>
  </div>

  {#if st.error}<div class="wl-error">{st.error}</div>{/if}

  {#if result}
    {#if result.templateError}
      <div class="wl-error">Template{result.templateError.line ? ` line ${result.templateError.line}` : ""}: {result.templateError.message}</div>
    {:else}
      <div class="vars small">
        {#each result.used as u (u)}<span class="wl-badge" class:bad={result.missing.includes(u)} title={result.missing.includes(u) ? "Not in the rows or common variables" : "Found"}>{u}</span>{/each}
        {#if result.missing.length}<span class="bad">Missing: {result.missing.join(", ")}</span>{/if}
        {#if result.unused.length}<span class="muted">Not used: {result.unused.join(", ")}</span>{/if}
      </div>
      {#if result.oddNames.length}<p class="small muted">Columns that are not variable names, read with <code>row["..."]</code>: {result.oddNames.join(", ")}</p>{/if}
      {#each result.notes as n, i (i)}<p class="small warn">{n}</p>{/each}

      <div class="wl-row out-head">
        <h2>Output</h2>
        <span class="small muted">{result.rows.length} {result.rows.length === 1 ? "config" : "configs"}{result.failed ? `, ${result.failed} failed` : ""}</span>
        <div style="margin-left: auto; display: flex; gap: 0.8rem; align-items: center; flex-wrap: wrap">
          <button class="btn" onclick={saveEach} disabled={busy || !goodRows.length}>Save each to a folder</button>
          <button class="btn" onclick={saveCombined} disabled={!goodRows.length}>Save combined</button>
          <button class="wl-link" onclick={() => copy(combined(), "all configs")} disabled={!goodRows.length}>Copy all</button>
          <input class="mono sep" bind:value={st.separator} placeholder={"! ===== {name} ====="} title="Line between configs in the combined file; {name} is the file name" />
        </div>
      </div>

      <div class="out">
        <ul class="list">
          {#each result.rows as r (r.index)}
            <li><button class:on={current?.index === r.index} class:bad={!!r.error} onclick={() => (st.selected = r.index)}>{r.fileName}</button></li>
          {/each}
        </ul>
        <div class="view">
          {#if current}
            <div class="head">
              <span class="mono small">{current.fileName}</span>
              {#if !current.error}<button class="wl-link" onclick={() => copy(current.output, current.fileName)}>Copy</button>{/if}
            </div>
            {#if current.error}
              <div class="wl-error">Row {current.index}{current.error.line ? `, template line ${current.error.line}` : ""}: {current.error.message}</div>
            {:else}
              <pre class="code">{current.output}</pre>
            {/if}
          {/if}
        </div>
      </div>
    {/if}
  {:else if !st.error}
    <p class="muted small">Type or open a template, or load an example.</p>
  {/if}
</div>

<style>
  .cols {
    display: grid;
    grid-template-columns: 1.2fr 1fr;
    gap: 1.2rem;
    align-items: start;
  }
  @media (max-width: 900px) {
    .cols {
      grid-template-columns: 1fr;
    }
  }
  section {
    min-width: 0;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 0.8rem;
    margin: 0.3rem 0 0.4rem;
    flex-wrap: wrap;
  }
  .head h2 {
    margin: 0;
  }
  .editor {
    display: flex;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--input-bg);
    max-height: 32rem;
    overflow: auto;
  }
  .gutter {
    font-family: var(--mono);
    font-size: 0.78rem;
    line-height: 1.45;
    color: var(--muted);
    text-align: right;
    padding: 0.35rem 0.4rem;
    user-select: none;
    border-right: 1px solid var(--border);
    min-width: 2.2rem;
  }
  .gutter .err {
    color: var(--wl-bad);
    font-weight: 700;
  }
  .editor textarea {
    border: none;
    border-radius: 0;
    min-height: 22rem;
    resize: none;
    field-sizing: content;
    overflow: hidden;
  }
  textarea.code,
  pre.code {
    font-family: var(--mono);
    font-size: 0.78rem;
    line-height: 1.45;
    white-space: pre;
    tab-size: 4;
  }
  textarea.rows {
    min-height: 12rem;
  }
  textarea.common {
    min-height: 5rem;
  }
  .opts {
    display: flex;
    gap: 1.2rem;
    margin: 0.5rem 0;
    flex-wrap: wrap;
  }
  .vars {
    display: flex;
    flex-wrap: wrap;
    gap: 0.4rem;
    align-items: center;
    margin: 0.8rem 0 0.4rem;
  }
  .wl-badge.bad {
    color: var(--wl-bad);
    border-color: var(--wl-bad);
  }
  .out-head {
    margin: 0.6rem 0 0.4rem;
    align-items: center;
  }
  .out-head h2 {
    margin: 0;
  }
  .sep {
    width: 13rem;
  }
  .out {
    display: grid;
    grid-template-columns: 14rem 1fr;
    gap: 0.8rem;
    align-items: start;
  }
  .list {
    list-style: none;
    margin: 0;
    padding: 0;
    max-height: 30rem;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: 6px;
  }
  .list button {
    width: 100%;
    text-align: left;
    background: none;
    border: none;
    border-bottom: 1px solid var(--border);
    color: var(--fg);
    padding: 0.3rem 0.55rem;
    font-family: var(--mono);
    font-size: 0.76rem;
    cursor: pointer;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .list button.on {
    background: color-mix(in srgb, var(--accent) 16%, transparent);
  }
  .list button.bad {
    color: var(--wl-bad);
  }
  .view {
    min-width: 0;
  }
  .view .head {
    margin-top: 0;
  }
  pre.code {
    margin: 0;
    padding: 0.6rem 0.8rem;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--input-bg);
    max-height: 30rem;
    overflow: auto;
  }
  .btn {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    padding: 0.35rem 0.75rem;
    font-size: 0.82rem;
    cursor: pointer;
  }
  .btn:disabled {
    opacity: 0.5;
    cursor: default;
  }
  code {
    font-family: var(--mono);
    font-size: 0.75rem;
  }
</style>
