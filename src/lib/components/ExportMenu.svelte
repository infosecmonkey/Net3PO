<script lang="ts">
  // Export button with a format menu and an "Add to project" list. The caller
  // supplies a function that builds the report from its current results.
  import { tick } from "svelte";
  import {
    addToProject,
    createProject,
    listProjects,
    openProject,
    type ProjectSummary,
  } from "$lib/projects";
  import { exportReport, FORMATS, safeName } from "$lib/report/export";
  import { previewReport, type RedactOptions } from "$lib/report/redact";
  import RedactDialog from "./RedactDialog.svelte";
  import { captureCharts, saveChart, type ChartSource } from "$lib/report/chart";
  import type { Report, ReportFormat } from "$lib/report/types";

  interface Props {
    build: () => Report | null;
    /** Default file name stem, such as the domain or target. */
    name: string;
    disabled?: boolean;
    /**
     * Graphs that exports can include or save on their own. Defaults to every
     * `svg` or `canvas` in the tool panel with a `data-chart="Title"` attribute.
     */
    charts?: () => ChartSource[];
  }

  let { build, name, disabled = false, charts }: Props = $props();

  // Whether reports include the panel's graphs; remembered across tools.
  const GRAPHS_KEY = "net3po.export.graphs";
  let includeGraphs = $state(localStorage.getItem(GRAPHS_KEY) !== "0");
  let graphs = $state<ChartSource[]>([]);

  /** Graphs currently on screen, in page order. */
  function sources(): ChartSource[] {
    if (charts) return charts().filter((c) => c.el?.isConnected);
    const scope: ParentNode = root?.closest("main.content") ?? document;
    return [...scope.querySelectorAll<SVGSVGElement | HTMLCanvasElement>("svg[data-chart], canvas[data-chart]")]
      .filter((el) => el.getBoundingClientRect().width > 0)
      .map((el) => ({ title: el.dataset.chart || "Graph", el }));
  }

  function setIncludeGraphs(on: boolean) {
    includeGraphs = on;
    localStorage.setItem(GRAPHS_KEY, on ? "1" : "0");
  }

  // Projects shown in the menu, most recently updated first.
  const MENU_PROJECTS = 6;

  let open = $state(false);
  let busy = $state(false);
  let message = $state("");
  let failed = $state(false);
  let lastProject = $state<ProjectSummary | null>(null);
  let root = $state<HTMLDivElement | null>(null);
  let anchor = $state<HTMLSpanElement | null>(null);

  let projects = $state<ProjectSummary[]>([]);
  /** The report being exported through the redaction dialog. */
  let redacting = $state<Report | null>(null);
  let creating = $state(false);
  let newName = $state("");
  let newInput = $state<HTMLInputElement | null>(null);

  // Open the menu toward whichever side has room.
  let alignRight = $state(false);
  const MENU_WIDTH_PX = 224;

  async function toggle() {
    open = !open;
    creating = false;
    if (open && anchor) {
      const r = anchor.getBoundingClientRect();
      alignRight = r.left + MENU_WIDTH_PX > window.innerWidth - 8;
    }
    if (open) {
      graphs = sources();
      try {
        projects = (await listProjects()).slice(0, MENU_PROJECTS);
      } catch {
        projects = [];
      }
    }
  }

  function buildReport(): Report | null {
    message = "";
    lastProject = null;
    return build();
  }

  /** The report plus a Graphs section when graphs are included. */
  async function withGraphs(r: Report): Promise<Report> {
    if (!includeGraphs) return r;
    const blocks = await captureCharts(sources());
    if (blocks.length === 0) return r;
    return { ...r, sections: [...r.sections, { title: "Graphs", blocks }] };
  }

  async function saveGraph(g: ChartSource, kind: "png" | "svg") {
    open = false;
    message = "";
    lastProject = null;
    busy = true;
    try {
      const path = await saveChart(g, kind, name);
      if (path) {
        failed = false;
        message = `Saved ${path.split(/[\\/]/).pop()}`;
      }
    } catch (e) {
      failed = true;
      message = String(e);
    } finally {
      busy = false;
    }
  }

  async function choose(format: ReportFormat) {
    open = false;
    const built = buildReport();
    if (!built) return;
    busy = true;
    try {
      const r = await withGraphs(built);
      const path = await exportReport(r, format, name);
      if (path) {
        failed = false;
        message = `Saved ${path.split(/[\\/]/).pop()}`;
      }
    } catch (e) {
      failed = true;
      message = String(e);
    } finally {
      busy = false;
    }
  }

  function startRedacted() {
    open = false;
    redacting = buildReport();
  }

  async function saveRedacted(opts: RedactOptions, format: ReportFormat): Promise<string | null> {
    if (!redacting) return null;
    // The usual file name is often the target; use a neutral one instead.
    const path = await exportReport(redacting, format, `${safeName(redacting.tool ?? "report")}-redacted`, opts);
    return path ? (path.split(/[\\/]/).pop() ?? path) : null;
  }

  async function addTo(projectId: string) {
    open = false;
    const built = buildReport();
    if (!built) return;
    busy = true;
    try {
      const r = await withGraphs(built);
      lastProject = await addToProject(projectId, r);
      failed = false;
      message = `Added to ${lastProject.name} (${lastProject.items} result${lastProject.items === 1 ? "" : "s"})`;
    } catch (e) {
      failed = true;
      message = String(e);
    } finally {
      busy = false;
    }
  }

  async function startNew() {
    creating = true;
    newName = "";
    await tick();
    newInput?.focus();
  }

  async function createAndAdd() {
    try {
      const p = await createProject(newName);
      await addTo(p.id);
    } catch (e) {
      open = false;
      failed = true;
      message = String(e);
    }
  }

  function onNewKey(e: KeyboardEvent) {
    if (e.key === "Enter") void createAndAdd();
    if (e.key === "Escape") creating = false;
  }

  // Close the menu on an outside click or Escape. composedPath() is recorded
  // at dispatch, so a click on a menu item that the click itself removed (such
  // as "New project...") still counts as inside.
  function onWindowClick(e: MouseEvent) {
    if (open && root && !e.composedPath().includes(root)) open = false;
  }
  function onKeydown(e: KeyboardEvent) {
    if (open && !creating && e.key === "Escape") open = false;
  }
</script>

<svelte:window onclick={onWindowClick} onkeydown={onKeydown} />

<div class="export" bind:this={root}>
  <span class="anchor" bind:this={anchor}>
    <button
      class="trigger"
      onclick={toggle}
      disabled={disabled || busy}
      aria-haspopup="menu"
      aria-expanded={open}
    >
      {busy ? "Working..." : "Export"}
    </button>
    {#if open}
      <div class="menu" class:right={alignRight} role="menu">
        <span class="group">Save as</span>
        {#each FORMATS as f (f.id)}
          <button role="menuitem" onclick={() => choose(f.id)}>{f.label}</button>
        {/each}
        <button role="menuitem" onclick={startRedacted}>Redacted...</button>
        {#if graphs.length > 0}
          <label class="check" title="Redacted copies never include graphs">
            <input
              type="checkbox"
              checked={includeGraphs}
              onchange={(e) => setIncludeGraphs(e.currentTarget.checked)}
            />
            Include graphs
          </label>
          <hr />
          <span class="group">Save graph</span>
          {#each graphs as g, i (i)}
            <div class="graph">
              <span class="gname" title={g.title}>{g.title}</span>
              <button class="fmt" onclick={() => saveGraph(g, "png")}>PNG</button>
              <button class="fmt" onclick={() => saveGraph(g, "svg")}>SVG</button>
            </div>
          {/each}
        {/if}
        <hr />
        <span class="group">Add to project</span>
        {#each projects as p (p.id)}
          <button role="menuitem" class="project" onclick={() => addTo(p.id)} title={p.name}>
            <span class="pname">{p.name}</span>
            <span class="count">{p.items}</span>
          </button>
        {/each}
        {#if creating}
          <div class="new">
            <input
              bind:this={newInput}
              bind:value={newName}
              onkeydown={onNewKey}
              placeholder="Project name"
              maxlength="200"
              spellcheck="false"
            />
            <button class="go" onclick={createAndAdd}>Add</button>
          </div>
        {:else}
          <button role="menuitem" onclick={startNew}>New project...</button>
        {/if}
      </div>
    {/if}
  </span>
  {#if redacting}
    {@const r = redacting}
    <RedactDialog
      subject={r.tool ?? "Report"}
      preview={(opts) => previewReport(r, opts)}
      onexport={saveRedacted}
      onclose={() => (redacting = null)}
    />
  {/if}
  {#if message}
    <span class="msg" class:failed>{message}</span>
    {#if lastProject && !failed}
      <button class="link" onclick={() => lastProject && openProject(lastProject.id)}>Open</button>
    {/if}
  {/if}
</div>

<style>
  .export {
    display: inline-flex;
    align-items: center;
    gap: 0.6rem;
  }

  /* The menu positions against the button, not the message beside it. */
  .anchor {
    position: relative;
    display: inline-flex;
  }

  .trigger {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.78rem;
    padding: 0.3rem 0.8rem;
    cursor: pointer;
  }

  .trigger:hover:not(:disabled) {
    background: var(--hover);
  }

  .trigger:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .menu {
    position: absolute;
    top: calc(100% + 4px);
    left: 0;
    z-index: 10;
    display: flex;
    flex-direction: column;
    width: 14rem;
    max-width: calc(100vw - 16px);
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    box-shadow: 0 4px 14px rgb(0 0 0 / 0.12);
    padding: 0.25rem;
  }

  .menu.right {
    left: auto;
    right: 0;
  }

  .group {
    font-size: 0.68rem;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
    padding: 0.35rem 0.6rem 0.15rem;
  }

  hr {
    border: none;
    border-top: 1px solid var(--border);
    margin: 0.25rem 0;
  }

  .menu button {
    background: none;
    border: none;
    border-radius: 4px;
    color: var(--fg);
    font-size: 0.8rem;
    text-align: left;
    padding: 0.35rem 0.6rem;
    cursor: pointer;
  }

  .menu button:hover {
    background: var(--hover);
  }

  .check {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    font-size: 0.8rem;
    padding: 0.35rem 0.6rem;
    cursor: pointer;
  }

  .graph {
    display: flex;
    align-items: center;
    gap: 0.2rem;
    padding: 0 0.3rem 0 0.6rem;
  }

  .gname {
    flex: 1 1 auto;
    min-width: 0;
    font-size: 0.8rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .menu button.fmt {
    font-size: 0.7rem;
    padding: 0.2rem 0.4rem;
    color: var(--accent);
  }

  .menu button.project {
    display: flex;
    justify-content: space-between;
    gap: 0.5rem;
  }

  .pname {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .count {
    color: var(--muted);
    font-size: 0.72rem;
  }

  .new {
    display: flex;
    gap: 0.3rem;
    padding: 0.2rem 0.3rem;
  }

  .new input {
    flex: 1 1 auto;
    min-width: 0;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    color: var(--fg);
    font-size: 0.78rem;
    padding: 0.25rem 0.4rem;
  }

  .new input:focus {
    outline: none;
    border-color: var(--accent);
  }

  .menu .go {
    background: var(--accent);
    color: var(--accent-fg);
    font-weight: 600;
  }

  .menu .go:hover {
    background: var(--accent);
  }

  .msg {
    font-size: 0.75rem;
    color: var(--muted);
  }

  .msg.failed {
    color: var(--error-fg);
  }

  .link {
    background: none;
    border: none;
    padding: 0;
    color: var(--accent);
    font-size: 0.75rem;
    cursor: pointer;
    text-decoration: underline;
  }
</style>
