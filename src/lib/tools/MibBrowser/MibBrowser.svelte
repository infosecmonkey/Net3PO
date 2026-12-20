<script lang="ts">
  import { ask, open } from "@tauri-apps/plugin-dialog";
  import { sendTo } from "$lib/sendto/sendto.svelte";
  import {
    importFiles,
    importFolder,
    mb,
    refreshLibrary,
    removeModule,
    search,
    select,
    toggle,
    type TreeItem,
  } from "./state.svelte";

  let showLibrary = $state(false);
  let copied = $state(false);
  let timer: ReturnType<typeof setTimeout> | undefined;

  $effect(() => {
    if (!mb.library) void refreshLibrary();
  });

  const problems = $derived((mb.library?.modules ?? []).filter((m) => m.missing.length || m.unplaced));

  function onQuery() {
    clearTimeout(timer);
    timer = setTimeout(() => void search(), 150);
  }

  async function pickFiles() {
    const r = await open({
      multiple: true,
      filters: [
        { name: "MIB", extensions: ["mib", "txt", "my", "smi"] },
        { name: "All files", extensions: ["*"] },
      ],
    });
    const paths = Array.isArray(r) ? r : typeof r === "string" ? [r] : [];
    if (paths.length) await importFiles(paths);
  }

  async function pickFolder() {
    const r = await open({ directory: true, multiple: false });
    if (typeof r === "string") await importFolder(r);
  }

  async function remove(name: string) {
    if (await ask(`Remove ${name} from the MIB library?`, { title: "Remove MIB", kind: "warning" })) await removeModule(name);
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      copied = true;
      setTimeout(() => (copied = false), 1500);
    } catch {
      // ignore
    }
  }

  function walk(oid: string) {
    sendTo("snmp-walk", { kind: "text", value: oid });
  }

  function kindLabel(i: TreeItem): string {
    if (!i.kind) return "";
    if (i.kind === "OBJECT-TYPE") return i.access || "object";
    if (i.kind === "NOTIFICATION-TYPE" || i.kind === "TRAP-TYPE") return "notification";
    if (i.kind === "OBJECT IDENTIFIER") return "";
    return i.kind.toLowerCase();
  }
</script>

{#snippet node(item: TreeItem, depth: number)}
  <div class="tnode" class:sel={mb.selected === item.oid} style="padding-left: {depth * 14 + 4}px">
    {#if item.hasChildren}
      <button class="tw" onclick={() => void toggle(item)} aria-label={mb.expanded[item.oid] ? "Collapse" : "Expand"}>
        {mb.expanded[item.oid] ? "-" : "+"}
      </button>
    {:else}
      <span class="tw"></span>
    {/if}
    <button class="tlabel" onclick={() => void select(item.oid)} title={item.oid}>
      <span class="tname" class:notif={item.kind === "NOTIFICATION-TYPE" || item.kind === "TRAP-TYPE"}>{item.name}</span>
      <span class="tarc">({item.oid.split(".").pop()})</span>
      {#if kindLabel(item)}<span class="tkind">{kindLabel(item)}</span>{/if}
    </button>
  </div>
  {#if mb.expanded[item.oid] && mb.children[item.oid]}
    {#each mb.children[item.oid] as c (c.oid)}
      {@render node(c, depth + 1)}
    {/each}
  {/if}
{/snippet}

<div class="panel">
  <header>
    <h1>MIB Browser</h1>
    <p class="sub">
      Browse and search loaded MIBs: OIDs, syntax, access, enumerations, indexes and descriptions.
      The library is kept between sessions and also names values in SNMP Walk and the Trap Receiver.
    </p>
  </header>

  <div class="row">
    <button class="action" onclick={pickFiles} disabled={mb.busy}>Import files</button>
    <button class="secondary" onclick={pickFolder} disabled={mb.busy}>Import folder</button>
    {#if mb.library}
      <button class="link" onclick={() => (showLibrary = !showLibrary)}>
        {mb.library.modules.length} module{mb.library.modules.length === 1 ? "" : "s"}, {mb.library.nodes.toLocaleString()} nodes
        {#if problems.length}<span class="warnc">, {problems.length} with missing imports</span>{/if}
      </button>
    {/if}
    {#if mb.busy}<span class="muted small">Importing...</span>{/if}
    {#if mb.message && !mb.busy}<span class="muted small">{mb.message}</span>{/if}
  </div>

  {#if mb.error}<div class="error mono">{mb.error}</div>{/if}

  {#if showLibrary && mb.library}
    <div class="library">
      {#if mb.library.modules.length === 0}
        <p class="muted small">The library is empty.</p>
      {:else}
        <table>
          <thead><tr><th>Module</th><th>Nodes</th><th>Problems</th><th></th></tr></thead>
          <tbody>
            {#each mb.library.modules as m (m.name)}
              <tr>
                <td class="mono">{m.name}</td>
                <td class="mono dim">{m.nodes}</td>
                <td class="small">
                  {#if m.missing.length}<span class="warnc">imports {m.missing.join(", ")}, not loaded</span>{/if}
                  {#if m.unplaced}<span class="warnc">{m.missing.length ? "; " : ""}{m.unplaced} not placed (parent unknown)</span>{/if}
                </td>
                <td><button class="link" onclick={() => void remove(m.name)}>Remove</button></td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
      <p class="muted small">Stored in <span class="mono">{mb.library.folder}</span>. Import the modules listed under Problems to place every node.</p>
    </div>
  {/if}

  <div class="split">
    <div class="left">
      <input
        class="search mono"
        placeholder="Search: name, MODULE::name, OID or ifDescr.3"
        bind:value={mb.query}
        oninput={onQuery}
        onkeydown={(e) => {
          if (e.key === "Enter" && mb.results[0]) void select(mb.results[0].oid);
        }}
        spellcheck="false"
      />
      <label class="check">
        <input type="checkbox" bind:checked={mb.descriptions} onchange={() => void search()} /> Search descriptions too
      </label>
      <div class="tree">
        {#if mb.query.trim()}
          {#each mb.results as r (r.oid)}
            <button class="hit" class:sel={mb.selected === r.oid} onclick={() => void select(r.oid)}>
              <span class="tname">{r.name}</span>
              <span class="mono dim small">{r.oid}</span>
              {#if r.module}<span class="tkind">{r.module}</span>{/if}
            </button>
          {:else}
            <p class="muted small pad">No match.</p>
          {/each}
          {#if mb.results.length === 200}<p class="muted small pad">First 200 matches.</p>{/if}
        {:else}
          {#each mb.roots as r (r.oid)}
            {@render node(r, 0)}
          {/each}
          {#if (mb.library?.nodes ?? 0) === 0}
            <p class="muted small pad">
              No MIBs loaded yet. Import your device vendor's MIB files, or a folder of them. Import the
              standard MIBs they depend on too (SNMPv2-MIB, IF-MIB and others), as listed under Problems.
            </p>
          {/if}
        {/if}
      </div>
    </div>

    <div class="right">
      {#if mb.detail}
        {@const d = mb.detail}
        <div class="dhead">
          <h2>{d.name}</h2>
          <div class="badges">
            <span class="badge">{d.role}</span>
            {#if d.access}<span class="badge">{d.access}</span>{/if}
            {#if d.status && d.status !== "current" && d.status !== "mandatory"}<span class="badge warnb">{d.status}</span>{/if}
          </div>
        </div>
        <div class="oidrow">
          <span class="mono big">{d.oid}</span>
          <button class="secondary sm" onclick={() => void copy(d.oid)}>{copied ? "Copied" : "Copy OID"}</button>
          <button class="secondary sm" onclick={() => walk(d.oid)} title="Open SNMP Walk with this OID">Walk in SNMP Walk</button>
        </div>
        {#if mb.asked}<p class="muted small">You asked for <span class="mono">{mb.asked}</span>, an instance of this object.</p>{/if}
        <p class="path mono">{d.path}</p>

        <dl>
          <dt>Module</dt><dd class="mono">{d.module}</dd>
          <dt>Type</dt><dd class="mono">{d.kind}</dd>
          {#if d.syntax}<dt>Syntax</dt><dd class="mono">{d.syntax}</dd>{/if}
          {#if d.baseSyntax && d.baseSyntax !== d.syntax}<dt>Base syntax</dt><dd class="mono">{d.baseSyntax}</dd>{/if}
          {#if d.displayHint}<dt>Display hint</dt><dd class="mono">{d.displayHint}</dd>{/if}
          {#if d.units}<dt>Units</dt><dd>{d.units}</dd>{/if}
          {#if d.status}<dt>Status</dt><dd>{d.status}</dd>{/if}
          {#if d.index.length}
            <dt>Index</dt>
            <dd>
              {#each d.index as ix, i (ix + i)}<button class="link mono" onclick={() => void select(ix)}>{ix}</button>{i < d.index.length - 1 ? ", " : ""}{/each}
            </dd>
          {/if}
          {#if d.augments}<dt>Augments</dt><dd><button class="link mono" onclick={() => void select(d.augments)}>{d.augments}</button></dd>{/if}
          {#if d.objects.length}
            <dt>{d.role === "notification" ? "Varbinds" : "Objects"}</dt>
            <dd>
              {#each d.objects as o, i (o + i)}<button class="link mono" onclick={() => void select(o)}>{o}</button>{i < d.objects.length - 1 ? ", " : ""}{/each}
            </dd>
          {/if}
          {#if d.defval}<dt>Default</dt><dd class="mono">{d.defval}</dd>{/if}
          {#if d.children}<dt>Children</dt><dd>{d.children}</dd>{/if}
        </dl>

        {#if d.enums.length}
          <h3>Values</h3>
          <table class="enums">
            <tbody>
              {#each d.enums as e (e.value + e.name)}
                <tr><td class="mono num">{e.value}</td><td class="mono">{e.name}</td></tr>
              {/each}
            </tbody>
          </table>
        {/if}

        {#if d.description}
          <h3>Description</h3>
          <p class="desc">{d.description}</p>
        {/if}
        {#if d.reference}
          <h3>Reference</h3>
          <p class="desc small">{d.reference}</p>
        {/if}
      {:else}
        <p class="muted small">Pick a node in the tree or search for one.</p>
      {/if}
    </div>
  </div>
</div>

<style>
  .panel {
    --st-warn: #c69026;
    padding: 1.5rem 2rem 2rem;
    box-sizing: border-box;
    width: 100%;
  }

  header h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }

  .sub {
    margin: 0 0 1.1rem;
    color: var(--muted);
    font-size: 0.85rem;
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.6rem;
    margin-bottom: 0.8rem;
  }

  .action {
    background: var(--accent);
    border: 1px solid var(--accent);
    border-radius: 6px;
    padding: 0.5rem 1.1rem;
    color: var(--accent-fg);
    font-weight: 600;
    font-size: 0.85rem;
    cursor: pointer;
  }

  .secondary {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.9rem;
    color: var(--fg);
    font-size: 0.82rem;
    cursor: pointer;
  }

  .secondary.sm {
    padding: 0.25rem 0.6rem;
    font-size: 0.76rem;
  }

  .action:disabled,
  .secondary:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .link {
    background: none;
    border: none;
    padding: 0;
    color: var(--accent);
    cursor: pointer;
    font-size: inherit;
  }

  .row > .link {
    font-size: 0.82rem;
  }

  .mono {
    font-family: var(--mono);
  }

  .muted,
  .dim {
    color: var(--muted);
  }

  .small {
    font-size: 0.78rem;
  }

  .warnc {
    color: var(--st-warn);
  }

  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-size: 0.8rem;
    margin-bottom: 0.8rem;
    white-space: pre-wrap;
  }

  .library {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.7rem;
    margin-bottom: 0.9rem;
    max-height: 300px;
    overflow: auto;
  }

  table {
    border-collapse: collapse;
    width: 100%;
    font-size: 0.8rem;
  }

  th {
    text-align: left;
    color: var(--muted);
    font-weight: 500;
    padding: 0.3rem 0.5rem;
    border-bottom: 1px solid var(--border);
  }

  td {
    padding: 0.25rem 0.5rem;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }

  .split {
    display: grid;
    grid-template-columns: minmax(280px, 2fr) 3fr;
    gap: 1rem;
    align-items: start;
  }

  .left {
    display: flex;
    flex-direction: column;
    gap: 0.4rem;
    min-width: 0;
  }

  .search {
    width: 100%;
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.55rem;
    color: var(--fg);
    font-size: 0.85rem;
  }

  .search:focus {
    outline: none;
    border-color: var(--accent);
  }

  label.check {
    display: flex;
    align-items: center;
    gap: 0.35rem;
    font-size: 0.78rem;
    color: var(--muted);
  }

  .tree {
    border: 1px solid var(--border);
    border-radius: 6px;
    height: 62vh;
    overflow: auto;
    padding: 0.3rem 0;
    font-size: 0.8rem;
  }

  .tnode {
    display: flex;
    align-items: center;
    white-space: nowrap;
  }

  .tnode.sel,
  .hit.sel {
    background: color-mix(in srgb, var(--accent) 14%, transparent);
  }

  .tw {
    width: 1.1rem;
    flex: 0 0 1.1rem;
    background: none;
    border: none;
    color: var(--muted);
    cursor: pointer;
    padding: 0;
    font-family: var(--mono);
    text-align: center;
  }

  .tlabel,
  .hit {
    background: none;
    border: none;
    color: var(--fg);
    cursor: pointer;
    padding: 0.12rem 0.3rem;
    display: flex;
    gap: 0.35rem;
    align-items: baseline;
    text-align: left;
    font-size: 0.8rem;
  }

  .hit {
    width: 100%;
    flex-wrap: wrap;
    padding: 0.25rem 0.6rem;
  }

  .tname {
    font-family: var(--mono);
  }

  .tname.notif {
    color: var(--st-warn);
  }

  .tarc {
    color: var(--muted);
    font-family: var(--mono);
    font-size: 0.74rem;
  }

  .tkind {
    color: var(--muted);
    font-size: 0.7rem;
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 0 0.3rem;
  }

  .pad {
    padding: 0.4rem 0.7rem;
  }

  .right {
    min-width: 0;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.8rem 1rem;
    max-height: calc(62vh + 3.2rem);
    overflow: auto;
  }

  .dhead {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 0.5rem;
    flex-wrap: wrap;
  }

  h2 {
    margin: 0;
    font-size: 1.05rem;
    font-family: var(--mono);
    word-break: break-all;
  }

  h3 {
    font-size: 0.85rem;
    font-weight: 600;
    margin: 0.9rem 0 0.35rem;
  }

  .badges {
    display: flex;
    gap: 0.3rem;
  }

  .badge {
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 0 0.35rem;
    font-size: 0.7rem;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }

  .badge.warnb {
    color: var(--st-warn);
    border-color: var(--st-warn);
  }

  .oidrow {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
    align-items: center;
    margin: 0.45rem 0 0.2rem;
  }

  .big {
    font-size: 0.9rem;
  }

  .path {
    font-size: 0.72rem;
    color: var(--muted);
    word-break: break-all;
    margin: 0.2rem 0 0.6rem;
  }

  dl {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 0.25rem 0.9rem;
    margin: 0;
    font-size: 0.8rem;
  }

  dt {
    color: var(--muted);
  }

  dd {
    margin: 0;
    word-break: break-word;
  }

  table.enums {
    width: auto;
  }

  table.enums td {
    border-bottom: none;
    padding: 0.1rem 0.8rem 0.1rem 0;
  }

  td.num {
    text-align: right;
    color: var(--muted);
  }

  .desc {
    white-space: pre-wrap;
    font-size: 0.8rem;
    line-height: 1.45;
    margin: 0;
  }
</style>
