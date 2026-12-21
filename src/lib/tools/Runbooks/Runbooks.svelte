<script lang="ts">
  // Runbooks: browse the runbook templates, edit or copy them, and start one
  // as a checklist in a project. Fields (peer address, tunnel name ...) are
  // asked for at start and filled into the steps; step tool buttons open
  // their tool with the field value.
  import { onMount } from "svelte";
  import { confirm } from "@tauri-apps/plugin-dialog";
  import { createProject, listProjects, openProject, stampNow, updateProject, type ProjectSummary } from "$lib/projects";
  import { BUILTIN, fill, fromTemplate, loadTemplates, newId, saveChecklist, saveTemplates, type Template } from "$lib/runbooks";
  import { findTool } from "$lib/tools/registry";
  import TemplateEditor from "./TemplateEditor.svelte";

  let custom = $state<Template[]>([]);
  let projects = $state<ProjectSummary[]>([]);
  let selected = $state<string>(BUILTIN[0].id);
  let editing = $state<{ t: Template; isNew: boolean } | null>(null);
  let starting = $state(false);
  let values = $state<Record<string, string>>({});
  let target = $state("new");
  let projectName = $state("");
  let checklistName = $state("");
  let error = $state("");
  let busy = $state(false);

  const all = $derived([...BUILTIN, ...custom]);
  const current = $derived(all.find((t) => t.id === selected) ?? null);

  onMount(async () => {
    try {
      custom = await loadTemplates();
      projects = await listProjects();
    } catch (e) {
      error = String(e);
    }
  });

  function choose(id: string) {
    selected = id;
    starting = false;
    editing = null;
    error = "";
  }

  function copyOf(t: Template, name: string): Template {
    return { id: newId(), name, description: t.description, fields: (t.fields ?? []).map((f) => ({ ...f })), steps: t.steps.map((s) => ({ ...s })) };
  }

  function freeName(base: string): string {
    const taken = new Set(all.map((t) => t.name.toLowerCase()));
    let name = base;
    for (let n = 2; taken.has(name.toLowerCase()); n++) name = `${base} ${n}`;
    return name;
  }

  async function store(list: Template[]) {
    await saveTemplates(list);
    custom = list;
  }

  async function saveEdit(t: Template) {
    const list = [...custom.filter((x) => x.id !== t.id), t].sort((a, b) => a.name.localeCompare(b.name));
    await store(list);
    editing = null;
    selected = t.id;
  }

  async function remove(t: Template) {
    if (!(await confirm(`Delete template "${t.name}"? Checklists already in projects are kept.`, { title: "Delete template", kind: "warning" }))) return;
    try {
      await store(custom.filter((x) => x.id !== t.id));
      selected = BUILTIN[0].id;
    } catch (e) {
      error = String(e);
    }
  }

  function beginStart() {
    if (!current) return;
    values = {};
    checklistName = "";
    projectName = "";
    target = projects[0]?.id ?? "new";
    starting = true;
    error = "";
  }

  async function start() {
    if (!current) return;
    busy = true;
    error = "";
    try {
      const v = $state.snapshot(values) as Record<string, string>;
      const name = checklistName.trim() || current.name;
      let id = target;
      if (target === "new") {
        const p = await createProject(projectName.trim() || name);
        const given = (current.fields ?? []).filter((f) => v[f.key]?.trim()).map((f) => `${f.label}: ${v[f.key].trim()}`);
        if (given.length) await updateProject(p.id, p.name, `${current.name}\n${given.join("\n")}`, []);
        id = p.id;
      }
      await saveChecklist(id, fromTemplate(current, stampNow(), v, name));
      openProject(id);
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  const toolName = (id: string) => findTool(id)?.name ?? "";
  const fieldLabel = (t: Template, key: string | undefined) => t.fields?.find((f) => f.key === key)?.label ?? "";
</script>

<div class="panel">
  <h1>Runbooks</h1>
  <p class="sub">
    Step-by-step checklists for known problems. Start one in a project, work through the steps (each opens the tool that checks it), add
    each tool's result to the project, and export the lot as one report. Offline.
  </p>
  {#if error}<div class="error mono">{error}</div>{/if}

  <div class="layout">
    <nav class="list" aria-label="Runbook templates">
      <div class="group">Built in</div>
      {#each BUILTIN as t (t.id)}
        <button class="item" class:active={t.id === selected} onclick={() => choose(t.id)}>{t.name}<span class="count">{t.steps.length}</span></button>
      {/each}
      <div class="group">My templates</div>
      {#each custom as t (t.id)}
        <button class="item" class:active={t.id === selected} onclick={() => choose(t.id)}>{t.name}<span class="count">{t.steps.length}</span></button>
      {:else}
        <p class="muted small-text">None yet. Copy a built-in one or start a new one.</p>
      {/each}
      <button
        class="small newbtn"
        onclick={() => (editing = { t: { id: newId(), name: "", description: "", fields: [], steps: [{ text: "", hint: "", tool: "", send: "" }] }, isNew: true })}
      >
        New template
      </button>
    </nav>

    <section class="detail">
      {#if editing}
        <TemplateEditor
          template={editing.t}
          isNew={editing.isNew}
          taken={all.filter((x) => x.id !== editing?.t.id).map((x) => x.name.toLowerCase())}
          onsave={saveEdit}
          oncancel={() => (editing = null)}
        />
      {:else if current}
        {@const t = current}
        <div class="head">
          <h2>{t.name}</h2>
          {#if t.builtin}<span class="tag">built in</span>{/if}
          <span class="spacer"></span>
          {#if t.builtin}
            <button class="small" onclick={() => (editing = { t: copyOf(t, freeName(`${t.name} (custom)`)), isNew: true })}>Copy and edit</button>
          {:else}
            <button class="small" onclick={() => (editing = { t, isNew: false })}>Edit</button>
            <button class="small" onclick={() => (editing = { t: copyOf(t, freeName(`${t.name} (copy)`)), isNew: true })}>Copy</button>
            <button class="small danger" onclick={() => remove(t)}>Delete</button>
          {/if}
          <button class="small primary" onclick={beginStart}>Start in project...</button>
        </div>
        {#if t.description}<p class="desc">{t.description}</p>{/if}

        {#if starting}
          <div class="start">
            {#if t.fields?.length}
              <div class="grid">
                {#each t.fields as f (f.key)}
                  <label for="f-{f.key}">{f.label}</label>
                  <input id="f-{f.key}" class="mono" bind:value={values[f.key]} placeholder={f.label} maxlength="200" spellcheck="false" />
                {/each}
              </div>
              <p class="muted small-text">Optional. Values fill in the steps and open the tools with them; leave any you do not know.</p>
            {/if}
            <div class="grid">
              <label for="proj">Project</label>
              <select id="proj" bind:value={target}>
                <option value="new">New project...</option>
                {#each projects as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
              </select>
              {#if target === "new"}
                <label for="pname">Project name</label>
                <input id="pname" bind:value={projectName} placeholder={t.name} maxlength="200" />
              {/if}
              <label for="cname">Checklist name</label>
              <input id="cname" bind:value={checklistName} placeholder={t.name} maxlength="200" />
            </div>
            <div class="actions">
              <button class="small" onclick={() => (starting = false)}>Cancel</button>
              <button class="small primary" onclick={start} disabled={busy}>{busy ? "Starting..." : "Start"}</button>
            </div>
          </div>
        {/if}

        {#if t.fields?.length && !starting}
          <p class="muted small-text">Asks for: {t.fields.map((f) => f.label).join(", ")}.</p>
        {/if}
        <ol class="steps">
          {#each t.steps as st, i (i)}
            <li>
              <div class="line">
                <span class="text">{starting ? fill(st.text, t.fields ?? [], values) : st.text}</span>
                {#if st.tool && toolName(st.tool)}<span class="tool">{toolName(st.tool)}{st.send ? ` with ${fieldLabel(t, st.send).toLowerCase()}` : ""}</span>{/if}
              </div>
              {#if st.hint}<div class="hint">{starting ? fill(st.hint, t.fields ?? [], values) : st.hint}</div>{/if}
            </li>
          {/each}
        </ol>
      {/if}
    </section>
  </div>
</div>

<style>
  .panel {
    padding: 1.5rem 2rem;
    max-width: 1100px;
  }

  h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }

  .sub {
    margin: 0 0 1rem;
    color: var(--muted);
    font-size: 0.85rem;
  }

  .layout {
    display: grid;
    grid-template-columns: 15rem 1fr;
    gap: 1.2rem;
    align-items: start;
  }

  .list {
    display: flex;
    flex-direction: column;
    gap: 0.15rem;
  }

  .group {
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--muted);
    margin: 0.6rem 0 0.2rem;
  }

  .group:first-child {
    margin-top: 0;
  }

  .item {
    display: flex;
    justify-content: space-between;
    gap: 0.5rem;
    text-align: left;
    background: none;
    border: 1px solid transparent;
    border-radius: 6px;
    color: var(--fg);
    padding: 0.35rem 0.55rem;
    font-size: 0.84rem;
    cursor: pointer;
  }

  .item:hover {
    background: var(--hover);
  }

  .item.active {
    border-color: var(--accent);
    background: var(--hover);
  }

  .count {
    color: var(--muted);
    font-size: 0.75rem;
  }

  .newbtn {
    margin-top: 0.7rem;
    align-self: flex-start;
  }

  .detail {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1rem 1.1rem;
    min-width: 0;
  }

  .head {
    display: flex;
    align-items: center;
    gap: 0.45rem;
    flex-wrap: wrap;
  }

  h2 {
    margin: 0;
    font-size: 1.05rem;
  }

  .tag {
    font-size: 0.7rem;
    color: var(--muted);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 0.05rem 0.35rem;
  }

  .spacer {
    flex: 1 1 auto;
  }

  .desc {
    font-size: 0.85rem;
    margin: 0.5rem 0;
  }

  .start {
    border: 1px solid var(--accent);
    border-radius: 8px;
    padding: 0.8rem 0.9rem;
    margin: 0.7rem 0;
  }

  .grid {
    display: grid;
    grid-template-columns: max-content minmax(0, 24rem);
    gap: 0.4rem 0.7rem;
    align-items: center;
    margin-bottom: 0.5rem;
  }

  label {
    font-size: 0.8rem;
    color: var(--muted);
  }

  input,
  select {
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.84rem;
    padding: 0.35rem 0.5rem;
    font-family: inherit;
  }

  input.mono {
    font-family: var(--mono);
  }

  input:focus,
  select:focus {
    outline: none;
    border-color: var(--accent);
  }

  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 0.5rem;
  }

  .steps {
    margin: 0.7rem 0 0;
    padding-left: 1.4rem;
  }

  .steps li {
    padding: 0.35rem 0;
    border-top: 1px solid var(--border);
    font-size: 0.85rem;
  }

  .steps li:first-child {
    border-top: none;
  }

  .line {
    display: flex;
    gap: 0.6rem;
    align-items: baseline;
    flex-wrap: wrap;
  }

  .tool {
    font-size: 0.74rem;
    color: var(--accent);
    white-space: nowrap;
  }

  .hint {
    font-size: 0.78rem;
    color: var(--muted);
    margin-top: 0.15rem;
  }

  .muted {
    color: var(--muted);
  }

  .small-text {
    font-size: 0.78rem;
    margin: 0.3rem 0;
  }

  .mono {
    font-family: var(--mono);
  }

  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-size: 0.82rem;
    margin-bottom: 0.7rem;
  }
  button.small,
  button.primary {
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

  button:disabled {
    opacity: 0.45;
    cursor: default;
  }

  button.primary {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--accent-fg);
    font-weight: 600;
  }

  button.danger {
    color: var(--error-fg);
    border-color: var(--error-border);
  }
</style>
