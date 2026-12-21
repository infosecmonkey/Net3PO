<script lang="ts">
  // Checklists in a project: add one from a runbook template, tick steps
  // (stamped with the local time), open the tool that verifies each step,
  // and note what was found. Every change saves to the project.
  import { onMount } from "svelte";
  import { confirm } from "@tauri-apps/plugin-dialog";
  import { openTool } from "$lib/nav.svelte";
  import { classify } from "$lib/sendto/classify";
  import { sendTo, TARGETS, valueFor } from "$lib/sendto/sendto.svelte";
  import { stampNow } from "$lib/projects";
  import { findTool } from "$lib/tools/registry";
  import {
    BUILTIN,
    MAX_STEPS,
    deleteChecklist,
    fromTemplate,
    loadTemplates,
    newId,
    saveChecklist,
    saveTemplates,
    toTemplate,
    type Field,
    type Checklist,
    type Step,
    type Template,
  } from "$lib/runbooks";

  let {
    projectId,
    checklists = $bindable(),
    onchange,
  }: { projectId: string; checklists: Checklist[]; onchange?: () => void } = $props();

  let custom = $state<Template[]>([]);
  let pick = $state("");
  let error = $state("");
  let message = $state("");
  let values = $state<Record<string, string>>({});
  let collapsed = $state<Record<string, boolean>>({});
  let newStep = $state<Record<string, string>>({});
  let openNote = $state<Record<string, boolean>>({});
  const timers = new Map<string, ReturnType<typeof setTimeout>>();

  const all = $derived([...BUILTIN, ...custom]);

  onMount(async () => {
    try {
      custom = await loadTemplates();
    } catch (e) {
      error = String(e);
    }
  });

  async function persist(c: Checklist) {
    clearTimeout(timers.get(c.id));
    timers.delete(c.id);
    try {
      await saveChecklist(projectId, $state.snapshot(c) as Checklist);
      onchange?.();
    } catch (e) {
      error = String(e);
    }
  }

  /** Save after a short pause (typing in names and notes). */
  function later(c: Checklist) {
    clearTimeout(timers.get(c.id));
    timers.set(
      c.id,
      setTimeout(() => void persist(c), 600),
    );
  }

  function flush(c: Checklist) {
    if (timers.has(c.id)) void persist(c);
  }

  async function add() {
    const t = all.find((x) => x.id === pick);
    if (!t) return;
    const c = fromTemplate(t, stampNow(), $state.snapshot(values));
    error = "";
    try {
      const saved = await saveChecklist(projectId, c);
      checklists = [...checklists, saved];
      pick = "";
      values = {};
      onchange?.();
    } catch (e) {
      error = String(e);
    }
  }

  function tick(c: Checklist, st: Step) {
    st.done = !st.done;
    st.doneLabel = st.done ? stampNow() : "";
    void persist(c);
  }

  async function remove(c: Checklist) {
    const done = c.steps.filter((s) => s.done).length;
    const ok = await confirm(
      `Remove checklist "${c.name}"${done ? ` (${done} step${done === 1 ? "" : "s"} done)` : ""} from this project?`,
      { title: "Remove checklist", kind: "warning" },
    );
    if (!ok) return;
    try {
      await deleteChecklist(projectId, c.id);
      checklists = checklists.filter((x) => x.id !== c.id);
      onchange?.();
    } catch (e) {
      error = String(e);
    }
  }

  function addStep(c: Checklist) {
    const text = (newStep[c.id] ?? "").trim();
    if (!text || c.steps.length >= MAX_STEPS) return;
    c.steps.push({ id: newId(), text, hint: "", tool: "", done: false, doneLabel: "", note: "", send: "" });
    newStep[c.id] = "";
    void persist(c);
  }

  function removeStep(c: Checklist, i: number) {
    c.steps.splice(i, 1);
    void persist(c);
  }

  async function saveAsTemplate(c: Checklist) {
    const t = toTemplate($state.snapshot(c) as Checklist);
    const clash = all.some((x) => x.name === t.name);
    if (clash) t.name = `${t.name} (copy)`;
    try {
      custom = [...custom, t];
      await saveTemplates(custom);
      message = `Saved template "${t.name}".`;
    } catch (e) {
      error = String(e);
    }
  }

  /** Open the step's tool, with the step's value filled in when the tool takes it. */
  function openStep(st: Step) {
    const target = st.send ? TARGETS.find((t) => t.tool === st.tool) : undefined;
    const v = target ? valueFor(target, classify(st.send)) : null;
    if (v) sendTo(st.tool, v);
    else openTool(st.tool);
  }

  const pickFields = $derived<Field[]>(all.find((x) => x.id === pick)?.fields ?? []);

  function toolName(id: string): string {
    return findTool(id)?.name ?? "";
  }
</script>

<h2>Checklists <span class="muted">({checklists.length})</span></h2>
{#if error}<div class="error mono">{error}</div>{/if}

<div class="addrow">
  <select bind:value={pick} aria-label="Runbook template">
    <option value="">Add a checklist from a runbook...</option>
    <optgroup label="Built in">
      {#each BUILTIN as t (t.id)}<option value={t.id}>{t.name}</option>{/each}
    </optgroup>
    {#if custom.length}
      <optgroup label="My templates">
        {#each custom as t (t.id)}<option value={t.id}>{t.name}</option>{/each}
      </optgroup>
    {/if}
  </select>
  <button class="small primary" onclick={add} disabled={!pick}>Add</button>
  <button class="small" onclick={() => openTool("runbooks")}>Runbooks...</button>
  {#if message}<span class="muted">{message}</span>{/if}
</div>
{#if pick}
  {@const t = all.find((x) => x.id === pick)}
  {#if t?.description}<p class="hint">{t.description} {t.steps.length} steps.</p>{/if}
  {#if pickFields.length}
    <div class="addrow">
      {#each pickFields as f (f.key)}
        <input bind:value={values[f.key]} placeholder={f.label} aria-label={f.label} maxlength="200" />
      {/each}
    </div>
  {/if}
{/if}

{#each checklists as c (c.id)}
  {@const done = c.steps.filter((s) => s.done).length}
  <div class="cl">
    <div class="cl-head">
      <button class="icon" onclick={() => (collapsed[c.id] = !collapsed[c.id])} aria-label={collapsed[c.id] ? "Expand" : "Collapse"}>
        {collapsed[c.id] ? "+" : "-"}
      </button>
      <input class="cl-name" bind:value={c.name} oninput={() => later(c)} onblur={() => flush(c)} maxlength="200" aria-label="Checklist name" />
      <span class="progress" class:complete={c.steps.length > 0 && done === c.steps.length}>{done}/{c.steps.length}</span>
      <div class="bar-track" aria-hidden="true"><div class="bar-fill" style="width: {c.steps.length ? (done / c.steps.length) * 100 : 0}%"></div></div>
      <button class="small" onclick={() => saveAsTemplate(c)} title="Save these steps as a new template">Save as template</button>
      <button class="small danger" onclick={() => remove(c)}>Remove</button>
    </div>
    {#if c.addedLabel || (c.template && c.template !== c.name)}
      <div class="item-meta muted">
        {c.template && c.template !== c.name ? `From ${c.template} | ` : ""}Added {c.addedLabel}
      </div>
    {/if}
    {#if c.fields?.length}
      <div class="item-meta muted">{c.fields.map((f) => `${f.label}: ${f.value}`).join(" | ")}</div>
    {/if}
    {#if !collapsed[c.id]}
      <ol class="steps">
        {#each c.steps as st, i (st.id)}
          <li class="step" class:done={st.done}>
            <input type="checkbox" checked={st.done} onchange={() => tick(c, st)} aria-label="Done" />
            <div class="step-body">
              <div class="step-line">
                <span class="step-text">{st.text}</span>
                {#if st.tool && toolName(st.tool)}
                  <button class="small tool" onclick={() => openStep(st)} title={st.send ? `Open ${toolName(st.tool)} with ${st.send}` : `Open ${toolName(st.tool)}`}>{toolName(st.tool)}</button>
                {/if}
                <button class="link" onclick={() => (openNote[st.id] = !openNote[st.id])}>{st.note ? "Note" : "Add note"}</button>
                <button class="link dim" onclick={() => removeStep(c, i)} aria-label="Remove step" title="Remove step">x</button>
              </div>
              {#if st.hint}<div class="step-hint">{st.hint}</div>{/if}
              {#if st.done && st.doneLabel}<div class="step-hint">Done {st.doneLabel}</div>{/if}
              {#if openNote[st.id] || st.note}
                <textarea
                  class="note"
                  rows="1"
                  bind:value={st.note}
                  oninput={() => later(c)}
                  onblur={() => flush(c)}
                  placeholder="What you found"
                  maxlength="4000"
                ></textarea>
              {/if}
            </div>
          </li>
        {/each}
      </ol>
      <div class="addstep">
        <input
          bind:value={newStep[c.id]}
          placeholder="Add a step"
          maxlength="500"
          onkeydown={(e) => e.key === "Enter" && addStep(c)}
        />
        <button class="small" onclick={() => addStep(c)} disabled={!(newStep[c.id] ?? "").trim() || c.steps.length >= MAX_STEPS}>Add step</button>
      </div>
    {/if}
  </div>
{/each}


<style>
  h2 {
    font-size: 1rem;
    margin: 0 0 0.6rem;
  }

  .addrow,
  .addstep {
    display: flex;
    gap: 0.4rem;
    align-items: center;
    flex-wrap: wrap;
    margin-bottom: 0.5rem;
  }

  .addstep {
    margin: 0.3rem 0 0 2rem;
  }

  .addstep input {
    flex: 1 1 16rem;
  }

  select,
  input,
  textarea {
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.85rem;
    padding: 0.35rem 0.5rem;
    font-family: inherit;
  }

  input:focus,
  textarea:focus,
  select:focus {
    outline: none;
    border-color: var(--accent);
  }

  select {
    min-width: 18rem;
  }

  .cl {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.6rem 0.7rem;
    margin-bottom: 0.7rem;
  }

  .cl-head {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    flex-wrap: wrap;
  }

  .cl-name {
    flex: 1 1 14rem;
    font-weight: 600;
  }

  .progress {
    font-family: var(--mono);
    font-size: 0.8rem;
    color: var(--muted);
  }

  .progress.complete {
    color: var(--ok, #2e9d5b);
  }

  .bar-track {
    width: 5rem;
    height: 0.35rem;
    border-radius: 3px;
    background: var(--border);
    overflow: hidden;
  }

  .bar-fill {
    height: 100%;
    background: var(--accent);
  }

  .item-meta {
    margin: 0.3rem 0 0 2.4rem;
    font-size: 0.74rem;
  }

  .steps {
    list-style: none;
    margin: 0.5rem 0 0;
    padding: 0;
  }

  .step {
    display: flex;
    gap: 0.5rem;
    align-items: flex-start;
    padding: 0.35rem 0 0.35rem 0.4rem;
    border-top: 1px solid var(--border);
  }

  .step input[type="checkbox"] {
    margin-top: 0.2rem;
    width: auto;
  }

  .step-body {
    flex: 1 1 auto;
    min-width: 0;
  }

  .step-line {
    display: flex;
    gap: 0.5rem;
    align-items: baseline;
    flex-wrap: wrap;
  }

  .step-text {
    font-size: 0.85rem;
  }

  .step.done .step-text {
    color: var(--muted);
    text-decoration: line-through;
  }

  .step-hint {
    font-size: 0.75rem;
    color: var(--muted);
    margin-top: 0.15rem;
    font-family: inherit;
  }

  .note {
    width: 100%;
    margin-top: 0.3rem;
    min-height: 2rem;
    font-size: 0.8rem;
    resize: vertical;
  }

  button.small,
  button.icon {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.78rem;
    padding: 0.3rem 0.7rem;
    cursor: pointer;
    white-space: nowrap;
  }

  button.icon {
    width: 1.9rem;
    padding: 0.25rem 0;
    font-family: var(--mono);
  }

  button.small.tool {
    padding: 0.1rem 0.5rem;
    font-size: 0.72rem;
    color: var(--accent);
  }

  button.small:hover:not(:disabled),
  button.icon:hover:not(:disabled) {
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

  .link {
    background: none;
    border: none;
    padding: 0;
    color: var(--accent);
    cursor: pointer;
    font-size: 0.75rem;
  }

  .link.dim {
    color: var(--muted);
  }

  .muted {
    color: var(--muted);
    font-size: 0.8rem;
  }

  .hint {
    font-size: 0.78rem;
    color: var(--muted);
    margin: 0 0 0.6rem;
  }

  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.5rem 0.7rem;
    font-size: 0.8rem;
    margin-bottom: 0.6rem;
    white-space: pre-wrap;
  }

  .mono {
    font-family: var(--mono);
  }
</style>
