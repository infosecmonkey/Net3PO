<script lang="ts">
  // Manage runbook templates: built-in ones can be copied, your own can be
  // edited (steps, the tool that verifies each, hints) or deleted.
  import { untrack } from "svelte";
  import { confirm } from "@tauri-apps/plugin-dialog";
  import { toolGroups } from "$lib/tools/registry";
  import { BUILTIN, MAX_STEPS, newId, type Template } from "$lib/runbooks";

  interface Props {
    templates: Template[];
    onsave: (list: Template[]) => Promise<void>;
    onclose: () => void;
  }
  let { templates, onsave, onclose }: Props = $props();

  let list = $state<Template[]>(untrack(() => structuredClone($state.snapshot(templates)) as Template[]));
  let editing = $state<Template | null>(null);
  let error = $state("");

  const groups = toolGroups()
    .map((g) => ({ ...g, tools: g.tools.filter((t) => t.enabled && t.id !== "projects" && t.id !== "settings") }))
    .filter((g) => g.tools.length);

  function copyOf(t: Template, name = `${t.name} (copy)`): Template {
    return {
      id: newId(),
      name,
      description: t.description,
      steps: t.steps.map((s) => ({ ...s })),
    };
  }

  function startNew() {
    error = "";
    editing = { id: newId(), name: "", description: "", steps: [{ text: "", hint: "", tool: "" }] };
  }

  function edit(t: Template) {
    error = "";
    editing = structuredClone($state.snapshot(t)) as Template;
  }

  async function remove(t: Template) {
    if (!(await confirm(`Delete template "${t.name}"? Checklists already in projects are kept.`, { title: "Delete template", kind: "warning" }))) return;
    list = list.filter((x) => x.id !== t.id);
    await onsave($state.snapshot(list) as Template[]);
  }

  async function duplicate(t: Template) {
    list = [...list, copyOf(t)];
    await onsave($state.snapshot(list) as Template[]);
  }

  function move(i: number, d: number) {
    if (!editing) return;
    const j = i + d;
    if (j < 0 || j >= editing.steps.length) return;
    [editing.steps[i], editing.steps[j]] = [editing.steps[j], editing.steps[i]];
  }

  async function saveEdit() {
    if (!editing) return;
    const t = editing;
    t.name = t.name.trim();
    t.steps = t.steps.map((s) => ({ ...s, text: s.text.trim(), hint: s.hint.trim() })).filter((s) => s.text);
    if (!t.name) {
      error = "Give the template a name.";
      return;
    }
    if (!t.steps.length) {
      error = "Add at least one step.";
      return;
    }
    if ([...BUILTIN, ...list].some((x) => x.id !== t.id && x.name.toLowerCase() === t.name.toLowerCase())) {
      error = `A template named "${t.name}" already exists.`;
      return;
    }
    const i = list.findIndex((x) => x.id === t.id);
    if (i >= 0) list[i] = t;
    else list.push(t);
    try {
      await onsave($state.snapshot(list) as Template[]);
      editing = null;
    } catch (e) {
      error = String(e);
    }
  }
</script>

<div class="overlay" role="presentation" onclick={(e) => e.target === e.currentTarget && !editing && onclose()}>
  <div class="dialog" role="dialog" aria-modal="true" aria-label="Runbook templates">
    {#if editing}
      {@const t = editing}
      <h2>{list.some((x) => x.id === t.id) ? "Edit template" : "New template"}</h2>
      <div class="field">
        <label for="tname">Name</label>
        <!-- svelte-ignore a11y_autofocus -->
        <input id="tname" bind:value={t.name} maxlength="200" placeholder="Wireless clients drop" autofocus />
      </div>
      <div class="field">
        <label for="tdesc">Description</label>
        <input id="tdesc" bind:value={t.description} maxlength="500" placeholder="When to use this runbook" />
      </div>
      <div class="label">Steps</div>
      <ol class="esteps">
        {#each t.steps as st, i (i)}
          <li>
            <span class="num">{i + 1}.</span>
            <div class="ebody">
              <div class="erow">
                <input class="grow" bind:value={st.text} maxlength="500" placeholder="What to check" aria-label="Step {i + 1}" />
                <select bind:value={st.tool} aria-label="Tool for step {i + 1}">
                  <option value="">No tool (manual)</option>
                  {#each groups as g (g.category)}
                    <optgroup label={g.category}>
                      {#each g.tools as tool (tool.id)}<option value={tool.id}>{tool.name}</option>{/each}
                    </optgroup>
                  {/each}
                </select>
                <button class="icon" onclick={() => move(i, -1)} disabled={i === 0} aria-label="Move up">&#8593;</button>
                <button class="icon" onclick={() => move(i, 1)} disabled={i === t.steps.length - 1} aria-label="Move down">&#8595;</button>
                <button class="icon" onclick={() => t.steps.splice(i, 1)} aria-label="Remove step">x</button>
              </div>
              <input class="hintin" bind:value={st.hint} maxlength="4000" placeholder="How to check it, commands, what to look for (optional)" aria-label="Hint for step {i + 1}" />
            </div>
          </li>
        {/each}
      </ol>
      <button class="small" onclick={() => t.steps.push({ text: "", hint: "", tool: "" })} disabled={t.steps.length >= MAX_STEPS}>Add step</button>
      {#if error}<p class="error">{error}</p>{/if}
      <div class="actions">
        <button class="small" onclick={() => (editing = null)}>Cancel</button>
        <button class="primary" onclick={saveEdit}>Save template</button>
      </div>
    {:else}
      <h2>Runbook templates</h2>
      <p class="hint">
        A checklist is a copy of a template, so changes here apply to checklists you add later, not to ones already in projects.
      </p>
      <table>
        <tbody>
          {#each list as t (t.id)}
            <tr>
              <td><strong>{t.name}</strong><div class="hint">{t.steps.length} steps{t.description ? `. ${t.description}` : ""}</div></td>
              <td class="acts">
                <button class="small" onclick={() => edit(t)}>Edit</button>
                <button class="small" onclick={() => duplicate(t)}>Copy</button>
                <button class="small danger" onclick={() => remove(t)}>Delete</button>
              </td>
            </tr>
          {/each}
          {#each BUILTIN as t (t.id)}
            <tr>
              <td><strong>{t.name}</strong> <span class="tag">built in</span><div class="hint">{t.steps.length} steps. {t.description}</div></td>
              <td class="acts"><button class="small" onclick={() => edit(copyOf(t, t.name + " (custom)"))}>Copy and edit</button></td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if error}<p class="error">{error}</p>{/if}
      <div class="actions">
        <button class="small" onclick={startNew}>New template</button>
        <div class="spacer"></div>
        <button class="primary" onclick={onclose}>Done</button>
      </div>
    {/if}
  </div>
</div>

<style>
  .overlay {
    position: fixed;
    inset: 0;
    background: rgb(0 0 0 / 0.45);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 60;
  }

  .dialog {
    width: min(52rem, calc(100vw - 2rem));
    max-height: calc(100vh - 3rem);
    overflow: auto;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1.1rem 1.2rem;
    box-shadow: 0 10px 30px rgb(0 0 0 / 0.3);
    font-size: 0.85rem;
    box-sizing: border-box;
  }

  h2 {
    margin: 0 0 0.7rem;
    font-size: 1rem;
  }

  .field {
    margin-bottom: 0.6rem;
  }

  label,
  .label {
    display: block;
    font-size: 0.8rem;
    color: var(--muted);
    margin-bottom: 0.25rem;
  }

  input,
  select {
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.82rem;
    padding: 0.35rem 0.5rem;
    font-family: inherit;
  }

  .field input,
  .hintin {
    width: 100%;
  }

  input:focus,
  select:focus {
    outline: none;
    border-color: var(--accent);
  }

  select {
    max-width: 13rem;
  }

  .esteps {
    list-style: none;
    margin: 0 0 0.6rem;
    padding: 0;
  }

  .esteps li {
    display: flex;
    gap: 0.4rem;
    padding: 0.4rem 0;
    border-top: 1px solid var(--border);
  }

  .num {
    color: var(--muted);
    min-width: 1.6rem;
    padding-top: 0.35rem;
  }

  .ebody {
    flex: 1 1 auto;
    display: flex;
    flex-direction: column;
    gap: 0.3rem;
    min-width: 0;
  }

  .erow {
    display: flex;
    gap: 0.3rem;
    align-items: center;
  }

  .grow {
    flex: 1 1 auto;
    min-width: 8rem;
  }

  .hintin {
    font-size: 0.78rem;
  }

  table {
    width: 100%;
    border-collapse: collapse;
  }

  td {
    padding: 0.4rem 0.3rem;
    border-top: 1px solid var(--border);
    vertical-align: top;
  }

  td.acts {
    text-align: right;
    white-space: nowrap;
  }

  .tag {
    font-size: 0.68rem;
    color: var(--muted);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 0 0.3rem;
  }

  .hint {
    font-size: 0.76rem;
    color: var(--muted);
    margin: 0.15rem 0 0.4rem;
  }

  .actions {
    display: flex;
    gap: 0.5rem;
    justify-content: flex-end;
    margin-top: 0.9rem;
  }

  .spacer {
    flex: 1 1 auto;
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
  }

  button:disabled {
    opacity: 0.45;
    cursor: default;
  }

  button.primary {
    background: var(--accent);
    border: 1px solid var(--accent);
    border-radius: 6px;
    color: var(--accent-fg);
    font-weight: 600;
    padding: 0.35rem 0.9rem;
    cursor: pointer;
  }

  button.danger {
    color: var(--error-fg);
    border-color: var(--error-border);
  }

  .error {
    color: var(--error-fg);
    font-size: 0.8rem;
  }
</style>
