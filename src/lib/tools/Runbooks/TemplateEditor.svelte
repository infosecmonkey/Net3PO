<script lang="ts">
  // Edit one runbook template: name, description, the fields asked for when
  // it starts, and the steps (text, hint, tool, the field the tool opens with).
  import { untrack } from "svelte";
  import { toolGroups } from "$lib/tools/registry";
  import { TARGETS } from "$lib/sendto/sendto.svelte";
  import { fieldKey, MAX_FIELDS, MAX_STEPS, type Template } from "$lib/runbooks";

  interface Props {
    template: Template;
    /** Lower-case names already taken by other templates. */
    taken: string[];
    isNew: boolean;
    onsave: (t: Template) => Promise<void>;
    oncancel: () => void;
  }
  let { template, taken, isNew, onsave, oncancel }: Props = $props();

  let t = $state<Template>(
    untrack(() => {
      const c = structuredClone($state.snapshot(template)) as Template;
      c.fields ??= [];
      c.steps = c.steps.map((s) => ({ ...s, send: s.send ?? "" }));
      return c;
    }),
  );
  let error = $state("");
  let busy = $state(false);

  const groups = toolGroups()
    .map((g) => ({ ...g, tools: g.tools.filter((x) => x.enabled && x.id !== "projects" && x.id !== "settings" && x.id !== "runbooks") }))
    .filter((g) => g.tools.length);
  const takesValue = (tool: string) => TARGETS.some((x) => x.tool === tool && x.accepts.some((k) => k !== "text"));

  function move(i: number, d: number) {
    const j = i + d;
    if (j < 0 || j >= t.steps.length) return;
    [t.steps[i], t.steps[j]] = [t.steps[j], t.steps[i]];
  }

  async function save() {
    error = "";
    const out = $state.snapshot(t) as Template;
    out.name = out.name.trim();
    out.description = out.description.trim();
    out.fields = (out.fields ?? [])
      .map((f) => ({ label: f.label.trim(), key: f.key || fieldKey(f.label) }))
      .filter((f) => f.label && f.key);
    const keys = out.fields.map((f) => f.key);
    if (new Set(keys).size !== keys.length) {
      error = "Two fields have the same name.";
      return;
    }
    out.steps = out.steps
      .map((s) => ({ ...s, text: s.text.trim(), hint: s.hint.trim(), send: s.send && keys.includes(s.send) && takesValue(s.tool) ? s.send : "" }))
      .filter((s) => s.text);
    if (!out.name) error = "Give the template a name.";
    else if (!out.steps.length) error = "Add at least one step.";
    else if (taken.includes(out.name.toLowerCase())) error = `A template named "${out.name}" already exists.`;
    if (error) return;
    busy = true;
    try {
      await onsave(out);
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }
</script>

<div class="editor">
  <h2>{isNew ? "New template" : "Edit template"}</h2>
  <div class="field">
    <label for="tname">Name</label>
    <input id="tname" bind:value={t.name} maxlength="200" placeholder="Wireless clients drop" />
  </div>
  <div class="field">
    <label for="tdesc">Description</label>
    <input id="tdesc" bind:value={t.description} maxlength="500" placeholder="When to use this runbook" />
  </div>

  <div class="label">Fields asked for when the runbook starts</div>
  <p class="hint">Write <span class="mono">{"{key}"}</span> in a step or hint to put the value there, for example <span class="mono">{"{peer}"}</span>.</p>
  {#each t.fields ?? [] as f, i (i)}
    <div class="erow">
      <input class="grow" bind:value={f.label} oninput={() => (f.key = fieldKey(f.label))} maxlength="100" placeholder="Peer address" aria-label="Field {i + 1}" />
      <span class="mono key">{f.key ? `{${f.key}}` : ""}</span>
      <button class="icon" onclick={() => t.fields?.splice(i, 1)} aria-label="Remove field">x</button>
    </div>
  {/each}
  <button class="small" onclick={() => t.fields?.push({ key: "", label: "" })} disabled={(t.fields?.length ?? 0) >= MAX_FIELDS}>Add field</button>

  <div class="label steps-label">Steps</div>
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
            {#if st.tool && takesValue(st.tool) && t.fields?.some((f) => f.key)}
              <select bind:value={st.send} aria-label="Value the tool opens with">
                <option value="">Open empty</option>
                {#each t.fields.filter((f) => f.key) as f (f.key)}<option value={f.key}>Open with {f.label}</option>{/each}
              </select>
            {/if}
            <button class="icon" onclick={() => move(i, -1)} disabled={i === 0} aria-label="Move up">&#8593;</button>
            <button class="icon" onclick={() => move(i, 1)} disabled={i === t.steps.length - 1} aria-label="Move down">&#8595;</button>
            <button class="icon" onclick={() => t.steps.splice(i, 1)} aria-label="Remove step">x</button>
          </div>
          <input class="hintin" bind:value={st.hint} maxlength="4000" placeholder="How to check it, commands, what to look for (optional)" aria-label="Hint for step {i + 1}" />
        </div>
      </li>
    {/each}
  </ol>
  <button class="small" onclick={() => t.steps.push({ text: "", hint: "", tool: "", send: "" })} disabled={t.steps.length >= MAX_STEPS}>Add step</button>
  {#if error}<p class="error">{error}</p>{/if}
  <div class="actions">
    <button class="small" onclick={oncancel}>Cancel</button>
    <button class="primary" onclick={save} disabled={busy}>Save template</button>
  </div>
</div>

<style>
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

  .steps-label {
    margin-top: 0.9rem;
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
    margin-bottom: 0.3rem;
  }

  .grow {
    flex: 1 1 auto;
    min-width: 0;
  }

  .key {
    color: var(--muted);
    font-size: 0.75rem;
    min-width: 6rem;
  }

  .mono {
    font-family: var(--mono);
  }

  .hint {
    font-size: 0.76rem;
    color: var(--muted);
    margin: 0 0 0.4rem;
  }

  button.small,
  button.icon,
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


  button.icon {
    padding: 0.2rem 0.5rem;
  }

  .actions {
    display: flex;
    justify-content: flex-end;
    gap: 0.5rem;
    margin-top: 0.8rem;
  }

  .error {
    color: var(--error-fg);
    font-size: 0.8rem;
  }
</style>
