<script lang="ts">
  // Generated command with Copy, Save .txt, and Save for later. Shared by
  // every builder tab, and by the Cisco and PAN-OS builders. Lines under a
  // "# Caution" note (up to the next blank line) are highlighted.
  import { invoke } from "@tauri-apps/api/core";
  import { save } from "@tauri-apps/plugin-dialog";
  import { openTabs, sendTo, type SessionTab } from "$lib/ssh/sessions.svelte";
  import type { BuildError } from "$lib/tools/types";
  import { planSend } from "./send";

  interface Props {
    category: string;
    /** Save .txt default file name prefix. */
    filePrefix?: string;
    defaultTitle: string;
    command: string;
    error: BuildError | null;
    onsave: (title: string, notes: string) => void;
  }
  let { category, filePrefix = "fortigate", defaultTitle, command, error, onsave }: Props = $props();

  /** Lines tagged as caution (inside a "# Caution" block) for highlighting. */
  let marked = $derived.by(() => {
    let inCaution = false;
    return command.split("\n").map((text) => {
      if (text.trim() === "") inCaution = false;
      else if (text.startsWith("# Caution")) inCaution = true;
      return { text, caution: inCaution };
    });
  });

  let copied = $state(false);
  let saving = $state(false);
  let title = $state("");
  let notes = $state("");
  let message = $state("");

  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      copied = true;
      setTimeout(() => (copied = false), 1500);
    } catch (e) {
      message = `Copy failed: ${e}`;
    }
  }

  // Open SSH sessions, active first. With more than one, Send asks which.
  let targets = $derived(openTabs());
  let picking = $state(false);
  let pickerEl = $state<HTMLDivElement | null>(null);

  function onSendClick() {
    if (targets.length === 1) void send(targets[0]);
    else picking = !picking;
  }

  // Comment lines are skipped; the stop-debug block waits for "Send stop".
  let plan = $derived(planSend(command));
  /** Session the debug was sent to, while its stop block is pending. */
  let stopTarget = $state<SessionTab | null>(null);

  // A new command means any pending stop belongs to the old one.
  $effect(() => {
    void command;
    stopTarget = null;
  });

  async function send(t: SessionTab) {
    picking = false;
    try {
      const ok = await sendTo(t.key, plan.now.join("\n"));
      message = !ok
        ? "That session is closed."
        : plan.stop.length
          ? `Sent to ${t.title}. Click Send stop when finished.`
          : `Sent to ${t.title}.`;
      if (ok && plan.stop.length) stopTarget = t;
      else setTimeout(() => (message = ""), 2500);
    } catch (e) {
      message = `Send failed: ${e}`;
    }
  }

  async function sendStop() {
    const t = stopTarget;
    if (!t) return;
    try {
      const ok = await sendTo(t.key, plan.stop.join("\n"));
      message = ok ? `Debug stopped on ${t.title}.` : "That session is closed.";
      stopTarget = null;
      setTimeout(() => (message = ""), 2500);
    } catch (e) {
      message = `Send failed: ${e}`;
    }
  }

  // Close the session list on an outside click or Escape.
  $effect(() => {
    if (!picking) return;
    const onDown = (e: PointerEvent) => {
      if (pickerEl && !e.composedPath().includes(pickerEl)) picking = false;
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") picking = false;
    };
    window.addEventListener("pointerdown", onDown);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("pointerdown", onDown);
      window.removeEventListener("keydown", onKey);
    };
  });

  async function saveFile() {
    try {
      const path = await save({
        defaultPath: `${filePrefix}-${category}.txt`,
        filters: [{ name: "Text", extensions: ["txt"] }],
      });
      if (typeof path !== "string") return;
      await invoke("fortinet_save_text", { path, contents: command + "\n" });
      message = "Saved.";
    } catch (e) {
      message = String(e);
    }
  }

  function startSave() {
    title = defaultTitle;
    notes = "";
    saving = true;
  }

  function commitSave() {
    if (title.trim().length === 0) return;
    onsave(title.trim(), notes.trim());
    saving = false;
    message = "Saved to Saved commands.";
    setTimeout(() => (message = ""), 2000);
  }
</script>

<div class="out">
  <div class="outhead">
    <span class="outtitle">Command</span>
    <div class="btns">
      <button class="secondary" onclick={copy} disabled={!command || !!error}>{copied ? "Copied" : "Copy"}</button>
      <div class="send" bind:this={pickerEl}>
        <button
          class="secondary"
          onclick={onSendClick}
          disabled={!command || !!error || targets.length === 0}
          title={targets.length === 0
            ? "Open an SSH session in the SSH tool first"
            : targets.length === 1
              ? `Type into SSH tab: ${targets[0].title} (# notes are skipped)`
              : "Choose an SSH session"}
        >Send to SSH{targets.length > 1 ? " ..." : ""}</button>
        {#if picking && targets.length > 1}
          <div class="picker" role="menu">
            <div class="picker-head">Send to</div>
            {#each targets as t, i (t.key)}
              <button class="pick" role="menuitem" onclick={() => send(t)}>
                <span class="mono">{t.title}</span>
                {#if i === 0}<span class="muted cur">active</span>{/if}
              </button>
            {/each}
          </div>
        {/if}
      </div>
      {#if stopTarget}
        <button class="secondary" onclick={sendStop} title={`Type the stop-debug commands into ${stopTarget.title}`}>Send stop</button>
      {/if}
      <button class="secondary" onclick={saveFile} disabled={!command || !!error}>Save .txt</button>
      <button class="secondary" onclick={startSave} disabled={!command || !!error}>Save for later</button>
    </div>
  </div>
  {#if error}
    <div class="error mono">{error.message}</div>
  {:else}
    <pre class="code mono">{#each marked as l, i (i)}<span class:caution={l.caution}>{l.text}</span>{#if i < marked.length - 1}{"\n"}{/if}{/each}</pre>
  {/if}
  {#if saving}
    <div class="savebox">
      <div class="field">
        <label for="sv-title">Title</label>
        <input id="sv-title" bind:value={title} onkeydown={(e) => e.key === "Enter" && commitSave()} />
      </div>
      <div class="field">
        <label for="sv-notes">Notes (optional)</label>
        <textarea id="sv-notes" rows="2" bind:value={notes}></textarea>
      </div>
      <div class="btns">
        <button class="action" onclick={commitSave} disabled={title.trim().length === 0}>Save</button>
        <button class="secondary" onclick={() => (saving = false)}>Cancel</button>
      </div>
    </div>
  {/if}
  {#if message}<p class="msg muted">{message}</p>{/if}
</div>

<style>
  .out {
    margin-top: 1rem;
  }

  .outhead {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 0.6rem;
    margin-bottom: 0.4rem;
  }

  .outtitle {
    font-weight: 600;
    font-size: 0.9rem;
  }

  .btns {
    display: flex;
    flex-wrap: wrap;
    gap: 0.5rem;
  }

  .send {
    position: relative;
  }

  .picker {
    position: absolute;
    right: 0;
    top: calc(100% + 4px);
    z-index: 20;
    min-width: 14rem;
    max-height: 18rem;
    overflow-y: auto;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.25);
    padding: 0.25rem;
  }

  .picker-head {
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    padding: 0.3rem 0.5rem;
  }

  .pick {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.8rem;
    width: 100%;
    text-align: left;
    background: none;
    border: none;
    border-radius: 4px;
    color: var(--fg);
    font-size: 0.8rem;
    padding: 0.35rem 0.5rem;
    cursor: pointer;
  }

  .pick:hover {
    background: var(--hover);
  }

  .cur {
    font-size: 0.7rem;
  }

  .code {
    margin: 0;
    padding: 0.7rem 0.8rem;
    background: var(--sidebar-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-size: 0.82rem;
    white-space: pre-wrap;
    word-break: break-word;
    user-select: text;
  }

  /* Same amber as the .warnline notes in the forms. */
  .caution {
    background: rgba(198, 144, 38, 0.18);
    box-shadow: -0.4rem 0 0 rgba(198, 144, 38, 0.18);
  }

  .savebox {
    margin-top: 0.7rem;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.7rem;
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
  }

  textarea {
    resize: vertical;
    font-family: inherit;
  }

  .msg {
    font-size: 0.8rem;
    margin: 0.4rem 0 0;
  }
</style>
