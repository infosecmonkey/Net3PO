<script lang="ts">
  // Asks what to do with saved tool results when the app quits, if "Keep
  // results between sessions" is on. The window close button arrives as a
  // close request; Cmd+Q on macOS and other quit paths arrive from Rust as
  // the app-quit-requested event.
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { listen } from "@tauri-apps/api/event";
  import { getCurrentWindow } from "@tauri-apps/api/window";
  import { eraseForQuit, flushResults, hasResults, keepEnabled, saveForQuit } from "$lib/results.svelte";

  let open = $state(false);
  let busy = $state(false);
  let error = $state("");

  async function quit() {
    try {
      await invoke("app_quit");
    } catch (e) {
      busy = false;
      error = `Could not quit: ${e}`;
    }
  }

  async function requested() {
    if (open || busy) return;
    if (!keepEnabled()) return void quit();
    await flushResults();
    if (!hasResults()) return void quit();
    error = "";
    open = true;
  }

  async function clearAndQuit() {
    busy = true;
    await eraseForQuit();
    await quit();
  }

  async function keepAndQuit() {
    busy = true;
    await saveForQuit();
    await quit();
  }

  function cancel() {
    if (!busy) open = false;
  }

  onMount(() => {
    const stop: (() => void)[] = [];
    let gone = false;
    const keep = (u: () => void) => (gone ? u() : stop.push(u));
    getCurrentWindow()
      .onCloseRequested(async (e) => {
        // Setting off: close as before.
        if (!keepEnabled()) return;
        e.preventDefault();
        await requested();
      })
      .then(keep)
      .catch(() => {});
    listen("app-quit-requested", () => void requested())
      .then(keep)
      .catch(() => {});
    return () => {
      gone = true;
      stop.forEach((u) => u());
    };
  });
</script>

<svelte:window onkeydown={(e) => open && e.key === "Escape" && (e.preventDefault(), cancel())} />

{#if open}
  <div class="backdrop" role="presentation">
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="quit-title">
      <h2 id="quit-title">Clear saved results before closing?</h2>
      <p>
        Keep results between sessions is on. Tool results and inputs are saved in the app data folder and come back at the
        next launch. Clear them now, or keep them.
      </p>
      {#if error}<p class="error">{error}</p>{/if}
      <div class="btns">
        <button class="secondary" onclick={cancel} disabled={busy}>Cancel</button>
        <button class="secondary" onclick={keepAndQuit} disabled={busy}>Keep and quit</button>
        <button class="action" onclick={clearAndQuit} disabled={busy}>Clear and quit</button>
      </div>
    </div>
  </div>
{/if}

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.45);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 200;
  }

  .dialog {
    background: var(--bg);
    color: var(--fg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 1.2rem 1.4rem;
    width: min(30rem, calc(100vw - 2rem));
    box-sizing: border-box;
    font-size: 0.85rem;
  }

  h2 {
    margin: 0;
    font-size: 1.05rem;
  }

  p {
    margin: 0.6rem 0 0;
    line-height: 1.45;
  }

  .error {
    color: var(--error-fg);
  }

  .btns {
    display: flex;
    justify-content: flex-end;
    gap: 0.5rem;
    margin-top: 1.1rem;
  }

  button {
    font-size: 0.8rem;
    border-radius: 6px;
    padding: 0.35rem 0.8rem;
    cursor: pointer;
    border: 1px solid var(--border);
  }

  button:disabled {
    opacity: 0.6;
    cursor: default;
  }

  .secondary {
    background: var(--btn-bg);
    color: var(--fg);
  }

  .action {
    background: var(--accent);
    color: var(--accent-fg);
    border-color: var(--accent);
  }
</style>
