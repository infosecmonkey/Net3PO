<script lang="ts">
  // Right-click on selected text anywhere in the app: Copy, plus "Send to" the
  // tools that take what was selected. With nothing selected, or with Shift
  // held, the normal menu shows. Password fields are never read.
  import { onMount, tick } from "svelte";
  import { nav } from "$lib/nav.svelte";
  import { classify, KIND_LABEL, type Value } from "./classify";
  import { sendTo, targetsFor, type Target } from "./sendto.svelte";

  type Item = { target: Target; value: Value };

  let open = $state(false);
  let x = $state(0);
  let y = $state(0);
  let selected = $state("");
  let primary = $state<Value | null>(null);
  let items = $state<Item[]>([]);
  let editable = $state<HTMLInputElement | HTMLTextAreaElement | null>(null);
  let menuEl = $state<HTMLDivElement | null>(null);
  let copied = $state(false);

  /** Selected text and the field it is in, if any. */
  function readSelection(target: EventTarget | null): { text: string; field: HTMLInputElement | HTMLTextAreaElement | null } {
    const el = target instanceof Element ? target.closest("input, textarea") : null;
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      if (el instanceof HTMLInputElement && el.type === "password") return { text: "", field: null };
      const a = el.selectionStart ?? 0;
      const b = el.selectionEnd ?? 0;
      return { text: el.value.slice(Math.min(a, b), Math.max(a, b)), field: el.readOnly || el.disabled ? null : el };
    }
    return { text: window.getSelection()?.toString() ?? "", field: null };
  }

  function short(s: string, n = 48): string {
    const one = s.replace(/\s+/g, " ").trim();
    return one.length > n ? `${one.slice(0, n - 1)}…` : one;
  }

  function valueLabel(v: Value): string {
    return v.port ? (v.kind === "ipv6" ? `[${v.value}]:${v.port}` : `${v.value}:${v.port}`) : v.value;
  }

  async function onContextMenu(e: MouseEvent) {
    // A tool with its own menu (the Obfuscator) handles the event first.
    if (e.defaultPrevented || e.shiftKey) return;
    if (e.target instanceof Element && e.target.closest("[data-no-send-to]")) return;
    const { text, field } = readSelection(e.target);
    if (!text.trim()) return;
    e.preventDefault();
    const values = classify(text);
    selected = text;
    primary = values[0] ?? null;
    items = targetsFor(values, nav.selected);
    editable = field;
    copied = false;
    x = e.clientX;
    y = e.clientY;
    open = true;
    await tick();
    place();
    menuEl?.querySelector<HTMLButtonElement>("button")?.focus();
  }

  /** Keep the menu inside the window. */
  function place() {
    if (!menuEl) return;
    const r = menuEl.getBoundingClientRect();
    x = Math.max(4, Math.min(x, window.innerWidth - r.width - 4));
    y = Math.max(4, Math.min(y, window.innerHeight - r.height - 4));
  }

  function close() {
    open = false;
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(selected);
      copied = true;
      setTimeout(close, 400);
    } catch {
      close();
    }
  }

  async function cut() {
    const f = editable;
    if (!f) return;
    try {
      await navigator.clipboard.writeText(selected);
    } catch {
      close();
      return;
    }
    f.focus();
    // execCommand keeps the field's undo history and fires input events, so
    // bound Svelte state updates; fall back to setRangeText.
    if (!document.execCommand("delete")) {
      f.setRangeText("", f.selectionStart ?? 0, f.selectionEnd ?? 0, "start");
      f.dispatchEvent(new Event("input", { bubbles: true }));
    }
    close();
  }

  /** Replace the selection with the clipboard. The webview may ask first. */
  async function paste() {
    const f = editable;
    close();
    if (!f) return;
    let t = "";
    try {
      t = await navigator.clipboard.readText();
    } catch {
      f.focus();
      return;
    }
    f.focus();
    if (!document.execCommand("insertText", false, t)) {
      f.setRangeText(t, f.selectionStart ?? 0, f.selectionEnd ?? 0, "end");
      f.dispatchEvent(new Event("input", { bubbles: true }));
    }
  }

  function send(item: Item) {
    close();
    sendTo(item.target.tool, item.value);
  }

  function onMenuKey(e: KeyboardEvent) {
    if (!menuEl) return;
    const buttons = [...menuEl.querySelectorAll<HTMLButtonElement>("button")];
    const i = buttons.indexOf(document.activeElement as HTMLButtonElement);
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      close();
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const n = buttons.length;
      buttons[(i + (e.key === "ArrowDown" ? 1 : n - 1) + n) % n]?.focus();
    } else if (e.key === "Tab") {
      close();
    }
  }

  function onPointerDown(e: PointerEvent) {
    if (open && menuEl && !menuEl.contains(e.target as Node)) close();
  }

  onMount(() => {
    const onScroll = (e: Event) => {
      if (open && !(menuEl && menuEl.contains(e.target as Node))) close();
    };
    window.addEventListener("scroll", onScroll, true);
    return () => window.removeEventListener("scroll", onScroll, true);
  });

  // Close when the tool changes underneath.
  $effect(() => {
    void nav.selected;
    open = false;
  });
</script>

<svelte:window oncontextmenu={onContextMenu} onpointerdown={onPointerDown} onresize={close} onblur={close} />

{#if open}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div class="menu" role="menu" tabindex="-1" bind:this={menuEl} style="left: {x}px; top: {y}px" onkeydown={onMenuKey}>
    <div class="head" title={short(selected, 400)}>
      {#if primary && primary.kind !== "text"}
        <span class="kind">{KIND_LABEL[primary.kind]}</span> <span class="mono">{short(valueLabel(primary), 40)}</span>
      {:else}
        <span class="kind">Text</span> <span class="muted">{selected.length.toLocaleString()} characters</span>
      {/if}
    </div>
    {#if editable}<button role="menuitem" onclick={cut}>Cut</button>{/if}
    <button role="menuitem" onclick={copy}>{copied ? "Copied" : "Copy"}</button>
    {#if editable}<button role="menuitem" onclick={paste}>Paste</button>{/if}
    {#if items.length}
      <div class="sep"></div>
      <div class="label">Send to</div>
      {#each items as item (item.target.tool)}
        <button role="menuitem" onclick={() => send(item)}>
          <span>{item.target.label}</span>
          {#if primary && item.value.kind !== primary.kind && item.value.kind !== "text"}
            <span class="val mono">{short(valueLabel(item.value), 28)}</span>
          {/if}
        </button>
      {/each}
    {/if}
    <div class="sep"></div>
    <div class="hint">Shift+right-click for the system menu</div>
  </div>
{/if}

<style>
  .menu {
    position: fixed;
    z-index: 150;
    min-width: 13rem;
    max-width: 22rem;
    max-height: calc(100vh - 8px);
    overflow-y: auto;
    background: var(--bg);
    color: var(--fg);
    border: 1px solid var(--border);
    border-radius: 8px;
    box-shadow: 0 8px 24px rgb(0 0 0 / 0.25);
    padding: 0.3rem;
    font-size: 0.82rem;
  }

  .head {
    padding: 0.3rem 0.55rem 0.4rem;
    border-bottom: 1px solid var(--border);
    margin-bottom: 0.25rem;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .kind {
    font-weight: 600;
  }

  .mono {
    font-family: var(--mono);
    font-size: 0.78rem;
  }

  .muted,
  .val {
    color: var(--muted);
  }

  .label,
  .hint {
    color: var(--muted);
    font-size: 0.72rem;
    padding: 0.2rem 0.55rem;
  }

  .label {
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }

  button {
    display: flex;
    justify-content: space-between;
    gap: 1rem;
    width: 100%;
    text-align: left;
    background: none;
    border: none;
    color: inherit;
    padding: 0.32rem 0.55rem;
    border-radius: 5px;
    font-size: inherit;
    cursor: pointer;
  }

  button:hover,
  button:focus-visible {
    background: var(--hover);
    outline: none;
  }

  .val {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .sep {
    height: 1px;
    background: var(--border);
    margin: 0.25rem 0;
  }
</style>
