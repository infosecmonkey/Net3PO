<script module lang="ts">
  import type { Terminal as Term } from "@xterm/xterm";

  const terms = new Map<number, Term>();

  /** Clear the visible terminal and its scrollback. */
  export function clearScreen(key: number) {
    terms.get(key)?.clear();
    terms.get(key)?.write("\x1b[2J\x1b[H");
  }

  /** All text in the terminal, scrollback included. */
  export function allText(key: number): string {
    const t = terms.get(key);
    if (!t) return "";
    const buf = t.buffer.active;
    const lines: string[] = [];
    for (let i = 0; i < buf.length; i++) {
      lines.push(buf.getLine(i)?.translateToString(true) ?? "");
    }
    while (lines.length && lines[lines.length - 1] === "") lines.pop();
    return lines.join("\n");
  }

  export function focusTerm(key: number) {
    terms.get(key)?.focus();
  }
</script>

<script lang="ts">
  // One xterm.js terminal bound to a serial tab. Replays the tab's scrollback
  // on mount, so switching tools and back keeps the screen.
  import { onMount } from "svelte";
  import { Terminal } from "@xterm/xterm";
  import { FitAddon } from "@xterm/addon-fit";
  import "@xterm/xterm/css/xterm.css";
  import { attach, detach, input } from "./sessions.svelte";

  interface Props {
    tabKey: number;
  }
  let { tabKey }: Props = $props();

  let el = $state<HTMLDivElement | null>(null);

  function theme() {
    const css = getComputedStyle(document.documentElement);
    const v = (name: string, fallback: string) => css.getPropertyValue(name).trim() || fallback;
    return {
      background: v("--input-bg", "#1b1d21"),
      foreground: v("--fg", "#e6e8eb"),
      cursor: v("--accent", "#fb923c"),
      selectionBackground: v("--active-bg", "#3a2414"),
    };
  }

  onMount(() => {
    const key = tabKey;
    const term = new Terminal({
      fontFamily: getComputedStyle(document.documentElement).getPropertyValue("--mono") || "monospace",
      fontSize: 13,
      cursorBlink: true,
      scrollback: 10000,
      theme: theme(),
      allowProposedApi: false,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el!);
    terms.set(key, term);

    // Cmd/Ctrl+Shift+C copies when text is selected; otherwise keys go to the device.
    term.attachCustomKeyEventHandler((e) => {
      if (e.type === "keydown" && (e.metaKey || (e.ctrlKey && e.shiftKey)) && e.key.toLowerCase() === "c" && term.hasSelection()) {
        void navigator.clipboard.writeText(term.getSelection());
        return false;
      }
      return true;
    });

    const sink = (d: Uint8Array) => term.write(d);
    for (const chunk of attach(key, sink)) term.write(chunk);
    const sub = term.onData((d) => void input(key, d).catch(() => {}));

    // A serial line has no window size to report; just fit the view.
    let timer: ReturnType<typeof setTimeout> | undefined;
    const ro = new ResizeObserver(() => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        try {
          fit.fit();
        } catch {
          // Element not laid out yet.
        }
      }, 60);
    });
    ro.observe(el!);
    fit.fit();
    term.focus();

    return () => {
      clearTimeout(timer);
      ro.disconnect();
      sub.dispose();
      detach(key, sink);
      if (terms.get(key) === term) terms.delete(key);
      term.dispose();
    };
  });
</script>

<div class="term" bind:this={el}></div>

<style>
  .term {
    width: 100%;
    height: 100%;
    padding: 0.4rem;
    box-sizing: border-box;
    background: var(--input-bg);
  }
</style>
