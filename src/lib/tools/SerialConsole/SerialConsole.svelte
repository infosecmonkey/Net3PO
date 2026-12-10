<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { save } from "@tauri-apps/plugin-dialog";
  import { openUrl } from "@tauri-apps/plugin-opener";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import {
    BAUDS,
    DEFAULT_SETTINGS,
    MAX_BAUD,
    MIN_BAUD,
    PRESETS,
    clearBuffer,
    closeTab,
    disconnect,
    form,
    isOpen,
    loadSaved,
    open,
    rememberTab,
    savedFor,
    sendBreak,
    serial,
    setLines,
    startLog,
    stopLog,
    summary,
    validateSettings,
    type PortEntry,
    type SerialTab,
  } from "./sessions.svelte";
  import SerialTerm, { allText, clearScreen, focusTerm } from "./SerialTerm.svelte";

  const POLL_MS = 2000;

  let ports = $state<PortEntry[]>([]);
  let listed = $state(false);
  let listError = $state("");
  let error = $state("");
  let busy = $state(false);
  let copied = $state(false);
  let showOther = $state(false);

  // Baud dropdown: a listed rate or "custom".
  let baudChoice = $state(BAUDS.includes(form.settings.baud) ? String(form.settings.baud) : "custom");

  let usbPorts = $derived(ports.filter((p) => p.kind === "usb"));
  let otherPorts = $derived(ports.filter((p) => p.kind !== "usb"));
  let selected = $derived(ports.find((p) => p.path === form.selected) ?? null);
  let activeTab = $derived(serial.tabs.find((t) => t.key === serial.active) ?? null);
  let settingsError = $derived(validateSettings(form.settings));
  let isLinux = navigator.userAgent.includes("Linux");

  let refreshing = false;
  async function refresh() {
    if (refreshing) return;
    refreshing = true;
    try {
      ports = await invoke<PortEntry[]>("serial_list_ports");
      listError = "";
      if (form.selected && !ports.some((p) => p.path === form.selected)) form.selected = null;
      if (!form.selected) {
        const first = ports.find((p) => p.kind === "usb");
        if (first) pick(first);
      }
    } catch (e) {
      listError = String(e);
    } finally {
      listed = true;
      refreshing = false;
    }
  }

  onMount(() => {
    loadSaved().catch((e) => (error = String(e)));
    void refresh();
    const timer = setInterval(() => void refresh(), POLL_MS);
    return () => clearInterval(timer);
  });

  function pick(p: PortEntry) {
    form.selected = p.path;
    const s = savedFor(p.path);
    if (s) {
      form.settings = { ...DEFAULT_SETTINGS, ...s.settings };
      form.newline = s.newline ?? "cr";
      form.echo = !!s.echo;
    }
    baudChoice = BAUDS.includes(form.settings.baud) ? String(form.settings.baud) : "custom";
  }

  function onBaud(v: string) {
    baudChoice = v;
    if (v !== "custom") form.settings.baud = Number(v);
  }

  function applyPreset(i: string) {
    const p = PRESETS[Number(i)];
    if (!p) return;
    form.settings = { ...p.settings };
    baudChoice = String(p.settings.baud);
  }

  async function connect() {
    if (!selected || settingsError) return;
    busy = true;
    error = "";
    try {
      await open($state.snapshot(selected), $state.snapshot(form.settings), form.newline, form.echo);
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  async function act(f: () => Promise<void>) {
    error = "";
    try {
      await f();
    } catch (e) {
      error = String(e);
    }
  }

  async function toggleLog(t: SerialTab) {
    if (t.logPath) {
      await act(() => stopLog(t.key));
      return;
    }
    const stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-");
    const name = t.title.replace(/[^A-Za-z0-9._-]+/g, "_");
    const path = await save({
      defaultPath: `serial-${name}-${stamp}.log`,
      filters: [{ name: "Log", extensions: ["log", "txt"] }],
    });
    if (path) await act(() => startLog(t.key, path, form.logStamps));
  }

  function clear(t: SerialTab) {
    clearScreen(t.key);
    clearBuffer(t.key);
    focusTerm(t.key);
  }

  async function copyAll(t: SerialTab) {
    await act(async () => {
      await navigator.clipboard.writeText(allText(t.key));
      copied = true;
      setTimeout(() => (copied = false), 1200);
    });
  }

  function hex(n: number | null): string {
    return n === null ? "" : n.toString(16).toUpperCase().padStart(4, "0");
  }

  function portName(p: PortEntry): string {
    return p.product || p.chipset || (p.kind === "bluetooth" ? "Bluetooth" : p.kind === "pci" ? "Built-in / PCI" : "Serial port");
  }
</script>

<div class="panel">
  <aside>
    <div class="head">
      <h2>Ports</h2>
      <button class="small" onclick={() => void refresh()} title="Rescan now (also rescans every 2 s)">Refresh</button>
    </div>

    {#if listError}
      <div class="error mono">{listError}</div>
    {/if}

    {#snippet portRow(p: PortEntry)}
      <button class="port" class:sel={form.selected === p.path} onclick={() => pick(p)}>
        <span class="pline">
          <span class="ppath mono">{p.path}</span>
          {#if isOpen(p.path)}<span class="badge">open</span>{/if}
        </span>
        <span class="pname">{portName(p)}</span>
        {#if p.vid !== null}
          <span class="pmeta mono">
            {hex(p.vid)}:{hex(p.pid)}{#if p.chipset && p.chipset !== p.product} · {p.chipset}{/if}
          </span>
        {/if}
        {#if p.manufacturer || p.serialNumber}
          <span class="pmeta">
            {p.manufacturer ?? ""}{#if p.serialNumber}{p.manufacturer ? " · " : ""}S/N <span class="mono">{p.serialNumber}</span>{/if}
          </span>
        {/if}
        {#if p.aliases.length}
          <span class="pmeta mono" title="Same port, dial-in device node">also {p.aliases.join(", ")}</span>
        {/if}
      </button>
    {/snippet}

    <div class="ports">
      {#each usbPorts as p (p.path)}
        {@render portRow(p)}
      {/each}
      {#if usbPorts.length === 0 && listed}
        <p class="hint">No USB serial adapters found.</p>
      {/if}
      {#if otherPorts.length}
        <button class="link" onclick={() => (showOther = !showOther)}>
          {showOther ? "Hide" : "Show"} other ports ({otherPorts.length})
        </button>
        {#if showOther}
          {#each otherPorts as p (p.path)}
            {@render portRow(p)}
          {/each}
        {/if}
      {/if}
    </div>

    <div class="settings">
      <label>
        Preset
        <select value="" onchange={(e) => applyPreset(e.currentTarget.value)}>
          <option value="" disabled>Choose a preset</option>
          {#each PRESETS as p, i (p.label)}
            <option value={String(i)}>{p.label}</option>
          {/each}
        </select>
      </label>
      <div class="grid">
        <label>
          Baud
          <select value={baudChoice} onchange={(e) => onBaud(e.currentTarget.value)}>
            {#each BAUDS as b (b)}
              <option value={String(b)}>{b}</option>
            {/each}
            <option value="custom">Custom</option>
          </select>
        </label>
        {#if baudChoice === "custom"}
          <label>
            Custom baud
            <input class="mono" type="number" min={MIN_BAUD} max={MAX_BAUD} bind:value={form.settings.baud} use:selectOnFocus />
          </label>
        {/if}
        <label>
          Data bits
          <select bind:value={form.settings.dataBits}>
            {#each [8, 7, 6, 5] as n (n)}<option value={n}>{n}</option>{/each}
          </select>
        </label>
        <label>
          Parity
          <select bind:value={form.settings.parity}>
            <option value="none">None</option>
            <option value="even">Even</option>
            <option value="odd">Odd</option>
          </select>
        </label>
        <label>
          Stop bits
          <select bind:value={form.settings.stopBits}>
            <option value={1}>1</option>
            <option value={2}>2</option>
          </select>
        </label>
        <label>
          Flow control
          <select bind:value={form.settings.flow}>
            <option value="none">None</option>
            <option value="hardware">RTS/CTS</option>
            <option value="software">XON/XOFF</option>
          </select>
        </label>
        <label>
          Enter sends
          <select bind:value={form.newline}>
            <option value="cr">CR</option>
            <option value="lf">LF</option>
            <option value="crlf">CR LF</option>
          </select>
        </label>
      </div>
      <label class="check"><input type="checkbox" bind:checked={form.echo} /> Local echo</label>
      {#if settingsError}<p class="hint warn">{settingsError}</p>{/if}
      <button class="primary" onclick={connect} disabled={!selected || !!settingsError || busy || (selected && isOpen(selected.path))}>
        {busy ? "Opening..." : `Connect ${summary(form.settings)}`}
      </button>
      {#if selected && isOpen(selected.path)}<p class="hint">Already open in a tab.</p>{/if}
    </div>
  </aside>

  <section class="main">
    {#if error}
      <div class="error mono">{error}</div>
    {/if}

    {#if serial.tabs.length > 0}
      <div class="tabs">
        {#each serial.tabs as t (t.key)}
          <div class="tab" class:active={serial.active === t.key}>
            <button class="tab-main" onclick={() => (serial.active = t.key)} title={`${t.path} ${t.summary}`}>
              <span class="dot" class:closed={t.status === "closed"}></span>
              {t.title}
            </button>
            <button class="tab-x" title="Close" onclick={() => closeTab(t.key)}>x</button>
          </div>
        {/each}
      </div>
      {#if activeTab}
        {@const t = activeTab}
        <div class="toolbar">
          <span class="mono info">{t.path} · {t.summary}</span>
          {#if t.status === "open"}
            <label class="check inline">
              <input type="checkbox" bind:checked={t.echo} onchange={() => void rememberTab(t)} /> Echo
            </label>
            <select class="compact" bind:value={t.newline} onchange={() => void rememberTab(t)} title="What Enter sends">
              <option value="cr">CR</option>
              <option value="lf">LF</option>
              <option value="crlf">CR LF</option>
            </select>
            <button class="small" onclick={() => act(() => sendBreak(t.key))} title="Hold a break for 300 ms (ROMMON, boot interrupt)">Break</button>
            <button class="small" class:on={t.dtr} onclick={() => act(() => setLines(t.key, !t.dtr))} title="Data Terminal Ready">DTR</button>
            <button class="small" class:on={t.rts} disabled={t.rtsLocked} onclick={() => act(() => setLines(t.key, undefined, !t.rts))}
              title={t.rtsLocked ? "Driven by RTS/CTS flow control" : "Request To Send"}>RTS</button>
            <span class="sep"></span>
            <button class="small" class:on={!!t.logPath} onclick={() => toggleLog(t)} title={t.logPath ?? "Append received data to a file"}>
              {t.logPath ? "Stop log" : "Log to file"}
            </button>
            {#if !t.logPath}
              <label class="check inline" title="Prefix each logged line with the local time">
                <input type="checkbox" bind:checked={form.logStamps} /> Timestamps
              </label>
            {/if}
          {/if}
          <button class="small" onclick={() => clear(t)}>Clear</button>
          <button class="small" onclick={() => copyAll(t)}>{copied ? "Copied" : "Copy all"}</button>
          {#if t.status === "open"}
            <button class="small" onclick={() => act(() => disconnect(t.key))}>Disconnect</button>
          {/if}
        </div>
        {#if t.logPath}<p class="hint logline mono">Logging to {t.logPath}</p>{/if}
        {#if t.logError}<p class="hint logline warn">{t.logError}</p>{/if}
        {#if t.status === "closed"}<p class="hint logline warn">{t.reason}</p>{/if}
      {/if}
      <div class="term-area">
        {#key serial.active}
          {#if serial.active !== null}
            <SerialTerm tabKey={serial.active} />
          {/if}
        {/key}
      </div>
    {:else}
      <div class="empty">
        <h1>Serial Console</h1>
        <p class="sub">
          Console access over a USB serial adapter or built-in port. Pick a port, check the line
          settings (9600 8N1 for most network gear), and connect. Sessions open in tabs and keep
          running while you use other tools.
        </p>
        {#if listed && usbPorts.length === 0}
          <div class="helpbox">
            <h3>No USB serial adapter found</h3>
            <p>Plug in the adapter; the list rescans every 2 seconds. If it still does not show up, the driver is usually missing.</p>
            <ul>
              <li><b>macOS:</b> FTDI and CDC-ACM (many vendor USB console ports) work with built-in drivers. Recent macOS also drives many CH34x and CP210x adapters. Prolific and older CH340 or CP210x adapters may need the vendor driver.</li>
              <li><b>Windows:</b> Windows Update usually installs FTDI, Prolific, CP210x and CH340 drivers. CDC-ACM uses the built-in usbser driver. Look under Device Manager, Ports (COM &amp; LPT).</li>
              <li><b>Linux:</b> the kernel includes ftdi_sio, pl2303, cp210x, ch341 and cdc_acm. Run <code>dmesg | tail</code> after plugging in. On Ubuntu, brltty can grab CH340 adapters; remove it if the port appears and then vanishes.</li>
            </ul>
            <p class="links">
              Vendor drivers:
              <button class="link" onclick={() => void openUrl("https://ftdichip.com/drivers/vcp-drivers/")}>FTDI</button>
              <button class="link" onclick={() => void openUrl("https://www.prolific.com.tw/")}>Prolific</button>
              <button class="link" onclick={() => void openUrl("https://www.silabs.com/developer-tools/usb-to-uart-bridge-vcp-drivers")}>Silicon Labs CP210x</button>
              <button class="link" onclick={() => void openUrl("https://www.wch-ic.com/products/CH340.html")}>WCH CH340</button>
            </p>
            {#if isLinux}
              <p>
                Permission denied when connecting? Serial devices belong to the <code>dialout</code> group
                (<code>uucp</code> on Arch): <code>sudo usermod -aG dialout $USER</code>, then log out and back in.
              </p>
            {/if}
          </div>
        {/if}
      </div>
    {/if}
  </section>
</div>

<style>
  .panel {
    display: grid;
    grid-template-columns: 19rem 1fr;
    height: 100vh;
    box-sizing: border-box;
  }

  aside {
    border-right: 1px solid var(--border);
    padding: 1rem 0.75rem;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 0.6rem;
  }

  .head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .head h2 {
    margin: 0;
    font-size: 0.95rem;
  }

  .ports {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
  }

  .port {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 0.1rem;
    text-align: left;
    background: none;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.4rem 0.55rem;
    color: var(--fg);
    cursor: pointer;
    min-width: 0;
  }

  .port:hover {
    background: var(--hover);
  }

  .port.sel {
    border-color: var(--accent);
    background: var(--active-bg);
  }

  .pline {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    max-width: 100%;
  }

  .ppath {
    font-size: 0.8rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .pname {
    font-size: 0.78rem;
  }

  .pmeta {
    font-size: 0.7rem;
    color: var(--muted);
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .badge {
    font-size: 0.65rem;
    padding: 0 0.35rem;
    border-radius: 4px;
    background: #16a34a;
    color: #fff;
  }

  .settings {
    display: flex;
    flex-direction: column;
    gap: 0.45rem;
    border-top: 1px solid var(--border);
    padding-top: 0.6rem;
  }

  .grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 0.45rem;
  }

  label {
    display: flex;
    flex-direction: column;
    gap: 0.2rem;
    font-size: 0.74rem;
    color: var(--muted);
  }

  input,
  select {
    box-sizing: border-box;
    width: 100%;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.82rem;
    padding: 0.35rem 0.5rem;
    font-family: inherit;
  }

  input:focus,
  select:focus {
    outline: none;
    border-color: var(--accent);
  }

  .mono,
  input.mono {
    font-family: var(--mono);
  }

  label.check {
    flex-direction: row;
    align-items: center;
    gap: 0.35rem;
    color: var(--fg);
    font-size: 0.8rem;
  }

  label.check input {
    width: auto;
  }

  label.inline {
    font-size: 0.76rem;
    white-space: nowrap;
  }

  select.compact {
    width: auto;
    padding: 0.2rem 0.35rem;
    font-size: 0.76rem;
  }

  button.small {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.76rem;
    padding: 0.28rem 0.6rem;
    cursor: pointer;
    white-space: nowrap;
  }

  button.small:hover:not(:disabled) {
    background: var(--hover);
  }

  button.small.on {
    border-color: var(--accent);
    color: var(--accent);
  }

  button:disabled {
    opacity: 0.5;
    cursor: default;
  }

  button.primary {
    border: none;
    border-radius: 6px;
    font-weight: 600;
    font-size: 0.82rem;
    padding: 0.45rem 0.9rem;
    cursor: pointer;
    background: var(--accent);
    color: var(--accent-fg);
  }

  .link {
    background: none;
    border: none;
    color: var(--accent);
    cursor: pointer;
    font-size: 0.76rem;
    text-decoration: underline;
    padding: 0 0.2rem;
    align-self: flex-start;
  }

  .main {
    display: flex;
    flex-direction: column;
    min-width: 0;
    min-height: 0;
  }

  .tabs {
    display: flex;
    gap: 0.2rem;
    padding: 0.4rem 0.5rem 0;
    border-bottom: 1px solid var(--border);
    overflow-x: auto;
  }

  .tab {
    display: flex;
    align-items: center;
    border: 1px solid var(--border);
    border-bottom: none;
    border-radius: 6px 6px 0 0;
    background: var(--sidebar-bg);
  }

  .tab.active {
    background: var(--input-bg);
    border-color: var(--accent);
  }

  .tab-main {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    background: none;
    border: none;
    color: var(--fg);
    font-size: 0.78rem;
    padding: 0.35rem 0.5rem 0.35rem 0.7rem;
    cursor: pointer;
    white-space: nowrap;
  }

  .tab-x {
    background: none;
    border: none;
    color: var(--muted);
    cursor: pointer;
    font-size: 0.72rem;
    padding: 0 0.5rem;
  }

  .tab-x:hover {
    color: var(--fg);
  }

  .dot {
    width: 0.5rem;
    height: 0.5rem;
    border-radius: 50%;
    background: #16a34a;
  }

  .dot.closed {
    background: var(--muted);
  }

  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.35rem;
    padding: 0.4rem 0.6rem;
    border-bottom: 1px solid var(--border);
  }

  .toolbar .info {
    font-size: 0.74rem;
    color: var(--muted);
    margin-right: 0.4rem;
  }

  .sep {
    width: 1px;
    height: 1.1rem;
    background: var(--border);
    margin: 0 0.2rem;
  }

  .logline {
    padding: 0 0.7rem;
  }

  .term-area {
    flex: 1 1 auto;
    min-height: 0;
  }

  .empty {
    padding: 1.5rem 2rem;
    max-width: 680px;
  }

  .empty h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }

  .sub {
    color: var(--muted);
    font-size: 0.85rem;
  }

  .helpbox {
    margin-top: 1rem;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.8rem 1rem;
    font-size: 0.82rem;
    background: var(--sidebar-bg);
  }

  .helpbox h3 {
    margin: 0 0 0.4rem;
    font-size: 0.9rem;
  }

  .helpbox ul {
    padding-left: 1.1rem;
    margin: 0.4rem 0;
  }

  .helpbox li {
    margin: 0.3rem 0;
  }

  .helpbox code {
    font-family: var(--mono);
    font-size: 0.78rem;
  }

  .links {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.3rem;
  }

  .hint {
    font-size: 0.76rem;
    color: var(--muted);
    margin: 0.2rem 0;
  }

  .warn {
    color: var(--error-fg);
  }

  .error {
    margin: 0.6rem 0.8rem;
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.5rem 0.7rem;
    font-size: 0.8rem;
    white-space: pre-wrap;
  }

  aside .error {
    margin: 0;
  }
</style>
