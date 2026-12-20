<script lang="ts">
  import { receive } from "$lib/sendto/sendto.svelte";
  // Obfuscator: replace addresses, names, accounts, secrets, MACs and serial
  // numbers in pasted text before it goes to an AI assistant, a ticket or an
  // email, then map the reply back. Offline; the mapping and the manual
  // selections stay in memory (see session.svelte.ts for what is saved).
  import { invoke } from "@tauri-apps/api/core";
  import { ask } from "@tauri-apps/plugin-dialog";
  import { onDestroy, onMount } from "svelte";
  import { loadCollection, saveCollection } from "$lib/store";
  import { KIND_LABEL, parseExclusions, parseRules, type RedactKind, type RedactOptions } from "$lib/report/redact";
  import { clearAll, resetSession, session, type Obfuscated, type Restored } from "./session.svelte";

  interface Settings {
    ips: boolean;
    hostnames: boolean;
    emails: boolean;
    usernames: boolean;
    secrets: boolean;
    macs: boolean;
    serials: boolean;
    certificates: boolean;
    pii: boolean;
    fakeAddresses: boolean;
    rulesText: string;
    exclusionsText: string;
  }

  const DEFAULTS: Settings = {
    ips: true,
    hostnames: true,
    emails: true,
    usernames: true,
    secrets: true,
    macs: true,
    serials: true,
    certificates: true,
    pii: true,
    fakeAddresses: true,
    rulesText: "",
    exclusionsText: "",
  };

  const CATEGORIES: { key: keyof Settings; label: string; covers: string }[] = [
    { key: "ips", label: "IP addresses", covers: "IPv4 and IPv6, with prefix, port, zone or brackets" },
    { key: "hostnames", label: "Hostnames and domains", covers: "FQDNs, hostname, host-name and sysname lines, host= and devname= fields" },
    { key: "emails", label: "Email addresses", covers: "user@domain" },
    { key: "usernames", label: "Usernames", covers: "user= fields, DOMAIN\\user, admin and local accounts in configs" },
    {
      key: "secrets",
      label: "Passwords, keys and tokens",
      covers: "FortiOS ENC values, Cisco secrets and keys, PAN-OS and Junos secrets, hashes, DB_PASSWORD= and other secret fields, credentials in URLs and command lines, cloud and SaaS tokens, bearer tokens, private keys",
    },
    { key: "macs", label: "MAC addresses", covers: "colon, dash and Cisco dot notation" },
    { key: "serials", label: "Serial numbers", covers: "Fortinet serials and serial= fields" },
    { key: "certificates", label: "Certificates", covers: "PEM certificate blocks" },
    { key: "pii", label: "PII (cards, SSNs, phones)", covers: "Luhn-valid card numbers, US SSNs, phone numbers" },
  ];

  /** Types a manual selection can be replaced as. */
  const MANUAL_KINDS: { kind: RedactKind; label: string }[] = [
    { kind: "secret", label: "Password or secret" },
    { kind: "host", label: "Hostname" },
    { kind: "user", label: "Username" },
    { kind: "ip", label: "IP address" },
    { kind: "custom", label: "Other" },
  ];

  /** Rule and exclusion length limit on the Rust side. */
  const MAX_SELECTION = 500;
  /** Re-run this long after the last edit. */
  const LIVE_DELAY = 350;

  let settings = $state<Settings>({ ...DEFAULTS });
  let loaded = $state(false);
  let tab = $state<"obfuscate" | "restore">("obfuscate");
  let busy = $state(false);
  let error = $state("");
  let copied = $state("");
  let filter = $state("");
  let showSecrets = $state(false);
  let restoreSecrets = $state(false);

  let selection = $state("");
  let manualKind = $state<RedactKind>("secret");
  let selNote = $state("");
  let menu = $state<{ x: number; y: number } | null>(null);
  let inputEl = $state<HTMLTextAreaElement | null>(null);
  let outEl = $state<HTMLPreElement | null>(null);

  let runSeq = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;

  onMount(async () => {
    try {
      const { items } = await loadCollection<Settings>("obfuscator_settings");
      settings = { ...DEFAULTS, ...(items[0] ?? {}) };
    } catch {
      settings = { ...DEFAULTS };
    }
    loaded = true;
  });

  onDestroy(() => clearTimeout(timer));

  $effect(() => {
    const snapshot = $state.snapshot(settings);
    if (loaded) saveCollection("obfuscator_settings", [snapshot]).catch(() => {});
  });

  // Live output: re-run whenever the text, a category, a rule or a manual
  // selection changes, so the output always matches the current input.
  $effect(() => {
    const text = session.input;
    JSON.stringify(settings);
    JSON.stringify(session.manual);
    JSON.stringify(session.keep);
    if (!loaded) return;
    clearTimeout(timer);
    if (!text.trim()) {
      runSeq++;
      session.result = null;
      error = "";
      return;
    }
    timer = setTimeout(() => void obfuscate(), LIVE_DELAY);
  });

  function options(): RedactOptions {
    const s = settings;
    const manual = session.manual.map((m) => ({ find: m.text, replace: "", regex: false, kind: m.kind, exact: true }));
    return {
      ips: s.ips,
      hostnames: s.hostnames,
      emails: s.emails,
      usernames: s.usernames,
      secrets: s.secrets,
      macs: s.macs,
      serials: s.serials,
      certificates: s.certificates,
      pii: s.pii,
      fakeAddresses: s.fakeAddresses,
      // Manual selections first, so they win over the saved rules.
      rules: [...manual, ...parseRules(s.rulesText)],
      exclusions: [...parseExclusions(s.exclusionsText), ...session.keep],
    };
  }

  async function obfuscate() {
    clearTimeout(timer);
    if (!session.input.trim()) return;
    const seq = ++runSeq;
    busy = true;
    try {
      const r = await invoke<Obfuscated>("obfuscate_text", {
        text: session.input,
        opts: options(),
        key: session.key,
        mapping: $state.snapshot(session.mapping),
      });
      // A newer run started while this one was working; its result wins.
      if (seq !== runSeq) return;
      session.key = r.key;
      session.mapping = r.mapping;
      session.result = r;
      error = "";
    } catch (e) {
      if (seq === runSeq) error = String(e);
    } finally {
      if (seq === runSeq) busy = false;
    }
  }

  async function restore() {
    if (!session.reply.trim()) return;
    error = "";
    try {
      session.restored = await invoke<Restored>("obfuscate_restore", {
        text: session.reply,
        mapping: $state.snapshot(session.mapping),
        secrets: restoreSecrets,
      });
    } catch (e) {
      error = String(e);
    }
  }

  async function newSession() {
    if (session.mapping.length > 0 || session.manual.length > 0 || session.keep.length > 0) {
      const ok = await ask(
        "Start a new session? The current mapping and your selections are discarded, so earlier output can no longer be restored.",
        { title: "New session", kind: "warning" },
      );
      if (!ok) return;
    }
    resetSession();
  }

  /** Clear the text, the output, the reply and the whole mapping. Category and rule settings stay. */
  async function clearEverything() {
    if (session.mapping.length > 0) {
      const ok = await ask(
        "Clear the text, the output, the reply and the mapping? Earlier output can no longer be restored.",
        { title: "Clear all", kind: "warning" },
      );
      if (!ok) return;
    }
    clearTimeout(timer);
    runSeq++;
    busy = false;
    clearAll();
    error = "";
    filter = "";
    selection = "";
    selNote = "";
    showSecrets = false;
    restoreSecrets = false;
    menu = null;
  }

  // ------------------------------------------------------------ selection

  /** Selected text in the input or the output, or "". */
  function readSelection(): string {
    const el = inputEl;
    if (el && document.activeElement === el && el.selectionStart !== el.selectionEnd) {
      return el.value.slice(el.selectionStart, el.selectionEnd);
    }
    const sel = window.getSelection();
    if (sel && !sel.isCollapsed && outEl && sel.anchorNode && outEl.contains(sel.anchorNode)) {
      return sel.toString();
    }
    return "";
  }

  function updateSelection() {
    selection = readSelection().trim();
  }

  /** Why `value` cannot become a manual rule, or "" when it can. */
  function selectionProblem(value: string): string {
    if (!value) return "Select some text first.";
    if (value.length > MAX_SELECTION) return `Select at most ${MAX_SELECTION} characters.`;
    if (/\[[A-Z]+-\d+\]|\[(?:PRIVATE KEY|CERTIFICATE) REMOVED\]/.test(value)) return "That text is already replaced.";
    if (session.mapping.some((m) => m.token === value && m.original !== value)) return "That text is already replaced.";
    return "";
  }

  function addManual(kind: RedactKind, value = selection) {
    menu = null;
    const problem = selectionProblem(value);
    selNote = problem;
    if (problem) return;
    session.keep = session.keep.filter((k) => k !== value);
    const others = session.manual.filter((m) => m.text !== value);
    session.manual = [...others, { text: value, kind }];
    manualKind = kind;
  }

  function addKeep(value = selection) {
    menu = null;
    const problem = selectionProblem(value);
    selNote = problem;
    if (problem) return;
    session.manual = session.manual.filter((m) => m.text !== value);
    if (!session.keep.includes(value)) session.keep = [...session.keep, value];
  }

  function onContextMenu(e: MouseEvent) {
    updateSelection();
    if (!selection) return;
    e.preventDefault();
    menu = { x: e.clientX, y: e.clientY };
  }

  function onInputKey(e: KeyboardEvent) {
    const mod = e.metaKey || e.ctrlKey;
    if (mod && e.key === "Enter") {
      e.preventDefault();
      void obfuscate();
    } else if (mod && e.shiftKey && e.key.toLowerCase() === "o") {
      e.preventDefault();
      updateSelection();
      addManual(manualKind);
    }
  }

  function closeMenu(e: MouseEvent | KeyboardEvent) {
    if (!menu) return;
    if (e instanceof KeyboardEvent && e.key !== "Escape") return;
    if (e instanceof MouseEvent && (e.target as HTMLElement | null)?.closest(".ctx")) return;
    menu = null;
  }

  async function copy(key: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      copied = key;
      setTimeout(() => (copied = ""), 1200);
    } catch {
      copied = "";
    }
  }

  function onReplyKey(e: KeyboardEvent) {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      void restore();
    }
  }

  const mask = (v: string) => (v.length <= 2 ? "••" : `${v[0]}${"•".repeat(Math.min(v.length - 2, 10))}${v[v.length - 1]}`);
  const kindLabel = (k: RedactKind) => MANUAL_KINDS.find((m) => m.kind === k)?.label ?? KIND_LABEL[k];

  const result = $derived(session.result);
  const restored = $derived(session.restored);
  const thisRun = $derived((result?.mapping ?? []).filter((m) => m.count > 0));
  const shown = $derived.by(() => {
    const q = filter.trim().toLowerCase();
    if (!q) return thisRun;
    return thisRun.filter(
      (m) =>
        m.token.toLowerCase().includes(q) ||
        KIND_LABEL[m.kind].toLowerCase().includes(q) ||
        (m.kind !== "secret" && m.original.toLowerCase().includes(q)),
    );
  });
  const byKind = $derived.by(() => {
    const counts = new Map<RedactKind, number>();
    for (const m of thisRun) counts.set(m.kind, (counts.get(m.kind) ?? 0) + 1);
    return [...counts].map(([k, n]) => `${n} ${KIND_LABEL[k]}`).join(", ");
  });
  const selShort = $derived(selection.length > 40 ? `${selection.slice(0, 40)}...` : selection);

  // Send To: add the text after what is already here, so earlier work and
  // manual selections stay where they are.
  receive("obfuscator", (v) => {
    tab = "obfuscate";
    const cur = session.input;
    session.input = cur ? `${cur}${cur.endsWith("\n") ? "" : "\n"}${v.value}` : v.value;
  });
</script>

<svelte:window onmousedown={closeMenu} onkeydown={closeMenu} />

<div class="panel">
  <header>
    <h1>Obfuscator</h1>
    <p class="sub">
      Replace IPs, hostnames, accounts, secrets, MACs, serial numbers and personal data before you paste text into an AI
      assistant, a ticket or an email. Restore puts the real values back into the reply. Offline.
    </p>
  </header>

  <div class="tabs">
    <button class:active={tab === "obfuscate"} onclick={() => (tab = "obfuscate")}>Obfuscate</button>
    <button class:active={tab === "restore"} onclick={() => (tab = "restore")}>Restore</button>
    <span class="spacer"></span>
    <span class="muted" title="Kept in memory until you quit the app or start a new session. With Keep results between sessions on, saved without secret values.">
      Session: {session.mapping.length} value{session.mapping.length === 1 ? "" : "s"} mapped
    </span>
    <button class="mini" onclick={newSession}>New session</button>
    <button class="mini" onclick={clearEverything} title="Clear the text, the output, the reply and the mapping">Clear all</button>
  </div>

  {#if tab === "obfuscate"}
    <div class="opts">
      {#each CATEGORIES as c (c.key)}
        <label class="check" title={c.covers}><input type="checkbox" bind:checked={settings[c.key] as boolean} /> {c.label}</label>
      {/each}
    </div>
    <div class="row">
      <label class="field">
        Addresses
        <select bind:value={settings.fakeAddresses}>
          <option value={true}>Fake addresses that keep subnets and vendors</option>
          <option value={false}>Numbered tokens ([IP-1], [MAC-1])</option>
        </select>
      </label>
    </div>
    <details class="rules">
      <summary>Rules and exclusions</summary>
      <div class="cols">
        <label>
          <span>Rules, one per line: <code>find</code>, <code>find =&gt; replacement</code> or <code>re:regex =&gt; replacement</code></span>
          <textarea class="mono" rows="4" bind:value={settings.rulesText} spellcheck="false" placeholder="customer or site names"></textarea>
        </label>
        <label>
          <span>Keep (never replace): a domain, an IPv4 address or a CIDR range</span>
          <textarea class="mono" rows="4" bind:value={settings.exclusionsText} spellcheck="false" placeholder="vendor domains, public resolvers"></textarea>
        </label>
      </div>
    </details>

    <textarea
      class="mono"
      rows="10"
      bind:this={inputEl}
      bind:value={session.input}
      spellcheck="false"
      placeholder="paste a config, log or command output"
      onkeydown={onInputKey}
      onselect={updateSelection}
      onmouseup={updateSelection}
      onkeyup={updateSelection}
      oncontextmenu={onContextMenu}
    ></textarea>
    <div class="row">
      <button class="primary" onclick={obfuscate} disabled={!session.input.trim()}>{busy ? "Working..." : "Obfuscate"}</button>
      <span class="muted small">Output updates as you type. Ctrl or Cmd + Enter to run now.</span>
    </div>

    <div class="manual">
      <div class="row tight">
        <span class="muted">Selection:</span>
        {#if selection}<code class="sel" title={selection}>{selShort}</code>{:else}<span class="muted small">highlight text in the input or the output</span>{/if}
        <select bind:value={manualKind} aria-label="Replace selection as">
          {#each MANUAL_KINDS as k (k.kind)}<option value={k.kind}>{k.label}</option>{/each}
        </select>
        <button class="mini" onclick={() => addManual(manualKind)} disabled={!selection}>Obfuscate selection</button>
        <button class="mini" onclick={() => addKeep()} disabled={!selection}>Never obfuscate</button>
        <span class="muted small">Ctrl or Cmd + Shift + O, or right-click</span>
      </div>
      {#if selNote}<div class="warn">{selNote}</div>{/if}
      {#if session.manual.length || session.keep.length}
        <ul class="chips">
          {#each session.manual as m (m.text)}
            <li>
              <mark class={m.kind}>{kindLabel(m.kind)}</mark>
              <code>{m.kind === "secret" && !showSecrets ? mask(m.text) : m.text}</code>
              <button class="x" title="Remove" aria-label="Remove {kindLabel(m.kind)} rule" onclick={() => (session.manual = session.manual.filter((x) => x.text !== m.text))}>×</button>
            </li>
          {/each}
          {#each session.keep as k (k)}
            <li>
              <span class="keep">Never</span>
              <code>{k}</code>
              <button class="x" title="Remove" aria-label="Remove never-obfuscate entry" onclick={() => (session.keep = session.keep.filter((x) => x !== k))}>×</button>
            </li>
          {/each}
        </ul>
      {/if}
      <p class="muted small">
        Every exact occurrence of a selected value is replaced with the same token. Selections are kept in memory for this
        session only and never saved to disk. Never obfuscate keeps a value that was detected but should stay; select the
        whole value.
      </p>
    </div>
    {#if error}<div class="error">{error}</div>{/if}

    {#if result}
      <div class="bar">
        <span class="muted">
          {result.replacements} replacement{result.replacements === 1 ? "" : "s"}{byKind ? `: ${byKind}` : ""}{result.privateKeys
            ? `, ${result.privateKeys} private key${result.privateKeys === 1 ? "" : "s"} removed`
            : ""}{result.certificates ? `, ${result.certificates} certificate${result.certificates === 1 ? "" : "s"} removed` : ""}
        </span>
        <span class="spacer"></span>
        <button class="mini" onclick={() => copy("out", result?.text ?? "")}>{copied === "out" ? "Copied" : "Copy output"}</button>
      </div>
      <!-- Mouse selection in the output is a shortcut; the input offers the same with the keyboard. -->
      <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
      <pre class="out mono" bind:this={outEl} onmouseup={updateSelection} oncontextmenu={onContextMenu}>{#if result.pieces}{#each result.pieces as p, i (i)}{#if p.kind}<mark class={p.kind}>{p.text}</mark>{:else}{p.text}{/if}{/each}{:else}{result.text}{/if}</pre>
      <p class="warn">Detection is by pattern and context and can miss names it cannot know. Read the output before you send it, and add rules for anything left.</p>

      {#if thisRun.length}
        <div class="bar">
          <h2>Replacements <span class="muted">{thisRun.length}</span></h2>
          <input class="filter" type="search" bind:value={filter} placeholder="filter" />
          <label class="check"><input type="checkbox" bind:checked={showSecrets} /> Show secrets</label>
        </div>
        <table>
          <thead><tr><th>Type</th><th>Original</th><th>Replacement</th><th class="n">Count</th></tr></thead>
          <tbody>
            {#each shown.slice(0, 2000) as m (m.kind + m.token + m.original)}
              <tr>
                <td class="muted">{KIND_LABEL[m.kind]}</td>
                <td class="mono v">{m.kind === "secret" && !showSecrets ? mask(m.original) : m.original}</td>
                <td class="mono v"><mark class={m.kind}>{m.token}</mark></td>
                <td class="muted n">{m.count}</td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if shown.length > 2000}<p class="muted small">Showing the first 2,000.</p>{/if}
      {/if}
    {/if}
  {:else}
    {#if session.mapping.length === 0}
      <p class="muted">Nothing to restore yet. Obfuscate some text first; this session's mapping is what Restore uses.</p>
    {/if}
    <textarea
      class="mono"
      rows="10"
      bind:value={session.reply}
      spellcheck="false"
      placeholder="paste the reply that uses the replaced values"
      onkeydown={onReplyKey}
    ></textarea>
    <div class="row">
      <button class="primary" onclick={restore} disabled={!session.reply.trim() || session.mapping.length === 0}>Restore</button>
      <label class="check"><input type="checkbox" bind:checked={restoreSecrets} /> Put secrets back too</label>
    </div>
    {#if error}<div class="error">{error}</div>{/if}
    {#if restored}
      <div class="bar">
        <span class="muted">
          {restored.restored} value{restored.restored === 1 ? "" : "s"} restored{restored.secretsKept
            ? `, ${restored.secretsKept} secret${restored.secretsKept === 1 ? "" : "s"} left masked`
            : ""}
        </span>
        <span class="spacer"></span>
        <button class="mini" onclick={() => copy("restored", restored?.text ?? "")}>{copied === "restored" ? "Copied" : "Copy"}</button>
      </div>
      <pre class="out mono">{restored.text}</pre>
      {#if restored.unknown.length}
        <p class="warn">
          Not from this session, left as is: {restored.unknown.slice(0, 20).join(", ")}{restored.unknown.length > 20 ? ", ..." : ""}
        </p>
      {/if}
    {/if}
  {/if}

  {#if menu}
    <div class="ctx" role="menu" style="left: {menu.x}px; top: {menu.y}px">
      <div class="ctx-title">Obfuscate as</div>
      {#each MANUAL_KINDS as k (k.kind)}
        <button role="menuitem" onclick={() => addManual(k.kind)}>{k.label}</button>
      {/each}
      <hr />
      <button role="menuitem" onclick={() => addKeep()}>Never obfuscate</button>
    </div>
  {/if}
</div>

<style>
  .panel {
    padding: 1.5rem 2rem;
    max-width: 1100px;
  }

  header h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }

  .sub {
    margin: 0 0 1rem;
    color: var(--muted);
    font-size: 0.85rem;
  }

  .tabs {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    border-bottom: 1px solid var(--border);
    margin-bottom: 0.8rem;
    flex-wrap: wrap;
  }

  .tabs > button:not(.mini) {
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    padding: 0.4rem 0.8rem;
    cursor: pointer;
    font-size: 0.86rem;
  }

  .tabs > button.active {
    color: var(--fg);
    border-bottom-color: var(--accent);
    font-weight: 600;
  }

  .opts {
    display: flex;
    flex-wrap: wrap;
    gap: 0.4rem 1rem;
    margin-bottom: 0.6rem;
  }

  textarea {
    box-sizing: border-box;
    width: 100%;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.6rem;
    color: var(--fg);
    font-size: 0.8rem;
    resize: vertical;
  }

  textarea:focus,
  select:focus,
  .filter:focus {
    outline: none;
    border-color: var(--accent);
  }

  select,
  .filter {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    color: var(--fg);
    padding: 0.25rem 0.4rem;
    font-size: 0.8rem;
  }

  .field {
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.8rem;
  }

  .rules {
    margin: 0.2rem 0 0.7rem;
    font-size: 0.8rem;
  }

  .rules summary {
    cursor: pointer;
    color: var(--muted);
  }

  .cols {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 0.8rem;
    margin-top: 0.5rem;
  }

  .cols label {
    display: flex;
    flex-direction: column;
    gap: 0.3rem;
    color: var(--muted);
    font-size: 0.76rem;
  }

  .mono {
    font-family: var(--mono);
  }

  .row,
  .bar {
    display: flex;
    align-items: center;
    gap: 0.7rem;
    margin: 0.7rem 0;
    flex-wrap: wrap;
  }

  .spacer {
    flex: 1;
  }

  .primary {
    background: var(--accent);
    color: var(--accent-fg);
    border: 1px solid var(--accent);
    border-radius: 6px;
    padding: 0.45rem 1rem;
    font-weight: 600;
    cursor: pointer;
  }

  .primary:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .mini {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    color: var(--fg);
    font-size: 0.72rem;
    padding: 0.12rem 0.5rem;
    cursor: pointer;
  }

  .check {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    font-size: 0.8rem;
  }

  .muted {
    color: var(--muted);
    font-size: 0.8rem;
    font-weight: normal;
  }

  .small {
    font-size: 0.74rem;
  }

  .error {
    color: var(--error-fg);
    font-size: 0.82rem;
  }

  .warn {
    color: #b45309;
    font-size: 0.78rem;
    margin: 0.4rem 0;
  }

  .out {
    margin: 0;
    padding: 0.6rem;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    font-size: 0.8rem;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    max-height: 28rem;
    overflow: auto;
  }

  mark {
    color: inherit;
    border-radius: 2px;
    padding: 0 1px;
    background: hsl(var(--h, 210) 70% 50% / 0.22);
  }

  mark.ip {
    --h: 210;
  }
  mark.host {
    --h: 160;
  }
  mark.user {
    --h: 280;
  }
  mark.secret {
    --h: 0;
  }
  mark.mac {
    --h: 40;
  }
  mark.serial {
    --h: 320;
  }
  mark.custom {
    --h: 100;
  }
  mark.pii {
    --h: 20;
  }

  .manual {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.2rem 0.6rem;
    margin: 0.4rem 0 0.7rem;
  }

  .manual p {
    margin: 0.3rem 0 0.4rem;
  }

  .row.tight {
    margin: 0.4rem 0;
    gap: 0.5rem;
  }

  .sel {
    font-family: var(--mono);
    font-size: 0.78rem;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 0 0.3rem;
    max-width: 22rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .chips {
    list-style: none;
    display: flex;
    flex-wrap: wrap;
    gap: 0.35rem;
    margin: 0.3rem 0;
    padding: 0;
  }

  .chips li {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 0.1rem 0.2rem 0.1rem 0.35rem;
    font-size: 0.76rem;
  }

  .chips code {
    font-family: var(--mono);
    overflow-wrap: anywhere;
  }

  .keep {
    color: var(--muted);
  }

  .x {
    background: none;
    border: none;
    color: var(--muted);
    cursor: pointer;
    font-size: 0.9rem;
    line-height: 1;
    padding: 0 0.2rem;
  }

  .x:hover {
    color: var(--fg);
  }

  .ctx {
    position: fixed;
    z-index: 50;
    display: flex;
    flex-direction: column;
    min-width: 11rem;
    background: var(--bg, var(--input-bg));
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.25rem;
    box-shadow: 0 4px 16px rgb(0 0 0 / 0.25);
  }

  .ctx-title {
    color: var(--muted);
    font-size: 0.7rem;
    padding: 0.15rem 0.5rem;
  }

  .ctx button {
    background: none;
    border: none;
    color: var(--fg);
    text-align: left;
    font-size: 0.8rem;
    padding: 0.25rem 0.5rem;
    border-radius: 4px;
    cursor: pointer;
  }

  .ctx button:hover {
    background: var(--input-bg);
  }

  .ctx hr {
    border: none;
    border-top: 1px solid var(--border);
    margin: 0.2rem 0;
  }

  h2 {
    font-size: 0.92rem;
    margin: 0;
  }

  table {
    border-collapse: collapse;
    width: 100%;
  }

  th {
    text-align: left;
    font-size: 0.74rem;
    color: var(--muted);
    font-weight: 600;
    border-bottom: 1px solid var(--border);
    padding: 0.2rem 0.6rem 0.2rem 0;
  }

  td {
    padding: 0.18rem 0.6rem 0.18rem 0;
    font-size: 0.8rem;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }

  td.v {
    overflow-wrap: anywhere;
  }

  .n {
    white-space: nowrap;
    width: 1%;
    text-align: right;
  }

  @media (max-width: 760px) {
    .cols {
      grid-template-columns: 1fr;
    }
  }
</style>
