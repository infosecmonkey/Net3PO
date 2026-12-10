<script lang="ts">
  // LDAPS tester: trust anchors, TCP, TLS and certificate, bind, then optional
  // WhoAmI and a test search, each step explained. Connects only on Run.
  import { onMount } from "svelte";
  import { Channel, invoke } from "@tauri-apps/api/core";
  import { open } from "@tauri-apps/plugin-dialog";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import type { Report } from "$lib/report/types";
  import { clearAll, ldaps, loadForm, saveForm, type Level } from "./state.svelte";

  type Event =
    | { type: "line"; level: Level; text: string }
    | { type: "done"; ok: boolean; cancelled: boolean; error: string | null; elapsedMs: number };

  const CERT_EXTS = ["pem", "crt", "cer", "der", "p12", "pfx"];
  /** Lines kept in the log view; the backend already bounds search output. */
  const MAX_LINES = 5000;

  let showPassword = $state(false);
  let error = $state("");
  let copied = $state(false);

  const f = $derived(ldaps.form);
  const defaultPort = $derived(f.starttls ? 389 : 636);
  const hasP12 = $derived(
    f.certFormat === "pkcs12" || f.certs.some((c) => /\.(p12|pfx)$/i.test(c)),
  );

  onMount(() => {
    void loadForm();
  });

  // Save the form (never the passwords) whenever it changes.
  $effect(() => {
    void JSON.stringify(ldaps.form);
    saveForm();
  });

  function baseName(p: string) {
    return p.split(/[\\/]/).pop() ?? p;
  }

  async function addCerts() {
    const picked = await open({
      multiple: true,
      title: "Add certificate",
      filters: [{ name: "Certificates", extensions: CERT_EXTS }, { name: "All files", extensions: ["*"] }],
    });
    if (!picked) return;
    const list = Array.isArray(picked) ? picked : [picked];
    ldaps.form.certs = [...new Set([...ldaps.form.certs, ...list])];
  }

  function removeCert(p: string) {
    ldaps.form.certs = ldaps.form.certs.filter((c) => c !== p);
  }

  function parsePort(): number | null | "bad" {
    const t = f.port.trim();
    if (!t) return null;
    const n = Number(t);
    return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : "bad";
  }

  async function run() {
    if (ldaps.running) return;
    error = "";
    const port = parsePort();
    if (port === "bad") {
      error = "Port must be between 1 and 65535.";
      return;
    }
    if (!f.host.trim()) {
      error = "Enter the server host name or IP address.";
      return;
    }
    const options = {
      host: f.host.trim(),
      port,
      starttls: f.starttls,
      certs: f.certs,
      certFormat: f.certFormat || null,
      p12Password: ldaps.p12Password || null,
      systemRoots: f.systemRoots,
      tlsName: f.tlsName.trim() || null,
      insecure: f.insecure,
      bindDn: f.anonymous ? null : f.bindDn.trim() || null,
      password: f.anonymous ? "" : ldaps.password,
      allowEmptyPassword: f.allowEmptyPassword,
      whoami: f.whoami,
      search: f.search
        ? {
            base: f.base.trim(),
            filter: f.filter.trim(),
            scope: f.scope,
            attrs: f.attrs.split(/[,\s]+/).filter(Boolean),
            limit: Math.max(1, Math.min(500, Math.floor(Number(f.limit) || 5))),
          }
        : null,
      timeoutSecs: Math.max(1, Math.min(120, Math.floor(Number(f.timeout) || 10))),
    };
    ldaps.log = [];
    ldaps.result = null;
    ldaps.running = true;
    ldaps.startedAt = new Date().toLocaleString();
    const runId = ++ldaps.runId;
    const channel = new Channel<Event>();
    channel.onmessage = (e) => {
      if (runId !== ldaps.runId) return;
      if (e.type === "line") {
        if (ldaps.log.length < MAX_LINES) ldaps.log.push({ level: e.level, text: e.text });
      } else {
        ldaps.result = { ok: e.ok, cancelled: e.cancelled, error: e.error, elapsedMs: e.elapsedMs };
        ldaps.running = false;
      }
    };
    try {
      await invoke("ldaps_test", { runId, options, onEvent: channel });
    } catch (e) {
      error = String(e);
    } finally {
      if (runId === ldaps.runId) ldaps.running = false;
    }
  }

  function cancel() {
    void invoke("ldaps_cancel", { runId: ldaps.runId });
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      void run();
    } else if (e.key === "Enter" && (e.target as HTMLElement).tagName === "INPUT") {
      void run();
    }
  }

  function logText(): string {
    const lines = ldaps.log.map((l) => {
      if (l.level === "step") return `\n${l.text}`;
      if (l.level === "detail") return `      ${l.text}`;
      const tag = { ok: "OK  ", warn: "WARN", info: "    ", fail: "FAIL" }[l.level] ?? "    ";
      return `  ${tag} ${l.text}`;
    });
    if (ldaps.result) lines.push("", resultLine());
    return lines.join("\n").trimStart();
  }

  function resultLine(): string {
    const r = ldaps.result;
    if (!r) return "";
    if (r.cancelled) return "RESULT: CANCELLED";
    return `RESULT: ${r.ok ? "SUCCESS" : "FAILED"} (${(r.elapsedMs / 1000).toFixed(1)} s)`;
  }

  async function copyLog() {
    await navigator.clipboard.writeText(logText());
    copied = true;
    setTimeout(() => (copied = false), 1500);
  }

  function buildReport(): Report | null {
    if (!ldaps.log.length) return null;
    const port = parsePort();
    const target = `${f.host.trim()}:${typeof port === "number" ? port : defaultPort}`;
    return {
      title: `LDAPS: ${target}`,
      subtitle: resultLine().replace("RESULT: ", ""),
      tool: "LDAPS Tester",
      sections: [
        {
          title: "Test",
          blocks: [
            {
              type: "keyValues",
              items: [
                { key: "Target", value: target },
                { key: "Mode", value: f.starttls ? "LDAP + StartTLS" : "LDAPS" },
                { key: "Bind", value: f.anonymous || !f.bindDn.trim() ? "anonymous" : f.bindDn.trim() },
                { key: "Started", value: ldaps.startedAt },
                { key: "Result", value: resultLine().replace("RESULT: ", "") },
              ],
            },
          ],
        },
        { title: "Log", blocks: [{ type: "code", text: logText() }] },
      ],
    };
  }
</script>

<div class="panel">
  <header>
    <h1>LDAPS Tester</h1>
    <p class="sub">
      Check an LDAPS or LDAP + StartTLS server step by step: trust, TCP, TLS and certificate, bind,
      then optional WhoAmI and a test search.
    </p>
  </header>

  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="form" onkeydown={onKey}>
    <h2>Server</h2>
    <div class="fields">
      <div class="field grow">
        <label for="lh">Host</label>
        <input id="lh" class="mono" bind:value={ldaps.form.host} spellcheck="false" autocapitalize="off" autocomplete="off" placeholder="dc01.corp.example or IP address" />
      </div>
      <div class="field small">
        <label for="lp">Port</label>
        <input id="lp" class="mono" bind:value={ldaps.form.port} inputmode="numeric" placeholder={String(defaultPort)} />
      </div>
      <label class="check inline"><input type="checkbox" bind:checked={ldaps.form.starttls} /> StartTLS</label>
    </div>
    <div class="fields">
      <div class="field">
        <label for="ltn">TLS name (optional)</label>
        <input id="ltn" class="mono" bind:value={ldaps.form.tlsName} spellcheck="false" autocapitalize="off" placeholder="name to check the certificate against" />
        <span class="hint">Connect by IP but verify against the DC's hostname.</span>
      </div>
    </div>

    <h2>Trust</h2>
    <div class="certs">
      {#each f.certs as c (c)}
        <div class="cert">
          <span class="mono" title={c}>{baseName(c)}</span>
          <button class="link" onclick={() => removeCert(c)} aria-label={`Remove ${baseName(c)}`}>Remove</button>
        </div>
      {:else}
        <p class="hint">No certificates loaded: the OS trust store is used.</p>
      {/each}
    </div>
    <div class="fields">
      <button class="second" onclick={addCerts}>Add certificate...</button>
      <div class="field">
        <label for="lcf">Format</label>
        <select id="lcf" bind:value={ldaps.form.certFormat}>
          <option value="">Detect</option>
          <option value="pem">PEM</option>
          <option value="der">DER</option>
          <option value="pkcs12">PKCS#12</option>
        </select>
      </div>
      {#if hasP12}
        <div class="field">
          <label for="lpp">PKCS#12 password</label>
          <input id="lpp" type="password" bind:value={ldaps.p12Password} autocomplete="off" placeholder="empty is tried first" />
        </div>
      {/if}
    </div>
    <label class="check"><input type="checkbox" bind:checked={ldaps.form.systemRoots} disabled={!f.certs.length} /> Also trust the OS trust store</label>
    <label class="check"><input type="checkbox" bind:checked={ldaps.form.insecure} /> Skip verification (still shows the chain and what would fail)</label>

    <h2>Bind</h2>
    <label class="check"><input type="checkbox" bind:checked={ldaps.form.anonymous} /> Anonymous bind</label>
    {#if !f.anonymous}
      <div class="fields">
        <div class="field grow">
          <label for="ldn">Bind DN or UPN</label>
          <input id="ldn" class="mono" bind:value={ldaps.form.bindDn} spellcheck="false" autocapitalize="off" autocomplete="off" placeholder="svc_ldap@corp.example or cn=...,dc=..." />
        </div>
        <div class="field">
          <label for="lpw">Password</label>
          <div class="pw">
            <input id="lpw" type={showPassword ? "text" : "password"} bind:value={ldaps.password} autocomplete="off" />
            <button class="link" onclick={() => (showPassword = !showPassword)}>{showPassword ? "Hide" : "Show"}</button>
          </div>
        </div>
      </div>
      <label class="check"><input type="checkbox" bind:checked={ldaps.form.allowEmptyPassword} /> Allow empty password (servers treat it as an unauthenticated bind)</label>
    {/if}
    <p class="hint">Passwords are kept in memory only and never saved.</p>

    <h2>After the bind</h2>
    <label class="check"><input type="checkbox" bind:checked={ldaps.form.whoami} /> WhoAmI</label>
    <label class="check"><input type="checkbox" bind:checked={ldaps.form.search} /> Test search</label>
    {#if f.search}
      <div class="fields">
        <div class="field grow">
          <label for="lb">Base DN</label>
          <input id="lb" class="mono" bind:value={ldaps.form.base} spellcheck="false" autocapitalize="off" placeholder="dc=corp,dc=example" />
        </div>
        <div class="field grow">
          <label for="lf">Filter</label>
          <input id="lf" class="mono" bind:value={ldaps.form.filter} spellcheck="false" autocapitalize="off" placeholder="(objectClass=*)" />
        </div>
      </div>
      <div class="fields">
        <div class="field">
          <label for="ls">Scope</label>
          <select id="ls" bind:value={ldaps.form.scope}>
            <option value="sub">Subtree</option>
            <option value="one">One level</option>
            <option value="base">Base</option>
          </select>
        </div>
        <div class="field grow">
          <label for="la">Attributes</label>
          <input id="la" class="mono" bind:value={ldaps.form.attrs} spellcheck="false" autocapitalize="off" placeholder="all (or cn, mail, memberOf)" />
        </div>
        <div class="field small">
          <label for="ll">Limit</label>
          <input id="ll" class="mono" type="number" min="1" max="500" bind:value={ldaps.form.limit} use:selectOnFocus />
        </div>
      </div>
    {/if}
    <div class="fields">
      <div class="field small">
        <label for="lt">Timeout (s)</label>
        <input id="lt" class="mono" type="number" min="1" max="120" bind:value={ldaps.form.timeout} use:selectOnFocus />
      </div>
    </div>
  </div>

  <div class="actions">
    {#if ldaps.running}
      <button class="run" onclick={cancel}>Cancel</button>
      <span class="muted small">Testing...</span>
    {:else}
      <button class="run" onclick={run} title="Ctrl or Cmd + Enter">Run test</button>
      <button class="second" onclick={() => { clearAll(); error = ""; showPassword = false; }} title="Clear the form, certificates, passwords and log">Clear all</button>
    {/if}
    <span class="spacer"></span>
    {#if ldaps.log.length && !ldaps.running}
      <button class="second" onclick={copyLog}>{copied ? "Copied" : "Copy log"}</button>
      <ExportMenu build={buildReport} name={`ldaps-${f.host.trim() || "test"}`} />
    {/if}
  </div>
  {#if error}<div class="error mono">{error}</div>{/if}

  {#if ldaps.log.length}
    <div class="log mono" aria-live="polite">
      {#each ldaps.log as l, i (i)}
        <div class="line {l.level}">
          {#if l.level === "ok"}<span class="tag">OK</span>{:else if l.level === "warn"}<span class="tag">WARN</span>{:else if l.level === "fail"}<span class="tag">FAIL</span>{/if}{l.text}
        </div>
      {/each}
      {#if ldaps.result}
        <div class="result" class:pass={ldaps.result.ok} class:bad={!ldaps.result.ok && !ldaps.result.cancelled}>{resultLine()}</div>
      {/if}
    </div>
  {/if}
</div>

<style>
  .panel {
    --st-ok: #2ea043;
    --st-bad: #d1453b;
    --st-warn: #c69026;
    padding: 1.5rem 2rem;
    max-width: 960px;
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

  h2 {
    font-size: 0.9rem;
    margin: 1rem 0 0.5rem;
  }

  .fields {
    display: flex;
    flex-wrap: wrap;
    gap: 0.9rem;
    margin-bottom: 0.6rem;
    align-items: flex-end;
  }

  .field {
    display: flex;
    flex-direction: column;
    flex: 1 1 180px;
  }

  .field.grow {
    flex: 3 1 260px;
  }

  .field.small {
    flex: 0 0 6.5rem;
  }

  label {
    font-size: 0.8rem;
    color: var(--muted);
    margin-bottom: 0.35rem;
  }

  input,
  select {
    width: 100%;
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.6rem;
    color: var(--fg);
    font-size: 0.88rem;
  }

  input:focus,
  select:focus {
    outline: none;
    border-color: var(--accent);
  }

  .check {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    margin: 0 0 0.45rem;
    color: var(--fg);
  }

  .check.inline {
    margin-bottom: 0.6rem;
  }

  .check input {
    width: auto;
  }

  .pw {
    display: flex;
    gap: 0.4rem;
    align-items: center;
  }

  .certs {
    margin-bottom: 0.5rem;
  }

  .cert {
    display: flex;
    align-items: center;
    gap: 0.8rem;
    font-size: 0.84rem;
    padding: 0.2rem 0;
  }

  .link {
    background: none;
    border: none;
    color: var(--accent);
    cursor: pointer;
    font-size: 0.8rem;
    padding: 0;
  }

  .hint {
    font-size: 0.74rem;
    color: var(--muted);
    margin: 0.3rem 0 0.4rem;
  }

  .actions {
    display: flex;
    align-items: center;
    gap: 0.6rem;
    margin: 1rem 0;
  }

  .spacer {
    flex: 1;
  }

  .run {
    background: var(--accent);
    border: 1px solid var(--accent);
    border-radius: 6px;
    padding: 0.5rem 1.1rem;
    color: var(--accent-fg);
    font-weight: 600;
    font-size: 0.85rem;
    cursor: pointer;
  }

  .second {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.9rem;
    color: var(--fg);
    font-size: 0.82rem;
    cursor: pointer;
  }

  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-size: 0.82rem;
    margin-bottom: 0.9rem;
    white-space: pre-wrap;
  }

  .muted {
    color: var(--muted);
  }

  .small {
    font-size: 0.8rem;
  }

  .mono {
    font-family: var(--mono);
  }

  .log {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.7rem 0.9rem;
    font-size: 0.78rem;
    line-height: 1.45;
    overflow-x: auto;
    user-select: text;
  }

  .line {
    white-space: pre-wrap;
    word-break: break-all;
  }

  .line.step {
    font-weight: 600;
    margin-top: 0.6rem;
  }

  .line.step:first-child {
    margin-top: 0;
  }

  .line.info {
    padding-left: 2.6rem;
  }

  .line.detail {
    padding-left: 4rem;
    color: var(--muted);
  }

  .line.ok,
  .line.warn,
  .line.fail {
    padding-left: 0;
  }

  .tag {
    display: inline-block;
    width: 2.6rem;
    font-weight: 600;
  }

  .line.ok .tag {
    color: var(--st-ok);
  }

  .line.warn .tag,
  .line.warn {
    color: var(--st-warn);
  }

  .line.fail,
  .line.fail .tag {
    color: var(--st-bad);
  }

  .result {
    margin-top: 0.8rem;
    font-weight: 700;
  }

  .result.pass {
    color: var(--st-ok);
  }

  .result.bad {
    color: var(--st-bad);
  }
</style>
