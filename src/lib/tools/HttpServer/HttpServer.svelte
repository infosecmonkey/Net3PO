<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { open, save } from "@tauri-apps/plugin-dialog";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import {
    form,
    run,
    start,
    stop,
    fmtBytes,
    fmtTime,
    logCsv,
    type CertInfo,
    type HostInfo,
  } from "./state.svelte";

  let host = $state<HostInfo | null>(null);
  let autoCert = $state<CertInfo | null>(null);
  let customCert = $state<CertInfo | null>(null);
  let certError = $state("");
  let certBusy = $state(false);
  let exampleHost = $state("");
  let exampleFile = $state("");
  let copied = $state("");

  onMount(async () => {
    try {
      host = await invoke<HostInfo>("http_server_host_info");
    } catch (e) {
      run.error = String(e);
    }
    await loadAutoCert();
  });

  async function loadAutoCert() {
    try {
      autoCert = await invoke<CertInfo>("http_server_cert");
    } catch (e) {
      certError = String(e);
    }
  }

  async function regenerate() {
    certBusy = true;
    certError = "";
    try {
      autoCert = await invoke<CertInfo>("http_server_regenerate_cert");
    } catch (e) {
      certError = String(e);
    } finally {
      certBusy = false;
    }
  }

  async function checkCustom() {
    certBusy = true;
    certError = "";
    customCert = null;
    try {
      customCert = await invoke<CertInfo>("http_server_check_cert", {
        certPath: form.certPath,
        keyPath: form.keyPath,
        password: form.certPassword,
      });
    } catch (e) {
      certError = String(e);
    } finally {
      certBusy = false;
    }
  }

  async function chooseFolder() {
    try {
      const picked = await open({ directory: true, multiple: false });
      if (typeof picked === "string") form.root = picked;
    } catch (e) {
      run.error = String(e);
    }
  }

  async function chooseCert() {
    const picked = await open({
      multiple: false,
      filters: [{ name: "Certificate or PFX", extensions: ["pem", "crt", "cer", "der", "pfx", "p12"] }],
    });
    if (typeof picked === "string") {
      form.certPath = picked;
      customCert = null;
    }
  }

  async function chooseKey() {
    const picked = await open({
      multiple: false,
      filters: [{ name: "Private key", extensions: ["pem", "key", "der"] }],
    });
    if (typeof picked === "string") {
      form.keyPath = picked;
      customCert = null;
    }
  }

  async function exportLog() {
    try {
      const path = await save({
        defaultPath: "http-access-log.csv",
        filters: [{ name: "CSV", extensions: ["csv"] }],
      });
      if (typeof path !== "string") return;
      await invoke("http_server_save_log", { path, contents: logCsv() });
    } catch (e) {
      run.error = String(e);
    }
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      copied = text;
      setTimeout(() => {
        if (copied === text) copied = "";
      }, 1200);
    } catch {
      // ignore
    }
  }

  function portsOf(list: string): number[] {
    return list
      .split(/[\s,;]+/)
      .map((p) => parseInt(p, 10))
      .filter((p) => p > 0 && p < 65536);
  }

  const httpsOn = $derived(form.httpsPorts.trim().length > 0);
  const permissionError = $derived(run.error.toLowerCase().includes("permission denied"));

  // Hosts offered for the example commands: the bound address, or every
  // local address when bound to all interfaces.
  const hostChoices = $derived.by(() => {
    const all = form.bind === "0.0.0.0" || form.bind === "::";
    if (!all) return [form.bind];
    const addrs = (host?.addresses ?? []).filter((a) => form.bind === "::" || !a.v6).map((a) => a.ip);
    if (host?.hostname) addrs.push(host.hostname);
    addrs.push(form.bind === "::" ? "::1" : "127.0.0.1");
    return addrs;
  });

  $effect(() => {
    if (!hostChoices.includes(exampleHost)) exampleHost = hostChoices[0] ?? "";
  });

  function urlHost(h: string): string {
    return h.includes(":") ? `[${h}]` : h;
  }

  const examples = $derived.by(() => {
    const out: { label: string; cmd: string }[] = [];
    const h = urlHost(exampleHost || "<host>");
    const file = exampleFile.trim() || "<file>";
    const enc = file.startsWith("<") ? file : file.split("/").map(encodeURIComponent).join("/");
    const auth = form.authOn && form.authUser.trim() ? ` -u ${form.authUser.trim()}` : "";
    const wauth = form.authOn && form.authUser.trim() ? ` --user=${form.authUser.trim()} --ask-password` : "";
    const http = portsOf(form.httpPorts)[0];
    const https = portsOf(form.httpsPorts)[0];
    const selfSigned = form.certMode === "auto";
    if (http) {
      const base = `http://${h}${http === 80 ? "" : `:${http}`}`;
      out.push({ label: "Download", cmd: `curl${auth} -O ${base}/${enc}` });
      out.push({ label: "Resume", cmd: `curl${auth} -C - -O ${base}/${enc}` });
      out.push({ label: "wget", cmd: `wget${wauth} -c ${base}/${enc}` });
      if (form.upload) out.push({ label: "Upload", cmd: `curl${auth} -T ${file} ${base}/` });
    }
    if (https) {
      const base = `https://${h}${https === 443 ? "" : `:${https}`}`;
      const k = selfSigned ? " -k" : "";
      out.push({ label: "HTTPS", cmd: `curl${k}${auth} -O ${base}/${enc}` });
      out.push({
        label: "wget TLS",
        cmd: `wget${selfSigned ? " --no-check-certificate" : ""}${wauth} -c ${base}/${enc}`,
      });
      if (form.upload) out.push({ label: "Upload TLS", cmd: `curl${k}${auth} -T ${file} ${base}/` });
    }
    return out;
  });

  function statusClass(s: number): string {
    if (s >= 500) return "s5";
    if (s >= 400) return "s4";
    if (s >= 300) return "s3";
    return "s2";
  }
</script>

<div class="panel">
  <header>
    <h1>HTTP Server</h1>
    <p class="sub">
      Serve a folder over HTTP and HTTPS for firmware and config transfers, or as a traffic test target.
      Read-only unless uploads are on. Access is confined to the chosen folder.
    </p>
  </header>

  <div class="folder">
    <button class="secondary" onclick={chooseFolder} disabled={run.running}>Choose folder</button>
    <span class="path mono">{form.root || "no folder chosen"}</span>
  </div>

  <div class="grid">
    <div class="field">
      <label for="bind">Bind address</label>
      <select id="bind" bind:value={form.bind} disabled={run.running}>
        <option value="0.0.0.0">All IPv4 (0.0.0.0)</option>
        <option value="::">All IPv6 (::)</option>
        <option value="127.0.0.1">Loopback (127.0.0.1)</option>
        {#each host?.addresses ?? [] as a (a.ip)}
          <option value={a.ip}>{a.ip} ({a.iface})</option>
        {/each}
      </select>
    </div>
    <div class="field">
      <label for="http">HTTP ports</label>
      <input id="http" class="mono" bind:value={form.httpPorts} placeholder="none (HTTPS only)" disabled={run.running} use:selectOnFocus spellcheck="false" />
    </div>
    <div class="field">
      <label for="https">HTTPS ports</label>
      <input id="https" class="mono" bind:value={form.httpsPorts} placeholder="none (HTTP only)" disabled={run.running} use:selectOnFocus spellcheck="false" />
    </div>
    <div class="field">
      <label for="maxconn">Max connections</label>
      <input id="maxconn" class="mono num-in" type="number" min="1" max="4096" bind:value={form.maxConnections} disabled={run.running} use:selectOnFocus />
    </div>
  </div>

  <div class="opts">
    <label class="opt">
      <input type="checkbox" bind:checked={form.upload} disabled={run.running} /> Allow uploads (PUT and form)
    </label>
    {#if form.upload}
      <label class="inline">
        Max upload (MB)
        <input class="mono num-in" type="number" min="1" bind:value={form.maxUploadMb} disabled={run.running} use:selectOnFocus />
      </label>
    {/if}
  </div>
  <div class="opts">
    <label class="opt">
      <input type="checkbox" bind:checked={form.authOn} disabled={run.running} /> Basic auth
    </label>
    {#if form.authOn}
      <input class="mono" bind:value={form.authUser} placeholder="user name" disabled={run.running} spellcheck="false" autocomplete="off" />
      <input type="password" bind:value={form.authPass} placeholder="password" disabled={run.running} autocomplete="new-password" />
    {/if}
  </div>

  {#if (form.upload || form.authOn) && !run.running}
    <p class="warn-note">
      {#if form.upload}Uploads are on: any client that can reach these ports can create or replace files in the folder.{/if}
      {#if form.authOn && form.httpPorts.trim()} Basic auth over plain HTTP sends the password in clear text; prefer HTTPS.{/if}
    </p>
  {/if}

  {#if httpsOn}
    <fieldset class="cert">
      <legend>HTTPS certificate</legend>
      <div class="opts">
        <label class="opt"><input type="radio" bind:group={form.certMode} value="auto" disabled={run.running} /> Self-signed (generated)</label>
        <label class="opt"><input type="radio" bind:group={form.certMode} value="custom" disabled={run.running} /> Certificate files (PEM or PFX)</label>
      </div>
      {#if form.certMode === "auto"}
        {#if autoCert}
          <dl class="certinfo">
            <dt>SHA-256</dt><dd class="mono fp">{autoCert.fingerprint}</dd>
            <dt>Names</dt><dd class="mono">{autoCert.sans.join(", ")}</dd>
            <dt>Valid</dt><dd class="mono">{autoCert.notBefore} to {autoCert.notAfter}</dd>
          </dl>
        {/if}
        <button class="small" onclick={regenerate} disabled={run.running || certBusy}>Regenerate</button>
        <span class="hint">New key and certificate for the current host name and addresses.</span>
      {:else}
        <div class="files">
          <button class="small" onclick={chooseCert} disabled={run.running}>Certificate or PFX</button>
          <span class="path mono">{form.certPath || "none"}</span>
        </div>
        <div class="files">
          <button class="small" onclick={chooseKey} disabled={run.running}>Private key</button>
          <span class="path mono">{form.keyPath || "none (not needed for a PFX)"}</span>
        </div>
        <div class="files">
          <input type="password" bind:value={form.certPassword} placeholder="key or PFX password, if any" disabled={run.running} autocomplete="off" />
          <button class="small" onclick={checkCustom} disabled={run.running || certBusy || !form.certPath}>Check</button>
        </div>
        {#if customCert}
          <dl class="certinfo">
            <dt>Subject</dt><dd class="mono">{customCert.subject}</dd>
            <dt>SHA-256</dt><dd class="mono fp">{customCert.fingerprint}</dd>
            <dt>Names</dt><dd class="mono">{customCert.sans.join(", ") || "none"}</dd>
            <dt>Valid</dt><dd class="mono">{customCert.notBefore} to {customCert.notAfter}</dd>
            <dt>Chain</dt><dd>{customCert.chainLen} certificate{customCert.chainLen === 1 ? "" : "s"}</dd>
          </dl>
        {/if}
      {/if}
      {#if certError}<div class="error mono">{certError}</div>{/if}
    </fieldset>
  {/if}

  <div class="controls">
    {#if run.running}
      <button class="action stop" onclick={stop}>Stop</button>
    {:else}
      <button class="action" onclick={start}>Start</button>
    {/if}
  </div>

  {#if run.error}
    <div class="error mono">{run.error}</div>
    {#if permissionError}
      <button
        class="small fallback"
        onclick={() => {
          if (portsOf(form.httpPorts).some((p) => p < 1024)) form.httpPorts = "8080";
          if (portsOf(form.httpsPorts).some((p) => p < 1024)) form.httpsPorts = "8443";
          run.error = "";
        }}
      >
        Use 8080 / 8443 (no admin needed)
      </button>
    {/if}
  {/if}
  {#if run.status}
    <div class="status" class:live={run.running}>
      {#if run.running}<span class="pulse"></span>{/if}{run.status}
    </div>
  {/if}
  {#if run.running || run.stats.requests > 0}
    <div class="stats mono">
      <span>{run.stats.requests} requests</span>
      <span>{fmtBytes(run.stats.bytesOut)} out</span>
      <span>{fmtBytes(run.stats.bytesIn)} in</span>
      <span>{run.stats.active} active</span>
      {#if run.stats.refused > 0}<span class="bad">{run.stats.refused} refused (limit)</span>{/if}
      {#if run.dropped > 0}<span class="bad">{run.dropped} log lines dropped</span>{/if}
    </div>
  {/if}

  <section class="examples">
    <div class="ex-head">
      <h2>Client commands</h2>
      <select bind:value={exampleHost} aria-label="Host for examples">
        {#each hostChoices as h (h)}<option value={h}>{h}</option>{/each}
      </select>
      <input class="mono" bind:value={exampleFile} placeholder="file name in the folder" spellcheck="false" />
    </div>
    {#each examples as ex (ex.label)}
      <div class="ex">
        <span class="ex-label">{ex.label}</span>
        <code class="mono">{ex.cmd}</code>
        <button class="small" onclick={() => copy(ex.cmd)}>{copied === ex.cmd ? "Copied" : "Copy"}</button>
      </div>
    {/each}
    {#if form.certMode === "auto" && httpsOn}
      <p class="hint">-k and --no-check-certificate skip verification of the self-signed certificate; compare the SHA-256 fingerprint above if it matters.</p>
    {/if}
  </section>

  <div class="log-head">
    <h2>Access log</h2>
    <button class="small" onclick={exportLog} disabled={run.rows.length === 0}>Export CSV</button>
    <button class="small" onclick={() => (run.rows = [])} disabled={run.rows.length === 0}>Clear</button>
  </div>
  <div class="table-scroll">
    <table>
      <thead>
        <tr><th>Time</th><th>Client</th><th></th><th>Method</th><th>Path</th><th>Status</th><th class="num">Bytes</th><th class="num">ms</th><th>Note</th></tr>
      </thead>
      <tbody>
        {#each run.rows as r (r.key)}
          {#if r.kind === "req"}
            <tr>
              <td class="mono dim">{fmtTime(r.e.timeMs)}</td>
              <td class="mono">{r.e.client}</td>
              <td>{#if r.e.tls}<span class="tls">TLS</span>{/if}</td>
              <td class="mono">{r.e.method}</td>
              <td class="mono pathcell" title={r.e.path}>{r.e.path}</td>
              <td><span class="st {statusClass(r.e.status)}">{r.e.status}</span></td>
              <td class="mono num">{fmtBytes(r.e.bytes)}</td>
              <td class="mono num">{r.e.durationMs}</td>
              <td class="dim">{r.e.user ? `user ${r.e.user}` : ""}{r.e.user && r.e.note ? "; " : ""}{r.e.note}</td>
            </tr>
          {:else}
            <tr class="notice">
              <td class="mono dim">{fmtTime(r.n.timeMs)}</td>
              <td class="mono">{r.n.client}</td>
              <td></td>
              <td colspan="6">{r.n.message}</td>
            </tr>
          {/if}
        {/each}
      </tbody>
    </table>
    {#if run.rows.length === 0}
      <p class="empty">
        {run.running ? "Waiting for requests..." : "Choose a folder and Start, then point a browser, curl or a device at this host."}
      </p>
    {/if}
  </div>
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

  h2 {
    font-size: 0.95rem;
    margin: 0;
  }

  .sub {
    margin: 0 0 1.25rem;
    color: var(--muted);
    font-size: 0.85rem;
  }

  .folder,
  .files {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    margin-bottom: 0.9rem;
  }

  .files {
    margin-bottom: 0.5rem;
  }

  .path {
    font-size: 0.82rem;
    color: var(--muted);
    word-break: break-all;
  }

  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(190px, 1fr));
    gap: 0.75rem 1rem;
    margin-bottom: 0.9rem;
  }

  .field {
    display: flex;
    flex-direction: column;
  }

  label {
    font-size: 0.8rem;
    color: var(--muted);
    margin-bottom: 0.35rem;
  }

  .opts {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.75rem;
    margin-bottom: 0.6rem;
  }

  .opt {
    display: flex;
    align-items: center;
    gap: 0.35rem;
    color: var(--fg);
    margin: 0;
    font-size: 0.85rem;
  }

  .inline {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    margin: 0;
  }

  input:not([type="checkbox"]):not([type="radio"]),
  select {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.6rem;
    color: var(--fg);
    font-size: 0.85rem;
  }

  .num-in {
    width: 6.5rem;
  }

  .mono {
    font-family: var(--mono);
  }

  .secondary,
  .small {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    cursor: pointer;
  }

  .secondary {
    padding: 0.5rem 0.9rem;
    font-size: 0.85rem;
  }

  .small {
    padding: 0.35rem 0.7rem;
    font-size: 0.8rem;
    white-space: nowrap;
  }

  .secondary:disabled,
  .small:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .cert {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.6rem 0.9rem 0.8rem;
    margin: 0.4rem 0 0.9rem;
  }

  legend {
    font-size: 0.8rem;
    color: var(--muted);
    padding: 0 0.3rem;
  }

  .certinfo {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 0.2rem 0.8rem;
    font-size: 0.8rem;
    margin: 0.3rem 0 0.6rem;
  }

  .certinfo dt {
    color: var(--muted);
  }

  .certinfo dd {
    margin: 0;
    word-break: break-all;
  }

  .fp {
    font-size: 0.75rem;
  }

  .hint {
    font-size: 0.76rem;
    color: var(--muted);
    margin-left: 0.5rem;
  }

  p.hint {
    margin: 0.4rem 0 0;
  }

  .controls {
    display: flex;
    margin-bottom: 0.9rem;
  }

  .action {
    background: var(--accent);
    border: 1px solid var(--accent);
    border-radius: 6px;
    padding: 0.5rem 1.2rem;
    color: var(--accent-fg);
    font-weight: 600;
    font-size: 0.85rem;
    cursor: pointer;
  }

  .action.stop {
    background: var(--btn-bg);
    border-color: var(--error-border);
    color: var(--error-fg);
  }

  .fallback {
    margin: -0.4rem 0 0.9rem;
  }

  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-size: 0.82rem;
    margin: 0.5rem 0 0.9rem;
    white-space: pre-wrap;
  }

  .warn-note {
    font-size: 0.78rem;
    color: var(--error-fg);
    margin: 0 0 0.9rem;
    max-width: 720px;
  }

  .status {
    font-size: 0.82rem;
    color: var(--muted);
    margin-bottom: 0.5rem;
    display: flex;
    align-items: center;
    gap: 0.4rem;
  }

  .status.live {
    color: var(--fg);
  }

  .pulse {
    width: 0.5rem;
    height: 0.5rem;
    border-radius: 50%;
    background: #15935a;
    display: inline-block;
    flex-shrink: 0;
    animation: pulse 1.2s ease-in-out infinite;
  }

  @keyframes pulse {
    0%,
    100% {
      opacity: 1;
    }
    50% {
      opacity: 0.3;
    }
  }

  .stats {
    display: flex;
    flex-wrap: wrap;
    gap: 1.2rem;
    font-size: 0.8rem;
    margin-bottom: 0.9rem;
  }

  .bad {
    color: var(--error-fg);
  }

  .examples {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.7rem 0.9rem;
    margin-bottom: 1rem;
  }

  .ex-head,
  .log-head {
    display: flex;
    align-items: center;
    gap: 0.6rem;
    margin-bottom: 0.5rem;
  }

  .ex-head h2,
  .log-head h2 {
    margin-right: auto;
  }

  .ex {
    display: flex;
    align-items: center;
    gap: 0.6rem;
    margin-bottom: 0.3rem;
  }

  .ex-label {
    width: 6rem;
    flex-shrink: 0;
    font-size: 0.78rem;
    color: var(--muted);
  }

  .ex code {
    flex: 1;
    font-size: 0.8rem;
    background: var(--btn-bg);
    border-radius: 4px;
    padding: 0.25rem 0.5rem;
    overflow-x: auto;
    white-space: nowrap;
  }

  .table-scroll {
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: auto;
    max-height: 55vh;
  }

  table {
    border-collapse: collapse;
    width: 100%;
    font-size: 0.8rem;
  }

  th {
    text-align: left;
    color: var(--muted);
    font-weight: 500;
    padding: 0.4rem 0.6rem;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    position: sticky;
    top: 0;
    background: var(--bg);
  }

  td {
    padding: 0.3rem 0.6rem;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }

  tr:last-child td {
    border-bottom: none;
  }

  .pathcell {
    max-width: 22rem;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .notice td {
    color: var(--error-fg);
  }

  .dim {
    color: var(--muted);
  }

  .num {
    text-align: right;
  }

  .tls {
    font-size: 0.68rem;
    font-weight: 600;
    padding: 0.05rem 0.3rem;
    border-radius: 4px;
    border: 1px solid var(--border);
  }

  .st {
    font-size: 0.72rem;
    font-weight: 600;
    padding: 0.05rem 0.4rem;
    border-radius: 4px;
    color: #fff;
  }

  .st.s2 {
    background: #15935a;
  }
  .st.s3 {
    background: #2563eb;
  }
  .st.s4 {
    background: #b45309;
  }
  .st.s5 {
    background: #c0392b;
  }

  .empty {
    padding: 1.5rem;
    text-align: center;
    color: var(--muted);
    font-size: 0.85rem;
  }
</style>
