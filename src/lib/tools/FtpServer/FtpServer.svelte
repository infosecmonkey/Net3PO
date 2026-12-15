<script lang="ts">
  import { onMount } from "svelte";
  import { open } from "@tauri-apps/plugin-dialog";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import { buildFtpReport } from "./report";
  import {
    ACCESS_LABELS,
    exampleTarget,
    fmtBytes,
    fmtDuration,
    fmtTime,
    ftp,
    loadAddresses,
    startServer,
    stopServer,
    type Access,
  } from "./state.svelte";

  onMount(() => {
    if (ftp.addresses.length === 0) loadAddresses();
  });

  async function chooseFolder() {
    try {
      const picked = await open({ directory: true, multiple: false });
      if (typeof picked === "string") ftp.root = picked;
    } catch (e) {
      ftp.error = String(e);
    }
  }

  const target = $derived(exampleTarget());
  const userArg = $derived(ftp.username.trim() ? ` --user ${ftp.username.trim()}` : "");
  const examples = $derived([
    { label: "List", cmd: `curl${userArg} ftp://${target.host}:${target.port}/` },
    { label: "Download", cmd: `curl${userArg} -O ftp://${target.host}:${target.port}/file.bin` },
    { label: "Upload", cmd: `curl${userArg} -T file.bin ftp://${target.host}:${target.port}/` },
    { label: "Interactive", cmd: `ftp ${target.host} ${target.port}` },
  ]);

  const accessKeys = Object.keys(ACCESS_LABELS) as Access[];
</script>

<div class="panel">
  <header>
    <h1>FTP Server</h1>
    <p class="sub">
      Serve a folder over FTP for firmware loads, config backups and transfer tests. Logins,
      passive and active mode, access confined to the chosen folder.
    </p>
  </header>

  <p class="note">
    FTP is clear text: user names, passwords and files cross the network unencrypted. Use it on lab
    or trusted networks only, and stop the server when done.
  </p>

  <div class="folder">
    <button class="secondary" onclick={chooseFolder} disabled={ftp.running}>Choose folder</button>
    <span class="path mono">{ftp.root || "no folder chosen"}</span>
  </div>

  <div class="grid">
    <div class="field">
      <label for="ftp-bind">Listen on</label>
      <select id="ftp-bind" bind:value={ftp.bind} disabled={ftp.running}>
        <option value="">All IPv4 interfaces</option>
        {#each ftp.addresses as a (a.name + a.ip)}
          <option value={a.ip}>{a.ip} ({a.name})</option>
        {/each}
      </select>
    </div>
    <div class="field">
      <label for="ftp-ports">Control ports</label>
      <input id="ftp-ports" class="mono" bind:value={ftp.ports} use:selectOnFocus disabled={ftp.running} placeholder="port list, e.g. 21, 2121" />
    </div>
    <div class="field">
      <label for="ftp-access">Access</label>
      <select id="ftp-access" bind:value={ftp.access} disabled={ftp.running}>
        {#each accessKeys as k (k)}
          <option value={k}>{ACCESS_LABELS[k]}</option>
        {/each}
      </select>
    </div>
    <div class="field">
      <label for="ftp-user">User name</label>
      <input id="ftp-user" bind:value={ftp.username} disabled={ftp.running} placeholder="login name" autocomplete="off" spellcheck="false" />
    </div>
    <div class="field">
      <label for="ftp-pass">Password</label>
      <input id="ftp-pass" type="password" bind:value={ftp.password} disabled={ftp.running} placeholder="login password" autocomplete="new-password" />
    </div>
    <div class="field check">
      <label class="opt">
        <input type="checkbox" bind:checked={ftp.anonymous} disabled={ftp.running} /> Allow anonymous login
      </label>
    </div>
    <div class="field">
      <label for="ftp-pasv">Passive ports</label>
      <input id="ftp-pasv" class="mono" bind:value={ftp.passiveRange} use:selectOnFocus disabled={ftp.running} placeholder="range, e.g. 50000-50100" />
    </div>
    <div class="field">
      <label for="ftp-pasv-addr">Passive address (NAT)</label>
      <input id="ftp-pasv-addr" class="mono" bind:value={ftp.passiveAddress} disabled={ftp.running} placeholder="public IPv4 to advertise, optional" />
    </div>
    <div class="field">
      <label for="ftp-max-up">Max upload (MB, 0 = none)</label>
      <input id="ftp-max-up" class="mono" type="number" min="0" bind:value={ftp.maxUploadMb} use:selectOnFocus disabled={ftp.running} />
    </div>
    <div class="field">
      <label for="ftp-max-sess">Max sessions</label>
      <input id="ftp-max-sess" class="mono" type="number" min="1" max="200" bind:value={ftp.maxSessions} use:selectOnFocus disabled={ftp.running} />
    </div>
    <div class="field">
      <label for="ftp-idle">Idle timeout (s)</label>
      <input id="ftp-idle" class="mono" type="number" min="30" max="3600" bind:value={ftp.idleTimeoutSecs} use:selectOnFocus disabled={ftp.running} />
    </div>
    <div class="field action-cell">
      {#if ftp.running}
        <button class="action stop" onclick={stopServer}>Stop</button>
      {:else}
        <button class="action" onclick={startServer}>Start</button>
      {/if}
    </div>
  </div>

  {#if ftp.error}
    <div class="error mono">{ftp.error}</div>
    {#if ftp.error.toLowerCase().includes("permission")}
      <button class="small fallback" onclick={() => { ftp.ports = "2121"; ftp.error = ""; }}>
        Use port 2121 (no admin needed)
      </button>
    {/if}
  {/if}
  {#if ftp.status}
    <div class="status" class:live={ftp.running}>
      {#if ftp.running}<span class="pulse"></span>{/if}{ftp.status}
      {#if ftp.running}<span class="dim">, {ftp.sessions} session{ftp.sessions === 1 ? "" : "s"}</span>{/if}
    </div>
  {/if}

  {#if !ftp.running && ftp.anonymous && ftp.access !== "readOnly"}
    <p class="warn-note">
      Anonymous login with write access: anyone who can reach this port can upload files to the
      chosen folder.
    </p>
  {/if}

  <details class="examples" open={ftp.running}>
    <summary>Client commands for {target.host}:{target.port}</summary>
    <table>
      <tbody>
        {#each examples as ex (ex.label)}
          <tr><td class="dim">{ex.label}</td><td class="mono sel">{ex.cmd}</td></tr>
        {/each}
      </tbody>
    </table>
    <p class="hint">
      curl prompts for the password when given <span class="mono">--user</span>; leave it out for
      anonymous. Windows <span class="mono">ftp.exe</span> uses active mode: run
      <span class="mono">ftp</span>, then <span class="mono">open {target.host} {target.port}</span>.
    </p>
  </details>

  <div class="log-head">
    <h2>Activity</h2>
    <div class="log-actions">
      <button class="small" onclick={() => (ftp.rows = [])} disabled={ftp.rows.length === 0}>Clear</button>
      <ExportMenu
        name="ftp-activity"
        disabled={ftp.rows.length === 0}
        build={() =>
          buildFtpReport({
            listening: ftp.listening,
            root: ftp.ranRoot,
            access: ftp.ranAccess,
            user: ftp.ranUser,
            anonymous: ftp.ranAnonymous,
            passiveRange: ftp.ranPassive,
            rows: ftp.rows,
          })}
      />
    </div>
  </div>
  <div class="table-scroll">
    <table class="log">
      <thead>
        <tr><th>Time</th><th>Client</th><th>User</th><th>Event</th><th>Path</th><th>Size</th><th>Duration</th><th>Status</th></tr>
      </thead>
      <tbody>
        {#each ftp.rows as r (r.key)}
          <tr>
            <td class="mono dim">{fmtTime(r.time)}</td>
            <td class="mono dim">{r.client}</td>
            <td>{r.user}</td>
            <td>{r.event}</td>
            <td class="mono">{r.detail}</td>
            <td class="mono num">{fmtBytes(r.bytes)}</td>
            <td class="mono num">{fmtDuration(r.durationMs)}</td>
            <td>
              <span class="state {r.status}">{r.status === "active" ? "active" : r.status === "info" ? "info" : r.status === "ok" ? "ok" : r.status === "warn" ? "warning" : "failed"}</span>
              {#if r.message}<span class="msg">{r.message}</span>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if ftp.rows.length === 0}
      <p class="empty">
        {ftp.running ? "Waiting for clients..." : "Choose a folder, set a login, and Start."}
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

  .sub {
    margin: 0 0 0.75rem;
    color: var(--muted);
    font-size: 0.85rem;
  }

  .note {
    font-size: 0.8rem;
    border: 1px solid var(--border);
    border-left: 3px solid #b45309;
    border-radius: 6px;
    padding: 0.5rem 0.75rem;
    margin: 0 0 1rem;
    max-width: 760px;
  }

  .folder {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    margin-bottom: 0.9rem;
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
    align-items: end;
  }

  .field {
    display: flex;
    flex-direction: column;
  }

  .field.check {
    justify-content: flex-end;
  }

  label {
    font-size: 0.8rem;
    color: var(--muted);
    margin-bottom: 0.35rem;
  }

  .opt {
    display: flex;
    align-items: center;
    gap: 0.35rem;
    color: var(--fg);
    margin: 0 0 0.5rem;
    font-size: 0.85rem;
  }

  input:not([type="checkbox"]),
  select {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.6rem;
    color: var(--fg);
    font-size: 0.88rem;
    min-width: 0;
  }

  .mono {
    font-family: var(--mono);
  }

  .secondary {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.9rem;
    color: var(--fg);
    font-size: 0.85rem;
    cursor: pointer;
  }

  .secondary:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .action-cell {
    align-items: flex-end;
  }

  .action {
    background: var(--accent);
    border: 1px solid var(--accent);
    border-radius: 6px;
    padding: 0.5rem 1.4rem;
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

  .small {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.35rem 0.7rem;
    color: var(--fg);
    font-size: 0.8rem;
    cursor: pointer;
  }

  .small:disabled {
    opacity: 0.5;
    cursor: default;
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
    margin-bottom: 0.9rem;
    white-space: pre-wrap;
  }

  .status {
    font-size: 0.82rem;
    color: var(--muted);
    margin-bottom: 0.9rem;
    display: flex;
    align-items: center;
    gap: 0.4rem;
    flex-wrap: wrap;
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

  .warn-note {
    font-size: 0.78rem;
    color: var(--error-fg);
    margin: 0 0 0.9rem;
    max-width: 620px;
  }

  .examples {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.75rem;
    margin-bottom: 1rem;
    font-size: 0.82rem;
  }

  .examples summary {
    cursor: pointer;
    color: var(--muted);
  }

  .examples table {
    margin-top: 0.5rem;
    border-collapse: collapse;
  }

  .examples td {
    padding: 0.2rem 0.75rem 0.2rem 0;
  }

  .sel {
    user-select: text;
    -webkit-user-select: text;
    word-break: break-all;
  }

  .hint {
    color: var(--muted);
    font-size: 0.78rem;
    margin: 0.5rem 0 0.2rem;
  }

  .log-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 0.5rem;
  }

  .log-head h2 {
    font-size: 1rem;
    margin: 0;
  }

  .log-actions {
    display: flex;
    gap: 0.5rem;
    align-items: center;
  }

  .table-scroll {
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: auto;
    max-height: 50vh;
  }

  table.log {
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
  }

  .log td {
    padding: 0.3rem 0.6rem;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }

  .log tr:last-child td {
    border-bottom: none;
  }

  .dim {
    color: var(--muted);
  }

  .num {
    text-align: right;
    white-space: nowrap;
  }

  .state {
    font-size: 0.72rem;
    font-weight: 600;
    padding: 0.05rem 0.4rem;
    border-radius: 4px;
    color: #fff;
  }

  .state.active {
    background: #2563eb;
  }
  .state.ok {
    background: #15935a;
  }
  .state.fail {
    background: #c0392b;
  }
  .state.warn {
    background: #b45309;
  }
  .state.info {
    background: #6b7280;
  }

  .msg {
    margin-left: 0.35rem;
    color: var(--muted);
  }

  .empty {
    padding: 1.5rem;
    text-align: center;
    color: var(--muted);
    font-size: 0.85rem;
  }
</style>
