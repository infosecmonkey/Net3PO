<script lang="ts">
  import { onMount } from "svelte";
  import { invoke, Channel } from "@tauri-apps/api/core";
  import { open, save, ask } from "@tauri-apps/plugin-dialog";
  import type { SftpdEvent, SftpdHostKey, SftpdLocalAddr } from "$lib/tools/types";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";

  type Mode = "readOnly" | "writeOnly" | "readWrite";

  let ports = $state("2222");
  let bind = $state("");
  let root = $state("");
  let mode = $state<Mode>("readWrite");
  let user = $state("");
  let password = $state("");
  let showPassword = $state(false);
  let maxFileMb = $state(4096);
  let idleSecs = $state(300);
  let sessionMinutes = $state(60);
  let maxSessions = $state(4);

  let addrs = $state<SftpdLocalAddr[]>([]);
  let hostKey = $state<SftpdHostKey | null>(null);
  let keyError = $state("");

  let running = $state(false);
  let error = $state("");
  let status = $state("");
  let serverId = 0;

  interface Row {
    key: number;
    time: string;
    client: string;
    event: string;
    detail: string;
    bytes: number | null;
    state: "ok" | "fail" | "active" | "info";
    message: string;
  }

  let rows = $state<Row[]>([]);
  // A client hammering logins cannot grow the table forever.
  const MAX_ROWS = 1000;
  let nextKey = 1;
  const clients = new Map<number, string>();
  const transferRows = new Map<number, number>();

  onMount(() => {
    invoke<SftpdLocalAddr[]>("sftpd_local_addrs")
      .then((a) => (addrs = a))
      .catch(() => {});
    invoke<SftpdHostKey>("sftpd_host_key")
      .then((k) => (hostKey = k))
      .catch((e) => (keyError = String(e)));
  });

  function now(): string {
    return new Date().toLocaleTimeString([], { hour12: false });
  }

  function addRow(r: Omit<Row, "key" | "time">): number {
    const key = nextKey++;
    rows = [{ key, time: now(), ...r }, ...rows].slice(0, MAX_ROWS);
    return key;
  }

  function patchRow(key: number, patch: Partial<Row>) {
    const i = rows.findIndex((r) => r.key === key);
    if (i >= 0) rows[i] = { ...rows[i], ...patch };
  }

  function clientOf(session: number): string {
    return clients.get(session) ?? `session ${session}`;
  }

  function onEvent(ev: SftpdEvent) {
    switch (ev.type) {
      case "started":
        status = `Listening on ${ev.listeners.join(", ")} (${ev.mode}), serving ${ev.root}`;
        if (hostKey) hostKey = { ...hostKey, fingerprint: ev.fingerprint };
        break;
      case "connected":
        clients.set(ev.session, ev.client);
        addRow({ client: ev.client, event: "connect", detail: `to ${ev.listener}`, bytes: null, state: "info", message: "" });
        break;
      case "refused":
        addRow({ client: ev.client, event: "refused", detail: "", bytes: null, state: "fail", message: ev.message });
        break;
      case "auth":
        addRow({
          client: clientOf(ev.session),
          event: ev.ok ? "login" : "login failed",
          detail: `user ${ev.user} (${ev.method})`,
          bytes: null,
          state: ev.ok ? "ok" : "fail",
          message: ev.message,
        });
        break;
      case "transferStart": {
        const up = ev.direction === "upload";
        const key = addRow({
          client: clientOf(ev.session),
          event: `${ev.protocol} ${up ? "upload" : "download"}`,
          detail: ev.file,
          bytes: 0,
          state: "active",
          message: "",
        });
        transferRows.set(ev.id, key);
        break;
      }
      case "transferProgress": {
        const key = transferRows.get(ev.id);
        if (key !== undefined) patchRow(key, { bytes: ev.bytes });
        break;
      }
      case "transferEnd": {
        const key = transferRows.get(ev.id);
        if (key !== undefined) {
          patchRow(key, {
            bytes: ev.bytes,
            state: ev.ok ? "ok" : "fail",
            message: ev.ok ? `${ev.message} in ${fmtDuration(ev.millis)}${rate(ev.bytes, ev.millis)}` : ev.message,
          });
          transferRows.delete(ev.id);
        }
        break;
      }
      case "action":
        addRow({ client: clientOf(ev.session), event: ev.ok ? "action" : "denied", detail: ev.message, bytes: null, state: ev.ok ? "ok" : "fail", message: "" });
        break;
      case "disconnected":
        addRow({ client: clientOf(ev.session), event: "disconnect", detail: "", bytes: null, state: "info", message: ev.reason });
        clients.delete(ev.session);
        break;
      case "stopped":
        status = "Stopped.";
        break;
    }
  }

  async function chooseFolder() {
    try {
      const picked = await open({ directory: true, multiple: false });
      if (typeof picked === "string") root = picked;
    } catch (e) {
      error = String(e);
    }
  }

  async function start() {
    if (root.trim().length === 0) {
      error = "Choose a folder to serve first.";
      return;
    }
    if (user.trim().length === 0 || password.length === 0) {
      error = "Set a user name and password for clients to log in with.";
      return;
    }
    error = "";
    rows = [];
    clients.clear();
    transferRows.clear();
    running = true;
    serverId = Math.floor(Math.random() * 0x7fffffff);
    const channel = new Channel<SftpdEvent>();
    channel.onmessage = onEvent;
    try {
      await invoke("sftpd_start", {
        serverId,
        config: {
          ports,
          bind,
          root,
          mode,
          user,
          password,
          maxFileMb: Number(maxFileMb),
          idleSecs: Number(idleSecs),
          sessionMinutes: Number(sessionMinutes),
          maxSessions: Number(maxSessions),
        },
        onEvent: channel,
      });
    } catch (e) {
      error = String(e);
      status = "";
    } finally {
      running = false;
    }
  }

  async function stop() {
    try {
      await invoke("sftpd_stop", { serverId });
    } catch {
      // ignore
    }
  }

  async function regenerate() {
    const ok = await ask(
      "Generate a new host key? Clients that saved the old key will warn that it changed and refuse to connect until you remove the old entry.",
      { title: "Regenerate host key", kind: "warning" },
    );
    if (!ok) return;
    try {
      hostKey = await invoke<SftpdHostKey>("sftpd_regenerate_key");
      keyError = "";
    } catch (e) {
      keyError = String(e);
    }
  }

  function generatePassword() {
    // No look-alike characters, so it can be typed on a device console.
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
    const buf = new Uint32Array(16);
    crypto.getRandomValues(buf);
    password = Array.from(buf, (n) => chars[n % chars.length]).join("");
    showPassword = true;
  }

  async function exportLog() {
    try {
      const path = await save({
        defaultPath: "sftp-server-log.txt",
        filters: [{ name: "Text", extensions: ["txt", "log"] }],
      });
      if (typeof path !== "string") return;
      const lines = [...rows].reverse().map((r) =>
        [r.time, r.client, r.event, r.detail, r.bytes === null ? "" : String(r.bytes), r.state, r.message].join("\t"),
      );
      const contents = ["time\tclient\tevent\tdetail\tbytes\tstatus\tmessage", ...lines].join("\n") + "\n";
      await invoke("sftpd_save_log", { path, contents });
    } catch (e) {
      error = String(e);
    }
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // ignore
    }
  }

  function fmtBytes(n: number): string {
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
    return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
  }

  function fmtDuration(ms: number): string {
    return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`;
  }

  function rate(bytes: number, ms: number): string {
    if (ms < 200 || bytes === 0) return "";
    return `, ${fmtBytes((bytes * 1000) / ms)}/s`;
  }

  // Client command examples for the first port and a reachable address.
  let firstPort = $derived.by(() => {
    const p = ports.split(/[\s,]+/).find((t) => /^\d+$/.test(t));
    return p ?? "2222";
  });
  let has22 = $derived(ports.split(/[\s,]+/).includes("22"));
  let hostIp = $derived.by(() => {
    if (bind) return bind;
    const v4 = addrs.find((a) => !a.ip.includes(":") && !a.ip.startsWith("127."));
    return v4?.ip ?? "<this computer's IP>";
  });
  let hostFmt = $derived(hostIp.includes(":") ? `[${hostIp}]` : hostIp);
  let userShown = $derived(user.trim() || "<user>");
  let commands = $derived.by(() => {
    const pp = firstPort === "22" ? "" : `-P ${firstPort} `;
    const lp = firstPort === "22" ? "" : `-p ${firstPort} `;
    const list: { label: string; cmd: string }[] = [
      { label: "Upload (OpenSSH scp)", cmd: `scp ${pp}file.cfg ${userShown}@${hostFmt}:/` },
      { label: "Download (OpenSSH scp)", cmd: `scp ${pp}${userShown}@${hostFmt}:/file.cfg .` },
      { label: "Force the legacy SCP protocol (OpenSSH 9+)", cmd: `scp -O ${pp}file.cfg ${userShown}@${hostFmt}:/` },
      { label: "Interactive SFTP", cmd: `sftp ${pp}${userShown}@${hostFmt}` },
      { label: "Check the host key", cmd: `ssh-keyscan ${lp}-t ed25519 ${hostIp} | ssh-keygen -lf -` },
    ];
    if (has22) {
      list.push(
        { label: "Cisco IOS (port 22)", cmd: `copy running-config scp://${userShown}@${hostIp}/running-config.txt` },
        { label: "PAN-OS (port 22)", cmd: `scp export configuration from running-config.xml to ${userShown}@${hostIp}:/` },
      );
    }
    return list;
  });
</script>

<div class="panel">
  <header>
    <h1>SFTP Server</h1>
    <p class="sub">
      Temporary SFTP and SCP server so a firewall, switch or router can copy configs, captures and
      images to or from this computer. Password login, access confined to the chosen folder.
    </p>
  </header>

  <div class="folder">
    <button class="secondary" onclick={chooseFolder} disabled={running}>Choose folder</button>
    <span class="path mono">{root || "no folder chosen"}</span>
  </div>

  <div class="grid">
    <div class="field">
      <label for="ports">Ports</label>
      <input id="ports" class="mono" bind:value={ports} disabled={running} spellcheck="false" placeholder="port list, comma separated" use:selectOnFocus />
    </div>
    <div class="field">
      <label for="bind">Listen on</label>
      <select id="bind" bind:value={bind} disabled={running}>
        <option value="">All interfaces</option>
        {#each addrs as a (a.name + a.ip)}
          <option value={a.ip}>{a.ip} ({a.name})</option>
        {/each}
      </select>
    </div>
    <div class="field">
      <label for="mode">Access</label>
      <select id="mode" bind:value={mode} disabled={running}>
        <option value="readWrite">Read + write</option>
        <option value="readOnly">Read-only (downloads)</option>
        <option value="writeOnly">Write-only (uploads, no listing)</option>
      </select>
    </div>
    <div class="field">
      <label for="user">User name</label>
      <input id="user" class="mono" bind:value={user} disabled={running} spellcheck="false" autocomplete="off" placeholder="login for clients" />
    </div>
    <div class="field wide">
      <label for="pw">Password</label>
      <div class="pwrow">
        <input id="pw" class="mono" type={showPassword ? "text" : "password"} bind:value={password} disabled={running} spellcheck="false" autocomplete="new-password" placeholder="password for clients" />
        <button class="small" onclick={() => (showPassword = !showPassword)} type="button">{showPassword ? "Hide" : "Show"}</button>
        <button class="small" onclick={generatePassword} disabled={running} type="button">Generate</button>
      </div>
    </div>
  </div>

  <div class="grid limits">
    <div class="field">
      <label for="maxmb">Max file size (MB)</label>
      <input id="maxmb" type="number" min="1" bind:value={maxFileMb} disabled={running} use:selectOnFocus />
    </div>
    <div class="field">
      <label for="idle">Idle timeout (s)</label>
      <input id="idle" type="number" min="10" bind:value={idleSecs} disabled={running} use:selectOnFocus />
    </div>
    <div class="field">
      <label for="slimit">Session limit (min, 0 = none)</label>
      <input id="slimit" type="number" min="0" bind:value={sessionMinutes} disabled={running} use:selectOnFocus />
    </div>
    <div class="field">
      <label for="maxs">Max sessions</label>
      <input id="maxs" type="number" min="1" max="64" bind:value={maxSessions} disabled={running} use:selectOnFocus />
    </div>
    {#if running}
      <button class="action stop" onclick={stop}>Stop</button>
    {:else}
      <button class="action" onclick={start}>Start</button>
    {/if}
  </div>

  <div class="hostkey">
    <span class="label">Host key (Ed25519)</span>
    {#if hostKey}
      <span class="mono fp">{hostKey.fingerprint}</span>
      <button class="small" onclick={() => hostKey && copy(hostKey.fingerprint)}>Copy</button>
    {:else if !keyError}
      <span class="dim">loading...</span>
    {/if}
    <button class="small" onclick={regenerate} disabled={running}>Regenerate</button>
  </div>
  {#if keyError}
    <div class="error mono">{keyError}</div>
  {/if}

  {#if error}
    <div class="error mono">{error}</div>
    {#if error.toLowerCase().includes("permission denied")}
      <button class="small fallback" onclick={() => { ports = "2222"; error = ""; }}>Use port 2222 (no extra rights needed)</button>
    {/if}
  {/if}
  {#if status}
    <div class="status" class:live={running}>
      {#if running}<span class="pulse"></span>{/if}{status}
    </div>
  {/if}

  {#if mode !== "readOnly" && !running}
    <p class="warn-note">
      Uploads are on: anyone who can reach these ports and knows the login can create or replace
      files in the chosen folder{mode === "readWrite" ? ", and delete or rename them" : ""}.
    </p>
  {/if}

  <details class="cmds">
    <summary>Client commands</summary>
    <ul>
      {#each commands as c (c.label)}
        <li>
          <span class="clabel">{c.label}</span>
          <code class="mono">{c.cmd}</code>
          <button class="small" onclick={() => copy(c.cmd)}>Copy</button>
        </li>
      {/each}
    </ul>
    {#if !has22}
      <p class="dim note">Many devices only connect to port 22. Add 22 to the port list for device examples.</p>
    {/if}
  </details>

  <div class="logbar">
    <span class="dim">{rows.length} events</span>
    <button class="small" onclick={exportLog} disabled={rows.length === 0}>Export</button>
    <button class="small" onclick={() => (rows = [])} disabled={rows.length === 0}>Clear</button>
  </div>
  <div class="table-scroll">
    <table>
      <thead>
        <tr><th>Time</th><th>Client</th><th>Event</th><th>Detail</th><th>Size</th><th>Status</th></tr>
      </thead>
      <tbody>
        {#each rows as r (r.key)}
          <tr>
            <td class="mono dim">{r.time}</td>
            <td class="mono dim">{r.client}</td>
            <td>{r.event}</td>
            <td class="mono detail">{r.detail}</td>
            <td class="mono num">{r.bytes === null ? "" : fmtBytes(r.bytes)}</td>
            <td>
              {#if r.state === "info"}
                <span class="dim">{r.message}</span>
              {:else}
                <span class="state {r.state}">{r.state === "active" ? "active" : r.state === "ok" ? "ok" : "failed"}</span>
                {#if r.message}<span class="msg">{r.message}</span>{/if}
              {/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
    {#if rows.length === 0}
      <p class="empty">
        {running ? "Waiting for connections..." : "Choose a folder, set a login and Start, then copy from the device."}
      </p>
    {/if}
  </div>
</div>

<style>
  .panel {
    padding: 1.5rem 2rem;
    max-width: 1000px;
  }

  header h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }

  .sub {
    margin: 0 0 1.25rem;
    color: var(--muted);
    font-size: 0.85rem;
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
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: 0.9rem;
    margin-bottom: 0.9rem;
  }

  .field {
    display: flex;
    flex-direction: column;
  }

  label,
  .label {
    font-size: 0.8rem;
    color: var(--muted);
    margin-bottom: 0.35rem;
  }

  input,
  select {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.6rem;
    color: var(--fg);
    font-size: 0.9rem;
  }

  #ports {
    width: 10rem;
  }

  #user {
    width: 10rem;
  }

  #pw {
    width: 12rem;
  }

  input[type="number"] {
    width: 7rem;
  }

  .pwrow {
    display: flex;
    gap: 0.4rem;
    align-items: center;
  }

  .mono {
    font-family: var(--mono);
  }

  .dim {
    color: var(--muted);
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

  .secondary:disabled,
  .small:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .action {
    margin-left: auto;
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

  .small {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.4rem 0.7rem;
    color: var(--fg);
    font-size: 0.8rem;
    cursor: pointer;
  }

  .hostkey {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.6rem;
    margin-bottom: 0.9rem;
  }

  .hostkey .label {
    margin: 0;
  }

  .fp {
    font-size: 0.82rem;
    word-break: break-all;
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
    word-break: break-all;
  }

  .status.live {
    color: var(--fg);
  }

  .pulse {
    flex: none;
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
    max-width: 680px;
  }

  .cmds {
    margin-bottom: 0.9rem;
    font-size: 0.85rem;
  }

  .cmds summary {
    cursor: pointer;
    color: var(--fg);
    margin-bottom: 0.4rem;
  }

  .cmds ul {
    list-style: none;
    padding: 0;
    margin: 0;
    display: flex;
    flex-direction: column;
    gap: 0.35rem;
  }

  .cmds li {
    display: grid;
    grid-template-columns: 16rem 1fr auto;
    gap: 0.6rem;
    align-items: center;
  }

  .clabel {
    color: var(--muted);
    font-size: 0.8rem;
  }

  .cmds code {
    font-size: 0.8rem;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 0.25rem 0.45rem;
    word-break: break-all;
    user-select: text;
  }

  .note {
    font-size: 0.78rem;
    margin: 0.4rem 0 0;
  }

  .logbar {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    margin-bottom: 0.4rem;
    font-size: 0.8rem;
  }

  .logbar .dim {
    margin-right: auto;
  }

  .table-scroll {
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: auto;
    max-height: 50vh;
  }

  table {
    border-collapse: collapse;
    width: 100%;
    font-size: 0.82rem;
  }

  th {
    text-align: left;
    color: var(--muted);
    font-weight: 500;
    padding: 0.4rem 0.75rem;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }

  td {
    padding: 0.35rem 0.75rem;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }

  tr:last-child td {
    border-bottom: none;
  }

  .detail {
    word-break: break-all;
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
    margin-right: 0.35rem;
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

  .msg {
    font-size: 0.78rem;
    color: var(--muted);
  }

  .empty {
    padding: 1.5rem;
    text-align: center;
    color: var(--muted);
    font-size: 0.85rem;
  }
</style>
