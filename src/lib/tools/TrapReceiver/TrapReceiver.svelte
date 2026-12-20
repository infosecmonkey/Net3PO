<script lang="ts">
  import { invoke } from "@tauri-apps/api/core";
  import { open } from "@tauri-apps/plugin-dialog";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import type { NetInterface } from "$lib/tools/types";
  import { buildTrapReport } from "./report";
  import {
    AUTH_PROTOS,
    PRIV_PROTOS,
    addUser,
    clearRows,
    fmtUptime,
    hostOf,
    matchesFilter,
    removeUser,
    sendTestTrap,
    startReceiver,
    stopReceiver,
    trap,
    trapLabel,
  } from "./state.svelte";

  let interfaces = $state<NetInterface[]>([]);
  let mibTotal = $state(0);
  let filter = $state("");
  let problemsOnly = $state(false);
  let openKey = $state<number | null>(null);
  let showUsers = $state(trap.users.length > 0);
  let testSent = $state(false);

  $effect(() => {
    invoke<NetInterface[]>("dhcp_interfaces")
      .then((l) => (interfaces = l))
      .catch(() => {});
    invoke<{ total: number }>("snmp_mib_info")
      .then((i) => (mibTotal = i.total))
      .catch(() => {});
  });

  const shown = $derived(
    trap.rows.filter((r) => (!problemsOnly || !r.record.ok) && matchesFilter(r, filter.trim())).slice(0, 500),
  );

  async function loadMib() {
    try {
      const path = await open({
        multiple: false,
        filters: [
          { name: "MIB", extensions: ["mib", "txt", "my"] },
          { name: "All files", extensions: ["*"] },
        ],
      });
      if (typeof path !== "string") return;
      const info = await invoke<{ total: number }>("snmp_load_mib", { path });
      mibTotal = info.total;
    } catch (e) {
      trap.error = String(e);
    }
  }

  async function test() {
    testSent = false;
    await sendTestTrap();
    if (!trap.error) {
      testSent = true;
      setTimeout(() => (testSent = false), 2500);
    }
  }

  function fmtTime(ms: number): string {
    return new Date(ms).toLocaleTimeString();
  }
</script>

<div class="panel">
  <header>
    <h1>SNMP Trap Receiver</h1>
    <p class="sub">
      Collect SNMP v1, v2c and v3 traps and v2c informs on a UDP port. Rejected traps are listed
      too, with the reason: wrong community, unknown v3 user, wrong password or cipher.
    </p>
  </header>

  <div class="grid">
    <div class="field small">
      <label for="tr-port">UDP port</label>
      <input id="tr-port" type="number" min="1" max="65535" bind:value={trap.port} disabled={trap.running} use:selectOnFocus />
    </div>
    <div class="field grow">
      <label for="tr-comm">Accepted communities (v1/v2c)</label>
      <input
        id="tr-comm"
        type="password"
        class="mono"
        bind:value={trap.communities}
        disabled={trap.running}
        spellcheck="false"
        autocomplete="off"
        placeholder="Any community (comma separated to restrict)"
      />
    </div>
  </div>

  <div class="users">
    <button class="disclose" onclick={() => (showUsers = !showUsers)}>
      {showUsers ? "Hide" : "Show"} SNMPv3 users ({trap.users.length})
    </button>
    {#if showUsers}
      {#each trap.users as u (u.id)}
        <div class="user-row">
          <input class="mono uname" bind:value={u.name} placeholder="Username" disabled={trap.running} spellcheck="false" aria-label="Username" />
          <select bind:value={u.authProtocol} disabled={trap.running} aria-label="Auth protocol">
            {#each AUTH_PROTOS as a (a)}<option value={a}>{a === "none" ? "no auth" : a.toUpperCase()}</option>{/each}
          </select>
          <input type="password" bind:value={u.authPassword} placeholder="Auth password" disabled={trap.running || u.authProtocol === "none"} aria-label="Auth password" />
          <select bind:value={u.privProtocol} disabled={trap.running || u.authProtocol === "none"} aria-label="Privacy protocol">
            {#each PRIV_PROTOS as p (p)}<option value={p}>{p === "none" ? "no privacy" : p.toUpperCase()}</option>{/each}
          </select>
          <input
            type="password"
            bind:value={u.privPassword}
            placeholder="Privacy password"
            disabled={trap.running || u.authProtocol === "none" || u.privProtocol === "none"}
            aria-label="Privacy password"
          />
          <button class="icon" onclick={() => removeUser(u.id)} disabled={trap.running} title="Remove user" aria-label="Remove user">x</button>
        </div>
      {/each}
      <div class="row tight">
        <button class="secondary" onclick={addUser} disabled={trap.running}>Add user</button>
        <span class="muted note">
          The sender's engine ID is read from each trap, so only the user is needed. Passwords stay in
          memory and are never saved.
        </span>
      </div>
    {/if}
  </div>

  <div class="row">
    {#if trap.running}
      <button class="action stop" onclick={stopReceiver}>Stop</button>
      <button class="secondary" onclick={test}>Send test trap</button>
      {#if testSent}<span class="muted small">Sent to 127.0.0.1:{trap.port}</span>{/if}
    {:else}
      <button class="action" onclick={startReceiver}>Start</button>
    {/if}
    <button class="secondary" onclick={loadMib}>Load MIB</button>
    <span class="muted small">{mibTotal} names (shared with SNMP Walk)</span>
  </div>

  {#if trap.status}
    <div class="status mono">
      {trap.status}{trap.running ? "..." : ""}
      {#if trap.running && interfaces.length}
        <span class="muted">Point devices at {interfaces.map((i) => i.ip).join(", ")}, port {trap.port}.</span>
      {/if}
    </div>
  {/if}
  {#if trap.error}
    <div class="error mono">
      {trap.error}
      {#if /permission|below 1024/i.test(trap.error) && trap.port !== 1162}
        <div><button class="secondary fix" onclick={() => { trap.port = 1162; trap.error = ""; void startReceiver(); }}>Use port 1162 (no admin needed)</button></div>
      {/if}
    </div>
  {/if}
  {#each trap.warnings as w (w)}<div class="warn">{w}</div>{/each}

  {#if trap.rows.length > 0}
    <div class="summary">
      <span><b>{trap.received}</b> received</span>
      {#if trap.rejected}<span class="bad"><b>{trap.rejected}</b> rejected</span>{/if}
      <label class="check"><input type="checkbox" bind:checked={problemsOnly} /> Problems only</label>
      <input class="filter" placeholder="Filter: source, trap, user, varbind" bind:value={filter} spellcheck="false" />
      <button class="secondary" onclick={clearRows}>Clear</button>
      <ExportMenu build={() => buildTrapReport(trap.port, trap.rows)} name="snmp-traps" />
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Time</th><th>Source</th><th>Ver</th><th>Community / user</th><th>Trap</th><th>Uptime</th><th>Varbinds</th><th>Status</th></tr>
        </thead>
        <tbody>
          {#each shown as row (row.key)}
            {@const r = row.record}
            <tr class="main" class:rej={!r.ok} onclick={() => (openKey = openKey === row.key ? null : row.key)}>
              <td class="dim">{fmtTime(row.atMs)}</td>
              <td class="mono">{hostOf(row.source)}</td>
              <td class="mono">{r.version}{r.kind === "inform" ? " inform" : ""}</td>
              <td class="mono">{r.version === "v3" ? r.user : r.community}</td>
              <td class="mono trapname" title={r.trapOid}>{trapLabel(r)}</td>
              <td class="mono dim">{fmtUptime(r.uptime)}</td>
              <td class="mono dim">{r.varbinds.length}</td>
              <td>
                {#if r.ok}<span class="badge ok">{r.acked ? "acked" : "ok"}</span>{:else}<span class="badge bad" title={r.problem}>rejected</span>{/if}
              </td>
            </tr>
            {#if openKey === row.key}
              <tr class="detail">
                <td colspan="8">
                  {#if r.problem}<div class="problem">{r.problem}</div>{/if}
                  <div class="kv">
                    <span><span class="k">Source</span> <span class="mono">{row.source}</span></span>
                    {#if r.trapOid}<span><span class="k">Trap OID</span> <span class="mono">{r.trapOid}</span></span>{/if}
                    {#if r.version === "v1"}
                      <span><span class="k">Enterprise</span> <span class="mono">{r.enterprise}</span></span>
                      <span><span class="k">Agent</span> <span class="mono">{r.agentAddr}</span></span>
                      <span><span class="k">Generic / specific</span> <span class="mono">{r.genericTrap} / {r.specificTrap}</span></span>
                    {/if}
                    {#if r.version === "v3"}
                      <span><span class="k">Level</span> <span class="mono">{r.securityLevel}</span></span>
                      <span><span class="k">Engine ID</span> <span class="mono">{r.engineId}</span></span>
                    {/if}
                  </div>
                  {#if r.varbinds.length}
                    <table class="vb">
                      <tbody>
                        {#each r.varbinds as v, i (i)}
                          <tr>
                            <td class="mono" title={v.oid}>{v.name}</td>
                            <td class="dim">{v.valueType}</td>
                            <td class="mono">{v.value}</td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  {/if}
                </td>
              </tr>
            {/if}
          {/each}
        </tbody>
      </table>
    </div>
    {#if shown.length === 0}<p class="muted small">No trap matches the filter.</p>{/if}
    {#if trap.rows.length > 500 && shown.length === 500}<p class="muted small">Showing the newest 500; export for all {trap.rows.length}.</p>{/if}
  {:else if trap.running}
    <p class="muted small">Waiting for traps. Use Send test trap to check the listener.</p>
  {/if}
</div>

<style>
  .panel {
    --st-ok: #2ea043;
    --st-bad: #d1453b;
    --st-warn: #c69026;
    padding: 1.5rem 2rem 2rem;
    box-sizing: border-box;
    width: 100%;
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

  .grid {
    display: flex;
    flex-wrap: wrap;
    gap: 0.75rem;
    margin-bottom: 0.75rem;
  }

  .field {
    display: flex;
    flex-direction: column;
    flex: 1 1 130px;
  }

  .field.small {
    flex: 0 1 110px;
  }

  .field.grow {
    flex: 3 1 280px;
  }

  label {
    font-size: 0.78rem;
    color: var(--muted);
    margin-bottom: 0.3rem;
  }

  input:not([type="checkbox"]),
  select {
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.55rem;
    color: var(--fg);
    font-size: 0.85rem;
    min-width: 0;
  }

  .field input {
    width: 100%;
  }

  input:focus,
  select:focus {
    outline: none;
    border-color: var(--accent);
  }

  input:disabled,
  select:disabled {
    opacity: 0.55;
  }

  .mono {
    font-family: var(--mono);
  }

  .users {
    margin-bottom: 0.6rem;
  }

  .disclose {
    background: none;
    border: none;
    color: var(--accent);
    padding: 0;
    font-size: 0.82rem;
    cursor: pointer;
    margin-bottom: 0.4rem;
  }

  .user-row {
    display: grid;
    grid-template-columns: 1.2fr 0.8fr 1.2fr 0.9fr 1.2fr auto;
    gap: 0.4rem;
    margin-bottom: 0.4rem;
  }

  .icon {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--muted);
    padding: 0 0.6rem;
    cursor: pointer;
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.6rem;
    margin: 0.3rem 0 0.8rem;
  }

  .row.tight {
    margin: 0.2rem 0 0.4rem;
  }

  .note {
    font-size: 0.76rem;
  }

  .action {
    background: var(--accent);
    border: 1px solid var(--accent);
    border-radius: 6px;
    padding: 0.5rem 1.3rem;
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

  .secondary {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.9rem;
    color: var(--fg);
    font-size: 0.82rem;
    cursor: pointer;
  }

  .secondary:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .muted,
  .dim {
    color: var(--muted);
  }

  .small {
    font-size: 0.78rem;
  }

  .status {
    font-size: 0.8rem;
    margin-bottom: 0.7rem;
    display: flex;
    flex-wrap: wrap;
    gap: 0.6rem;
  }

  .fix {
    margin-top: 0.5rem;
    font-family: inherit;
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

  .warn {
    border: 1px solid var(--st-warn);
    border-left-width: 3px;
    border-radius: 6px;
    padding: 0.45rem 0.7rem;
    font-size: 0.8rem;
    margin-bottom: 0.6rem;
  }

  .summary {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.9rem;
    font-size: 0.85rem;
    margin: 0.2rem 0 0.7rem;
  }

  .summary .bad {
    color: var(--st-bad);
  }

  label.check {
    display: flex;
    align-items: center;
    gap: 0.35rem;
    margin: 0;
    color: var(--fg);
    font-size: 0.82rem;
  }

  .filter {
    flex: 1 1 200px;
    max-width: 320px;
    margin-left: auto;
  }

  .table-wrap {
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: clip;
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
    position: sticky;
    top: 0;
    z-index: 1;
    background: var(--sidebar-bg);
    white-space: nowrap;
  }

  td {
    padding: 0.3rem 0.6rem;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
    word-break: break-word;
  }

  tr.main {
    cursor: pointer;
  }

  tr.main:hover td {
    background: color-mix(in srgb, var(--accent) 6%, transparent);
  }

  tr.rej td {
    background: color-mix(in srgb, var(--st-bad) 6%, transparent);
  }

  td.trapname {
    font-weight: 600;
  }

  tr.detail td {
    background: var(--input-bg);
    padding: 0.5rem 0.8rem 0.7rem;
  }

  .problem {
    color: var(--st-bad);
    font-weight: 600;
    margin-bottom: 0.4rem;
  }

  .kv {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3rem 1.2rem;
    margin-bottom: 0.4rem;
  }

  .k {
    color: var(--muted);
  }

  table.vb td {
    border-bottom: none;
    border-top: 1px solid var(--border);
    padding: 0.2rem 0.6rem 0.2rem 0;
  }

  .badge {
    display: inline-block;
    border: 1px solid;
    border-radius: 3px;
    padding: 0 0.35rem;
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }

  .badge.ok {
    color: var(--st-ok);
  }

  .badge.bad {
    color: var(--st-bad);
    font-weight: 700;
  }
</style>
