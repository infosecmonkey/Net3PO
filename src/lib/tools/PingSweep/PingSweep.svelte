<script lang="ts">
  import { receive } from "$lib/sendto/sendto.svelte";
  // Ping Sweep: find which IPs are in use (nmap -sn) with ICMP echo, TCP
  // connect and the neighbor table, or send one broadcast echo and list
  // every responder. State lives in state.svelte.ts.
  import { Channel, invoke } from "@tauri-apps/api/core";
  import { onMount } from "svelte";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import { buildPingSweepReport } from "./report";
  import { clearAll, compareIp, sweep, type HostResult, type SweepEvent, type SweepInfo } from "./state.svelte";

  /** Rows drawn in the table; the export always has them all. */
  const MAX_ROWS = 2000;

  let info = $state<SweepInfo | null>(null);
  let count = $state<number | null>(null);
  let countTimer: ReturnType<typeof setTimeout> | undefined;

  onMount(() => {
    invoke<SweepInfo>("ping_sweep_info")
      .then((i) => {
        info = i;
        if (!i.broadcastSupported && sweep.mode === "broadcast") sweep.mode = "sweep";
      })
      .catch(() => {});
  });

  // Live target count for the size warning.
  $effect(() => {
    const t = sweep.targets;
    clearTimeout(countTimer);
    if (!t.trim() || sweep.mode !== "sweep") {
      count = null;
      return;
    }
    countTimer = setTimeout(() => {
      invoke<number>("ping_sweep_count", { targets: t })
        .then((n) => (count = n))
        .catch(() => (count = null));
    }, 300);
  });

  function parsePorts(text: string): number[] | string {
    const out: number[] = [];
    for (const tok of text.split(/[\s,]+/).filter(Boolean)) {
      const n = Number(tok);
      if (!Number.isInteger(n) || n < 1 || n > 65535) return `'${tok}' is not a port`;
      if (!out.includes(n)) out.push(n);
    }
    if (out.length > 8) return "at most 8 TCP ports";
    return out;
  }

  function methodsText(): string {
    if (sweep.ranMode === "broadcast") return ["ICMP echo to broadcast", sweep.arp && "ARP table", sweep.rdns && "reverse DNS"].filter(Boolean).join(", ");
    return [
      sweep.icmp && "ICMP echo",
      sweep.tcp && `TCP connect ${sweep.tcpPorts}`,
      sweep.arp && "ARP table",
      sweep.rdns && "reverse DNS",
    ]
      .filter(Boolean)
      .join(", ");
  }

  function onEvent(ev: SweepEvent) {
    switch (ev.type) {
      case "started":
        sweep.total = ev.total;
        sweep.icmpMethod = ev.icmpMethod;
        sweep.broadcastAddr = ev.broadcast ?? "";
        break;
      case "hosts": {
        const m = new Map(sweep.rows);
        for (const h of ev.hosts) m.set(h.ip, h);
        sweep.rows = m;
        if (sweep.ranMode === "broadcast") sweep.up = [...m.values()].filter((r) => r.up).length;
        break;
      }
      case "progress":
        sweep.done = ev.done;
        sweep.total = ev.total;
        sweep.up = ev.up;
        break;
      case "phase":
        sweep.phase = ev.phase;
        break;
      case "done":
        sweep.summary = ev;
        sweep.up = ev.up;
        sweep.phase = "";
        break;
    }
  }

  async function start() {
    sweep.error = "";
    const target = sweep.targets.trim();
    if (!target) {
      sweep.error = sweep.mode === "sweep" ? "Enter a subnet, range or list of IPs." : "Enter a subnet (CIDR) or broadcast address.";
      return;
    }
    let ports: number[] = [];
    if (sweep.mode === "sweep") {
      if (sweep.tcp) {
        const p = parsePorts(sweep.tcpPorts);
        if (typeof p === "string") {
          sweep.error = p;
          return;
        }
        ports = p;
      }
      if (!sweep.icmp && ports.length === 0) {
        sweep.error = "Turn on ICMP echo or TCP connect.";
        return;
      }
    }
    sweep.rows = new Map();
    sweep.done = 0;
    sweep.total = 0;
    sweep.up = 0;
    sweep.summary = null;
    sweep.phase = "";
    sweep.ranTargets = target;
    sweep.ranMode = sweep.mode;
    sweep.broadcastAddr = "";
    sweep.runId = Math.floor(Math.random() * 0x7fffffff);
    sweep.running = true;
    const ch = new Channel<SweepEvent>();
    ch.onmessage = onEvent;
    try {
      if (sweep.mode === "sweep") {
        await invoke("ping_sweep", {
          id: sweep.runId,
          req: {
            targets: target,
            icmp: sweep.icmp,
            tcpPorts: ports,
            arp: sweep.arp,
            rdns: sweep.rdns,
            concurrency: sweep.concurrency,
            timeoutMs: sweep.timeoutMs,
            retries: sweep.retries,
          },
          onEvent: ch,
        });
      } else {
        await invoke("ping_broadcast", {
          id: sweep.runId,
          req: { target, waitMs: sweep.waitMs, arp: sweep.arp, rdns: sweep.rdns },
          onEvent: ch,
        });
      }
    } catch (e) {
      sweep.error = String(e);
    } finally {
      sweep.running = false;
      sweep.phase = "";
    }
  }

  function cancel() {
    void invoke("ping_sweep_cancel", { id: sweep.runId });
  }

  const sorted = $derived([...sweep.rows.values()].sort((a, b) => compareIp(a.ip, b.ip)));
  const visible = $derived(sweep.onlyUp ? sorted.filter((r) => r.up) : sorted);
  const pct = $derived(sweep.total > 0 ? Math.round((sweep.done / sweep.total) * 100) : 0);
  const phaseText: Record<string, string> = {
    probing: "Probing hosts",
    listening: "Listening for replies",
    neighbors: "Reading the ARP / neighbor table",
    dns: "Looking up hostnames",
  };

  function rowsForExport(): HostResult[] {
    return sorted;
  }

  // Send To: a network or address to sweep; the user starts it.
  receive("ping-sweep", (v) => {
    if (sweep.running) return;
    sweep.mode = "sweep";
    sweep.targets = v.value;
  });
</script>

<div class="panel">
  <header>
    <h1>Ping Sweep</h1>
    <p class="sub">
      Find the IPs in use on a subnet, like <span class="mono">nmap -sn</span>, without admin rights. Only
      sweep networks you are authorized to test.
    </p>
  </header>

  <div class="modes" role="tablist">
    <button role="tab" class:active={sweep.mode === "sweep"} aria-selected={sweep.mode === "sweep"} disabled={sweep.running} onclick={() => (sweep.mode = "sweep")}>Sweep</button>
    <button
      role="tab"
      class:active={sweep.mode === "broadcast"}
      aria-selected={sweep.mode === "broadcast"}
      disabled={sweep.running || (info !== null && !info.broadcastSupported)}
      title={info && !info.broadcastSupported ? info.broadcastReason : ""}
      onclick={() => (sweep.mode = "broadcast")}>Broadcast ping</button>
  </div>
  {#if info && !info.broadcastSupported}
    <p class="hint">Broadcast ping unavailable: {info.broadcastReason}</p>
  {/if}

  <div class="field">
    <label for="ps-targets">{sweep.mode === "sweep" ? "Subnet, range or list" : "Subnet (CIDR) or broadcast address"}</label>
    <input
      id="ps-targets"
      class="mono"
      bind:value={sweep.targets}
      disabled={sweep.running}
      spellcheck="false"
      autocapitalize="off"
      placeholder={sweep.mode === "sweep" ? "10.0.0.0/24, 10.0.1.1-50, 10.0.2.1-10.0.2.20, 10.0.3.5" : "10.0.0.0/24 or 10.0.0.255"}
      onkeydown={(e) => e.key === "Enter" && !sweep.running && start()}
    />
    {#if sweep.mode === "sweep" && count !== null}
      <span class="small" class:warn={info !== null && count > info.warnHosts}>
        {count.toLocaleString()} address{count === 1 ? "" : "es"}{info !== null && count > info.warnHosts ? ": a large sweep; it may take a while and trip IDS alerts" : ""}
      </span>
    {/if}
  </div>

  {#if sweep.mode === "sweep"}
    <div class="row">
      <label class="check"><input type="checkbox" bind:checked={sweep.icmp} disabled={sweep.running} /> ICMP echo</label>
      <label class="check"><input type="checkbox" bind:checked={sweep.tcp} disabled={sweep.running} /> TCP connect</label>
      <input class="mono ports" bind:value={sweep.tcpPorts} disabled={sweep.running || !sweep.tcp} use:selectOnFocus aria-label="TCP ports" />
      <label class="check"><input type="checkbox" bind:checked={sweep.arp} disabled={sweep.running} /> ARP table</label>
      <label class="check"><input type="checkbox" bind:checked={sweep.rdns} disabled={sweep.running} /> Reverse DNS</label>
    </div>
    <div class="row">
      <label class="inline">Parallel <input class="num mono" type="number" min="1" max="256" bind:value={sweep.concurrency} use:selectOnFocus disabled={sweep.running} /></label>
      <label class="inline">Timeout (ms) <input class="num mono" type="number" min="100" max="10000" bind:value={sweep.timeoutMs} use:selectOnFocus disabled={sweep.running} /></label>
      <label class="inline">Retries <input class="num mono" type="number" min="0" max="5" bind:value={sweep.retries} use:selectOnFocus disabled={sweep.running} /></label>
      <span class="spacer"></span>
      {#if sweep.running}
        <button class="second" onclick={cancel}>Cancel</button>
      {:else}
        <button class="run" onclick={start}>Sweep</button>
      {/if}
      <button class="second" onclick={clearAll} disabled={sweep.running} title="Clear the form and the results">Clear all</button>
    </div>
    <p class="hint">
      A host is up if it answers ICMP echo, accepts a TCP connection, or refuses one (a RST proves it is
      there). After the sweep the OS ARP / neighbor table adds MAC and vendor for hosts on your local
      segment, and marks hosts up that answered ARP but blocked the probes (entries may include recently
      cached hosts).{sweep.icmpMethod ? ` ICMP: ${sweep.icmpMethod}.` : ""}
    </p>
  {:else}
    <div class="row">
      <label class="inline">Listen (ms) <input class="num mono" type="number" min="500" max="10000" bind:value={sweep.waitMs} use:selectOnFocus disabled={sweep.running} /></label>
      <label class="check"><input type="checkbox" bind:checked={sweep.arp} disabled={sweep.running} /> ARP table</label>
      <label class="check"><input type="checkbox" bind:checked={sweep.rdns} disabled={sweep.running} /> Reverse DNS</label>
      <span class="spacer"></span>
      {#if sweep.running}
        <button class="second" onclick={cancel}>Cancel</button>
      {:else}
        <button class="run" onclick={start}>Send</button>
      {/if}
      <button class="second" onclick={clearAll} disabled={sweep.running} title="Clear the form and the results">Clear all</button>
    </div>
    <p class="hint">
      Sends one ICMP echo to the subnet broadcast address and lists every host that replies. Many hosts
      ignore broadcast echo (Windows always, Linux by default, most firewalls), so the sweep finds more.
      With a CIDR, ARP-table hosts in that subnet are added too.
    </p>
  {/if}

  {#if sweep.error}<div class="error mono">{sweep.error}</div>{/if}

  {#if sweep.running || sweep.summary}
    <div class="progress">
      {#if sweep.ranMode === "sweep"}
        <div class="bar"><div class="fill" style="width: {pct}%"></div></div>
      {/if}
      <div class="pline small muted">
        {#if sweep.ranMode === "sweep"}
          {sweep.done.toLocaleString()} / {sweep.total.toLocaleString()} probed · {sweep.up} up
        {:else}
          Echo sent to {sweep.broadcastAddr || "..."} · {sweep.up} answered
        {/if}
        {#if sweep.phase} · {phaseText[sweep.phase] ?? sweep.phase}{/if}
      </div>
    </div>
  {/if}

  {#if sweep.summary}
    <div class="summary">
      <strong>
        {#if sweep.ranMode === "sweep"}
          {sweep.summary.up} host{sweep.summary.up === 1 ? "" : "s"} up of {sweep.summary.total.toLocaleString()}
        {:else}
          {sweep.summary.up} host{sweep.summary.up === 1 ? "" : "s"} answered
        {/if}
      </strong>
      <span class="muted small">{sweep.summary.cancelled ? "Cancelled" : "Done"} in {(sweep.summary.elapsedMs / 1000).toFixed(1)} s</span>
      <span class="spacer"></span>
      {#if sweep.ranMode === "sweep"}
        <label class="check small"><input type="checkbox" bind:checked={sweep.onlyUp} /> Show only up</label>
      {/if}
      <ExportMenu
        build={() =>
          buildPingSweepReport({
            mode: sweep.ranMode,
            targets: sweep.ranTargets,
            broadcastAddr: sweep.broadcastAddr,
            methods: methodsText(),
            rows: rowsForExport(),
            summary: sweep.summary,
          })}
        name={`ping-sweep-${sweep.ranTargets}`}
      />
    </div>
    {#each sweep.summary.notes as n (n)}<p class="hint">{n}</p>{/each}
  {/if}

  {#if visible.length}
    <div class="table-scroll">
      <table>
        <thead>
          <tr><th>IP</th><th>Status</th><th>Answered by</th><th>RTT</th><th>MAC</th><th>Vendor</th><th>Hostname</th></tr>
        </thead>
        <tbody>
          {#each visible.slice(0, MAX_ROWS) as r (r.ip)}
            <tr class:down={!r.up}>
              <td class="mono">{r.ip}</td>
              <td><span class="dot" class:up={r.up}></span>{r.up ? "up" : "no answer"}</td>
              <td class="mono">{r.method}</td>
              <td class="mono">{r.rttMs === null ? "" : `${r.rttMs.toFixed(1)} ms`}</td>
              <td class="mono">{r.mac}</td>
              <td>{r.vendor}</td>
              <td class="mono">{r.hostname}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if visible.length > MAX_ROWS}
      <p class="hint">Showing the first {MAX_ROWS.toLocaleString()} of {visible.length.toLocaleString()} rows; the export has them all.</p>
    {/if}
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

  .modes {
    display: inline-flex;
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: hidden;
    margin-bottom: 0.8rem;
  }

  .modes button {
    background: var(--input-bg);
    border: none;
    color: var(--fg);
    padding: 0.35rem 0.9rem;
    font-size: 0.82rem;
    cursor: pointer;
  }

  .modes button.active {
    background: var(--accent);
    color: var(--accent-fg);
  }

  .modes button:disabled:not(.active) {
    color: var(--muted);
    cursor: default;
  }

  .field {
    display: flex;
    flex-direction: column;
    gap: 0.3rem;
    margin-bottom: 0.7rem;
  }

  label {
    font-size: 0.78rem;
    color: var(--muted);
  }

  input {
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.42rem 0.6rem;
    color: var(--fg);
    font-size: 0.86rem;
  }

  input:focus {
    outline: none;
    border-color: var(--accent);
  }

  input[type="checkbox"] {
    padding: 0;
  }

  .mono {
    font-family: var(--mono);
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.6rem 1rem;
    margin-bottom: 0.6rem;
  }

  .check {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    color: var(--fg);
    font-size: 0.82rem;
  }

  .inline {
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
  }

  .num {
    width: 5.5rem;
  }

  .ports {
    width: 8rem;
  }

  .spacer {
    flex: 1;
  }

  .run {
    background: var(--accent);
    border: 1px solid var(--accent);
    border-radius: 6px;
    padding: 0.45rem 1.2rem;
    color: var(--accent-fg);
    font-weight: 600;
    font-size: 0.85rem;
    cursor: pointer;
  }

  .second {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 1rem;
    color: var(--fg);
    font-size: 0.85rem;
    cursor: pointer;
  }

  .hint {
    font-size: 0.74rem;
    color: var(--muted);
    margin: 0.2rem 0 0.8rem;
  }

  .small {
    font-size: 0.76rem;
  }

  .muted {
    color: var(--muted);
  }

  .warn {
    color: #b7791f;
  }

  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-size: 0.82rem;
    margin: 0.6rem 0;
    white-space: pre-wrap;
  }

  .progress {
    margin: 0.6rem 0;
  }

  .bar {
    height: 6px;
    background: var(--hover);
    border-radius: 3px;
    overflow: hidden;
  }

  .fill {
    height: 100%;
    background: var(--accent);
    transition: width 0.2s ease;
  }

  .pline {
    margin-top: 0.3rem;
  }

  .summary {
    display: flex;
    align-items: center;
    gap: 0.8rem;
    margin: 0.6rem 0;
  }

  .table-scroll {
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: auto;
    max-height: 60vh;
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
    background: var(--sidebar-bg);
    white-space: nowrap;
  }

  td {
    padding: 0.25rem 0.6rem;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }

  tr:last-child td {
    border-bottom: none;
  }

  tr.down td {
    color: var(--muted);
  }

  .dot {
    display: inline-block;
    width: 0.5rem;
    height: 0.5rem;
    border-radius: 50%;
    background: var(--border);
    margin-right: 0.4rem;
  }

  .dot.up {
    background: #15935a;
  }
</style>
