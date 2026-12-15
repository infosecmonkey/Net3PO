<script lang="ts">
  // Traffic Generator: generate test traffic toward or through a firewall,
  // or replay the client side of flows from a capture as real sessions.
  // Normal sockets only; nothing is sent until Start or Replay.
  import { Channel, invoke } from "@tauri-apps/api/core";
  import { open } from "@tauri-apps/plugin-dialog";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import { buildGenReport, buildReplayReport, bytes, clock, kindLabel } from "./report";
  import { clearAll, gen, KINDS, MAX_EVENTS, rep, type FlowResult, type FlowSummary, type GenEvent, type Kind } from "./state.svelte";

  type GenMsg =
    | ({ type: "event" } & Omit<GenEvent, "at">)
    | { type: "done"; elapsedMs: number; cancelled: boolean };
  type RepMsg =
    | { type: "started"; jobs: number }
    | ({ type: "flowDone" } & FlowResult)
    | { type: "done"; ok: number; failed: number; sent: number; received: number; elapsedMs: number; cancelled: boolean };

  let tab = $state<"generate" | "replay">("generate");
  let now = $state(Date.now());

  $effect(() => {
    if (!gen.running) return;
    const t = setInterval(() => (now = Date.now()), 500);
    return () => clearInterval(t);
  });

  const needsTarget = $derived(gen.kinds.some((k) => KINDS.find((x) => x.id === k)?.needsTarget));
  const elapsed = $derived(gen.startedAt ? Math.round(((gen.running ? now : gen.endedAt) - gen.startedAt) / 1000) : 0);
  const totals = $derived(Object.values(gen.stats).reduce((a, [ok, fail]) => [a[0] + ok, a[1] + fail], [0, 0]));

  function toggleKind(k: Kind) {
    gen.kinds = gen.kinds.includes(k) ? gen.kinds.filter((x) => x !== k) : [...gen.kinds, k];
  }

  async function start() {
    if (gen.running) return;
    gen.error = "";
    const config = {
      kinds: gen.kinds,
      target: gen.target.trim(),
      tcpPorts: gen.tcpPorts,
      udpPorts: gen.udpPorts,
      dnsServer: gen.dnsServer.trim(),
      domains: gen.domains,
      urls: gen.urls,
      durationSecs: Math.max(0, Math.floor(Number(gen.duration) || 0)),
      rate: Number(gen.rate) || 0,
      workers: Math.floor(Number(gen.workers) || 0),
      timeoutSecs: Math.floor(Number(gen.timeout) || 3),
      insecure: gen.insecure,
    };
    const runId = ++gen.runId;
    gen.events = [];
    gen.stats = {};
    gen.cancelled = false;
    gen.startedAt = Date.now();
    gen.endedAt = 0;
    gen.running = true;
    const ch = new Channel<GenMsg>();
    ch.onmessage = (m) => {
      if (runId !== gen.runId) return;
      if (m.type === "event") {
        const { type: _t, ...e } = m;
        gen.events.unshift({ ...e, at: Date.now() });
        if (gen.events.length > MAX_EVENTS) gen.events.length = MAX_EVENTS;
        const s = gen.stats[e.kind] ?? [0, 0];
        gen.stats[e.kind] = e.ok ? [s[0] + 1, s[1]] : [s[0], s[1] + 1];
      } else {
        gen.cancelled = m.cancelled;
        gen.endedAt = Date.now();
        gen.running = false;
      }
    };
    try {
      await invoke("traffic_generate", { runId, config, onEvent: ch });
    } catch (e) {
      gen.error = String(e);
    } finally {
      if (runId === gen.runId) {
        gen.running = false;
        if (!gen.endedAt) gen.endedAt = Date.now();
      }
    }
  }

  function stopGen() {
    void invoke("traffic_stop", { runId: gen.runId });
  }

  // Replay

  const shownFlows = $derived.by(() => {
    const q = rep.filter.trim().toLowerCase();
    if (!q) return rep.flows;
    return rep.flows.filter((f) => `${f.proto} ${f.client} ${f.server} ${f.service}`.toLowerCase().includes(q));
  });
  const flowById = $derived(new Map(rep.flows.map((f) => [f.id, f])));
  const allShownSelected = $derived(shownFlows.length > 0 && shownFlows.every((f) => rep.selected.includes(f.id)));

  async function openCapture() {
    const path = await open({
      multiple: false,
      title: "Open capture",
      filters: [{ name: "Captures", extensions: ["pcap", "pcapng", "cap", "dmp"] }, { name: "All files", extensions: ["*"] }],
    });
    if (typeof path !== "string") return;
    rep.error = "";
    rep.loading = true;
    try {
      const r = await invoke<{ format: string; packets: number; flows: FlowSummary[]; warnings: string[] }>("traffic_load_pcap", { path });
      rep.path = path;
      rep.format = r.format;
      rep.packets = r.packets;
      rep.flows = r.flows;
      rep.warnings = r.warnings;
      rep.selected = [];
      rep.results = [];
      rep.totals = null;
    } catch (e) {
      rep.error = String(e);
    } finally {
      rep.loading = false;
    }
  }

  function toggleFlow(id: number) {
    rep.selected = rep.selected.includes(id) ? rep.selected.filter((x) => x !== id) : [...rep.selected, id];
  }

  function toggleAllShown() {
    const ids = shownFlows.map((f) => f.id);
    rep.selected = allShownSelected
      ? rep.selected.filter((id) => !ids.includes(id))
      : [...new Set([...rep.selected, ...ids])];
  }

  async function replay() {
    if (rep.running) return;
    rep.error = "";
    const port = rep.targetPort.trim();
    const portNum = port ? Number(port) : null;
    if (portNum !== null && !(Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535)) {
      rep.error = "Port must be between 1 and 65535.";
      return;
    }
    const config = {
      flows: rep.selected,
      targetIp: rep.targetIp.trim(),
      targetPort: portNum,
      timing: rep.timing,
      speed: Number(rep.speed) || 1,
      maxGapMs: Math.max(0, Math.floor(Number(rep.maxGapMs) || 0)),
      waitReplies: rep.waitReplies,
      loops: Math.floor(Number(rep.loops) || 1),
      parallel: Math.floor(Number(rep.parallel) || 1),
      timeoutSecs: Math.floor(Number(rep.timeout) || 5),
    };
    const runId = ++rep.runId;
    rep.results = [];
    rep.totals = null;
    rep.jobs = 0;
    rep.startedAt = Date.now();
    rep.running = true;
    const ch = new Channel<RepMsg>();
    ch.onmessage = (m) => {
      if (runId !== rep.runId) return;
      if (m.type === "started") rep.jobs = m.jobs;
      else if (m.type === "flowDone") {
        const { type: _t, ...r } = m;
        rep.results.push(r);
      } else {
        const { type: _t, ...t } = m;
        rep.totals = t;
        rep.running = false;
      }
    };
    try {
      await invoke("traffic_replay", { runId, config, onEvent: ch });
    } catch (e) {
      rep.error = String(e);
    } finally {
      if (runId === rep.runId) rep.running = false;
    }
  }

  function stopReplay() {
    void invoke("traffic_stop", { runId: rep.runId });
  }

  function flowNotes(f: FlowSummary): string {
    const n = [];
    if (f.proto === "tcp" && !f.sawSyn) n.push("no handshake in capture");
    if (f.incomplete) n.push("incomplete");
    return n.join(", ");
  }
</script>

<div class="panel">
  <header>
    <h1>Traffic Generator</h1>
    <p class="sub">
      Generate test traffic toward or through a firewall, or replay flows from a capture as real
      sessions. Normal sockets, no admin rights.
    </p>
    <p class="warnline">Only send traffic to equipment you own or are authorized to test.</p>
  </header>

  <div class="tabs" role="tablist">
    <button role="tab" aria-selected={tab === "generate"} class:active={tab === "generate"} onclick={() => (tab = "generate")}>Generate</button>
    <button role="tab" aria-selected={tab === "replay"} class:active={tab === "replay"} onclick={() => (tab = "replay")}>Replay PCAP</button>
  </div>

  {#if tab === "generate"}
    <div class="kinds">
      {#each KINDS as k (k.id)}
        <label class="chip" class:on={gen.kinds.includes(k.id)}>
          <input type="checkbox" checked={gen.kinds.includes(k.id)} onchange={() => toggleKind(k.id)} disabled={gen.running} />
          {k.label}
        </label>
      {/each}
    </div>
    <p class="hint">TCP connects to random ports, UDP sends random datagrams, DNS queries A records, HTTP fetches URLs, ICMP pings (IPv4), EICAR downloads the anti-malware test file.</p>

    <div class="fields">
      <div class="field grow">
        <label for="tg-target">Target {needsTarget ? "" : "(not used by the selected types)"}</label>
        <input id="tg-target" class="mono" bind:value={gen.target} disabled={gen.running} spellcheck="false" autocapitalize="off" placeholder="host behind the firewall, or a firewall interface" />
      </div>
      <div class="field">
        <label for="tg-dns">DNS server</label>
        <input id="tg-dns" class="mono" bind:value={gen.dnsServer} disabled={gen.running} spellcheck="false" placeholder="8.8.8.8" />
      </div>
    </div>
    <div class="fields">
      <div class="field">
        <label for="tg-tcp">TCP ports</label>
        <input id="tg-tcp" class="mono" bind:value={gen.tcpPorts} disabled={gen.running} spellcheck="false" placeholder="20 common ports (22, 80, 443, 3389...)" />
      </div>
      <div class="field">
        <label for="tg-udp">UDP ports</label>
        <input id="tg-udp" class="mono" bind:value={gen.udpPorts} disabled={gen.running} spellcheck="false" placeholder="53, 69, 123, 161, 500, 514..." />
      </div>
    </div>
    <div class="fields">
      <div class="field">
        <label for="tg-dom">Domains (DNS)</label>
        <textarea id="tg-dom" class="mono" rows="3" bind:value={gen.domains} disabled={gen.running} spellcheck="false" placeholder="one per line; empty uses 12 common sites"></textarea>
      </div>
      <div class="field">
        <label for="tg-url">URLs (HTTP)</label>
        <textarea id="tg-url" class="mono" rows="3" bind:value={gen.urls} disabled={gen.running} spellcheck="false" placeholder="one per line; empty uses 10 common sites"></textarea>
      </div>
    </div>
    <div class="fields">
      <div class="field small">
        <label for="tg-dur">Duration (s)</label>
        <input id="tg-dur" class="mono" type="number" min="0" max="86400" bind:value={gen.duration} disabled={gen.running} use:selectOnFocus title="0 runs until Stop" />
      </div>
      <div class="field small">
        <label for="tg-rate">Rate (/s)</label>
        <input id="tg-rate" class="mono" type="number" min="0.1" max="100" step="0.1" bind:value={gen.rate} disabled={gen.running} use:selectOnFocus />
      </div>
      <div class="field small">
        <label for="tg-w">Workers</label>
        <input id="tg-w" class="mono" type="number" min="1" max="16" bind:value={gen.workers} disabled={gen.running} use:selectOnFocus />
      </div>
      <div class="field small">
        <label for="tg-to">Timeout (s)</label>
        <input id="tg-to" class="mono" type="number" min="1" max="30" bind:value={gen.timeout} disabled={gen.running} use:selectOnFocus />
      </div>
      <label class="check"><input type="checkbox" bind:checked={gen.insecure} disabled={gen.running} /> Skip TLS verification (SSL deep inspection with an untrusted CA)</label>
    </div>

    <div class="actions">
      {#if gen.running}
        <button class="run" onclick={stopGen}>Stop</button>
      {:else}
        <button class="run" onclick={start} disabled={!gen.kinds.length}>Start</button>
      {/if}
      <button class="second" onclick={clearAll} disabled={gen.running || rep.running || rep.loading} title="Clear both forms, the log and the loaded capture">Clear all</button>
      {#if gen.startedAt}
        <span class="muted small">
          {gen.running ? "Running" : gen.cancelled ? "Stopped" : "Finished"}, {elapsed} s{gen.running && gen.duration > 0 ? ` of ${gen.duration}` : ""}, {totals[0] + totals[1]} events
        </span>
      {/if}
      <span class="spacer"></span>
      {#if gen.events.length && !gen.running}
        <ExportMenu
          build={() => buildGenReport({ target: gen.target, kinds: gen.kinds, rate: gen.rate, workers: gen.workers, startedAt: gen.startedAt, endedAt: gen.endedAt, stats: gen.stats, events: gen.events })}
          name="traffic-generator"
        />
      {/if}
    </div>
    {#if gen.error}<div class="error mono">{gen.error}</div>{/if}

    {#if Object.keys(gen.stats).length}
      <table class="grid stats">
        <thead><tr><th>Type</th><th class="num">OK</th><th class="num">Failed</th></tr></thead>
        <tbody>
          {#each Object.entries(gen.stats) as [k, [ok, fail]] (k)}
            <tr><td>{kindLabel(k)}</td><td class="num ok">{ok}</td><td class="num" class:bad={fail > 0}>{fail}</td></tr>
          {/each}
          <tr class="total"><td>Total</td><td class="num">{totals[0]}</td><td class="num">{totals[1]}</td></tr>
        </tbody>
      </table>
    {/if}

    {#if gen.events.length}
      <div class="log">
        <table class="grid">
          <thead><tr><th>Time</th><th>Type</th><th>Target</th><th>Result</th><th class="num">ms</th></tr></thead>
          <tbody>
            {#each gen.events.slice(0, 300) as e, i (i)}
              <tr>
                <td class="mono">{clock(e.at)}</td>
                <td>{kindLabel(e.kind)}</td>
                <td class="mono cut" title={e.target}>{e.target}</td>
                <td class:ok={e.ok} class:bad={!e.ok} title={e.detail}>{e.detail}</td>
                <td class="num mono">{e.ms}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if gen.events.length > 300}<p class="hint">Showing the newest 300 of {gen.events.length}. Export includes up to 1,000.</p>{/if}
    {/if}
  {:else}
    <div class="actions">
      <button class="second" onclick={openCapture} disabled={rep.loading || rep.running}>{rep.loading ? "Reading..." : "Open capture..."}</button>
      {#if rep.path}
        <span class="muted small mono" title={rep.path}>{rep.path.split(/[\\/]/).pop()}: {rep.format}, {rep.packets} packets, {rep.flows.length} replayable flows</span>
      {/if}
      <span class="spacer"></span>
      <button class="second" onclick={clearAll} disabled={gen.running || rep.running || rep.loading} title="Clear both forms, the log and the loaded capture">Clear all</button>
    </div>
    {#each rep.warnings as w (w)}<div class="warnbox">{w}</div>{/each}
    <p class="hint">
      Replay re-sends what each client sent, over new TCP connections and UDP sockets, so the
      firewall sees real sessions. Server replies are counted, not checked. Captured headers
      (TTL, flags, options) are not reproduced.
    </p>

    {#if rep.flows.length}
      <div class="fields">
        <div class="field grow">
          <label for="rp-f">Filter flows</label>
          <input id="rp-f" class="mono" bind:value={rep.filter} spellcheck="false" placeholder="address, port, protocol or service" />
        </div>
      </div>
      <div class="flows">
        <table class="grid">
          <thead>
            <tr>
              <th><input type="checkbox" checked={allShownSelected} onchange={toggleAllShown} aria-label="Select all shown" /></th>
              <th>Proto</th><th>Client</th><th>Server</th><th>Service</th><th class="num">Client sent</th><th class="num">Server sent</th><th class="num">Duration</th><th>Notes</th>
            </tr>
          </thead>
          <tbody>
            {#each shownFlows.slice(0, 1000) as f (f.id)}
              <tr class:sel={rep.selected.includes(f.id)} onclick={() => toggleFlow(f.id)}>
                <td><input type="checkbox" checked={rep.selected.includes(f.id)} onclick={(e) => e.stopPropagation()} onchange={() => toggleFlow(f.id)} aria-label={`Select flow ${f.id}`} /></td>
                <td>{f.proto.toUpperCase()}</td>
                <td class="mono">{f.client}</td>
                <td class="mono">{f.server}</td>
                <td>{f.service}</td>
                <td class="num mono">{bytes(f.toServerBytes)}</td>
                <td class="num mono">{bytes(f.toClientBytes)}</td>
                <td class="num mono">{(f.durationMs / 1000).toFixed(1)} s</td>
                <td class="muted small">{flowNotes(f)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if shownFlows.length > 1000}<p class="hint">Showing the first 1,000 of {shownFlows.length}; filter to narrow them down.</p>{/if}

      <div class="fields">
        <div class="field">
          <label for="rp-ip">Send to IP</label>
          <input id="rp-ip" class="mono" bind:value={rep.targetIp} disabled={rep.running} spellcheck="false" placeholder="captured server address" />
        </div>
        <div class="field small">
          <label for="rp-port">Port</label>
          <input id="rp-port" class="mono" bind:value={rep.targetPort} disabled={rep.running} inputmode="numeric" placeholder="captured" />
        </div>
        <div class="field">
          <label for="rp-tim">Timing</label>
          <select id="rp-tim" bind:value={rep.timing} disabled={rep.running}>
            <option value="original">Captured gaps</option>
            <option value="fast">As fast as possible</option>
          </select>
        </div>
        {#if rep.timing === "original"}
          <div class="field small">
            <label for="rp-sp">Speed (x)</label>
            <input id="rp-sp" class="mono" type="number" min="0.1" max="100" step="0.1" bind:value={rep.speed} disabled={rep.running} use:selectOnFocus />
          </div>
          <div class="field small">
            <label for="rp-gap">Max gap (ms)</label>
            <input id="rp-gap" class="mono" type="number" min="0" bind:value={rep.maxGapMs} disabled={rep.running} use:selectOnFocus title="Longest pause between chunks; 0 keeps captured gaps" />
          </div>
        {/if}
      </div>
      <div class="fields">
        <div class="field small">
          <label for="rp-l">Loops</label>
          <input id="rp-l" class="mono" type="number" min="1" max="100" bind:value={rep.loops} disabled={rep.running} use:selectOnFocus />
        </div>
        <div class="field small">
          <label for="rp-p">Parallel</label>
          <input id="rp-p" class="mono" type="number" min="1" max="16" bind:value={rep.parallel} disabled={rep.running} use:selectOnFocus />
        </div>
        <div class="field small">
          <label for="rp-to">Timeout (s)</label>
          <input id="rp-to" class="mono" type="number" min="1" max="30" bind:value={rep.timeout} disabled={rep.running} use:selectOnFocus />
        </div>
        <label class="check"><input type="checkbox" bind:checked={rep.waitReplies} disabled={rep.running} /> Wait for the server where the capture had a reply</label>
      </div>

      <div class="actions">
        {#if rep.running}
          <button class="run" onclick={stopReplay}>Stop</button>
          <span class="muted small">{rep.results.length} of {rep.jobs} flows</span>
        {:else}
          <button class="run" onclick={replay} disabled={!rep.selected.length}>Replay {rep.selected.length || ""} flow{rep.selected.length === 1 ? "" : "s"}</button>
        {/if}
        {#if rep.totals}
          <span class="muted small">
            {rep.totals.ok} OK, {rep.totals.failed} failed{rep.totals.cancelled ? " (stopped)" : ""}; sent {bytes(rep.totals.sent)}, received {bytes(rep.totals.received)} in {(rep.totals.elapsedMs / 1000).toFixed(1)} s
          </span>
        {/if}
        <span class="spacer"></span>
        {#if rep.results.length && !rep.running}
          <ExportMenu
            build={() => buildReplayReport({ path: rep.path, flows: rep.flows, results: rep.results, totals: rep.totals, targetIp: rep.targetIp, targetPort: rep.targetPort, timing: rep.timing, speed: rep.speed, loops: rep.loops, startedAt: rep.startedAt })}
            name="pcap-replay"
          />
        {/if}
      </div>
    {/if}
    {#if rep.error}<div class="error mono">{rep.error}</div>{/if}

    {#if rep.results.length}
      <div class="log">
        <table class="grid">
          <thead><tr><th>Round</th><th>Flow</th><th>Sent to</th><th>Result</th><th class="num">Sent</th><th class="num">Received</th><th class="num">ms</th></tr></thead>
          <tbody>
            {#each rep.results.slice(-500).reverse() as r, i (i)}
              {@const f = flowById.get(r.flow)}
              <tr>
                <td class="num">{r.round}</td>
                <td class="mono cut" title={f ? `${f.client} -> ${f.server}` : ""}>{f ? `${f.proto.toUpperCase()} ${f.client}` : `#${r.flow}`}</td>
                <td class="mono">{r.target}</td>
                <td class:ok={r.ok} class:bad={!r.ok} title={r.detail}>{r.ok ? "OK" : "Failed"}: {r.detail}</td>
                <td class="num mono">{bytes(r.sent)}</td>
                <td class="num mono">{bytes(r.received)}</td>
                <td class="num mono">{r.ms}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
  {/if}
</div>

<style>
  .panel {
    --st-ok: #2ea043;
    --st-bad: #d1453b;
    padding: 1.5rem 2rem;
    max-width: 1100px;
  }

  header h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }

  .sub {
    margin: 0 0 0.3rem;
    color: var(--muted);
    font-size: 0.85rem;
  }

  .warnline {
    margin: 0 0 1rem;
    font-size: 0.78rem;
    color: var(--st-warn, #c69026);
  }

  .tabs {
    display: flex;
    gap: 0.25rem;
    border-bottom: 1px solid var(--border);
    margin-bottom: 1rem;
  }

  .tabs button {
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    padding: 0.4rem 0.8rem;
    font-size: 0.85rem;
    cursor: pointer;
  }

  .tabs button.active {
    color: var(--fg);
    border-bottom-color: var(--accent);
  }

  .kinds {
    display: flex;
    flex-wrap: wrap;
    gap: 0.4rem;
  }

  .chip {
    display: inline-flex;
    align-items: center;
    gap: 0.35rem;
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 0.25rem 0.7rem;
    font-size: 0.82rem;
    cursor: pointer;
    color: var(--fg);
  }

  .chip.on {
    border-color: var(--accent);
  }

  .chip input {
    width: auto;
    margin: 0;
  }

  .fields {
    display: flex;
    flex-wrap: wrap;
    gap: 0.9rem;
    margin-bottom: 0.7rem;
    align-items: flex-end;
  }

  .field {
    display: flex;
    flex-direction: column;
    flex: 1 1 200px;
  }

  .field.grow {
    flex: 3 1 280px;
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
  select,
  textarea {
    width: 100%;
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.6rem;
    color: var(--fg);
    font-size: 0.86rem;
  }

  textarea {
    font-size: 0.78rem;
    resize: vertical;
  }

  input:focus,
  select:focus,
  textarea:focus {
    outline: none;
    border-color: var(--accent);
  }

  .check {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    color: var(--fg);
    margin-bottom: 0.6rem;
  }

  .check input {
    width: auto;
  }

  .mono {
    font-family: var(--mono);
  }

  .hint {
    font-size: 0.74rem;
    color: var(--muted);
    margin: 0.4rem 0 0.8rem;
  }

  .muted {
    color: var(--muted);
  }

  .small {
    font-size: 0.8rem;
  }

  .actions {
    display: flex;
    align-items: center;
    gap: 0.6rem;
    margin: 0.6rem 0 1rem;
    min-width: 0;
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

  .run:disabled,
  .second:disabled {
    opacity: 0.6;
    cursor: default;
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

  .warnbox {
    border-left: 3px solid #b7791f;
    padding: 0.35rem 0.7rem;
    font-size: 0.8rem;
    margin-bottom: 0.6rem;
  }

  table.grid {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.8rem;
  }

  table.grid th {
    text-align: left;
    color: var(--muted);
    font-weight: 500;
    border-bottom: 1px solid var(--border);
    padding: 0.3rem 0.5rem;
    position: sticky;
    top: 0;
    background: var(--bg);
  }

  table.grid td {
    padding: 0.25rem 0.5rem;
    border-bottom: 1px solid var(--border);
  }

  table.grid input {
    width: auto;
  }

  table.stats {
    width: auto;
    min-width: 18rem;
    margin-bottom: 1rem;
  }

  tr.total td {
    font-weight: 600;
  }

  .num {
    text-align: right;
  }

  .ok {
    color: var(--st-ok);
  }

  .bad {
    color: var(--st-bad);
  }

  .cut {
    max-width: 22rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .log,
  .flows {
    max-height: 40vh;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: 6px;
    margin-bottom: 0.8rem;
  }

  .flows tbody tr {
    cursor: pointer;
  }

  tr.sel td {
    background: var(--active-bg, var(--hover));
  }
</style>
