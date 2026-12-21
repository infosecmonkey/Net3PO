<script lang="ts">
  // Speed Test: latency, jitter, download, upload and latency under load
  // (bufferbloat) against public servers or your own, with history, a
  // repeat schedule and expected-speed flags.
  import { invoke } from "@tauri-apps/api/core";
  import { confirm, save } from "@tauri-apps/plugin-dialog";
  import { onDestroy, onMount } from "svelte";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import { loadCollection, saveCollection } from "$lib/store";
  import { sendTo } from "$lib/sendto/sendto.svelte";
  import {
    buildHistoryReport,
    buildReport,
    DEFAULT_SETTINGS,
    EXPECT_RATIO,
    flags,
    fmtMbps,
    fmtMs,
    fmtTime,
    gradeNote,
    historyCsv,
    historyJson,
    PRESETS,
    resultGrade,
    type CustomServer,
    type Server,
    type Settings,
  } from "./model";
  import { live, loadHistory, runOnce, saveHistory, startRepeat, stopRepeat, stopRun, type RunOpts } from "./runner.svelte";

  interface LocalAddress {
    name: string;
    ip: string;
  }

  let builtin = $state<Server[]>([]);
  let libre = $state<Server[]>([]);
  let libreBusy = $state(false);
  let custom = $state<CustomServer[]>([]);
  let resolved = $state<Record<string, Server>>({});
  let addresses = $state<LocalAddress[]>([]);
  let s = $state<Settings>({ ...DEFAULT_SETTINGS });
  let loaded = false;
  let error = $state("");
  let message = $state("");
  let everyMin = $state<number | null>(null);
  let times = $state<number | null>(null);
  let now = $state(Date.now());
  let clock: ReturnType<typeof setInterval> | null = null;

  // Server editor.
  let editing = $state<CustomServer | null>(null);
  let editError = $state("");

  const MLAB = "mlab";
  const selectedCustom = $derived(custom.find((c) => c.id === s.serverId) ?? null);
  const isIperf = $derived(selectedCustom?.kind === "iperf");
  const isMlab = $derived(s.serverId === MLAB);
  const groups = $derived.by(() => {
    const g = new Map<string, Server[]>();
    for (const x of [...builtin, ...libre]) {
      if (!g.has(x.group)) g.set(x.group, []);
      g.get(x.group)!.push(x);
    }
    return [...g.entries()];
  });
  const preset = $derived(PRESETS.find((p) => p.id === s.preset) ?? PRESETS[0]);
  const seconds = $derived(s.preset === "custom" ? s.seconds : preset.seconds);
  const streams = $derived(s.preset === "custom" ? s.streams : preset.streams);
  const capMb = $derived(s.preset === "custom" ? s.capMb : preset.capMb);
  const r = $derived(live.result);
  const grade = $derived(r ? resultGrade(r) : "");
  const resultFlags = $derived(r ? flags(r, s.expectedDown, s.expectedUp) : []);
  const history = $derived([...live.history].reverse());

  onMount(async () => {
    try {
      builtin = await invoke<Server[]>("speed_builtin");
      addresses = await invoke<LocalAddress[]>("ftp_local_addresses");
      const st = (await loadCollection<Settings>("speedtest_settings")).items[0];
      if (st) s = { ...DEFAULT_SETTINGS, ...st };
      custom = (await loadCollection<CustomServer>("speedtest_servers")).items;
      for (const c of custom) await resolve(c);
      if (s.includeLibrespeed) void loadLibre();
      await loadHistory();
    } catch (e) {
      error = String(e);
    }
    loaded = true;
    clock = setInterval(() => (now = Date.now()), 1000);
  });
  onDestroy(() => {
    if (clock) clearInterval(clock);
  });

  $effect(() => {
    const snap = $state.snapshot(s);
    if (loaded) void saveCollection("speedtest_settings", [snap]).catch(() => {});
  });

  async function resolve(c: CustomServer) {
    if (c.kind === "iperf") return;
    try {
      resolved[c.id] = await invoke<Server>("speed_custom", { server: c });
    } catch {
      delete resolved[c.id];
    }
  }

  async function loadLibre() {
    libreBusy = true;
    try {
      libre = await invoke<Server[]>("speed_librespeed");
      s.includeLibrespeed = true;
    } catch (e) {
      error = `LibreSpeed list: ${e}`;
    } finally {
      libreBusy = false;
    }
  }

  function serversFor(): Server[] | null {
    if (s.serverId === "auto") return [...builtin.filter((x) => x.kind !== "mlab"), ...libre];
    const b = [...builtin, ...libre].find((x) => x.id === s.serverId);
    if (b) return [b];
    const c = resolved[s.serverId];
    return c ? [c] : null;
  }

  function opts(): RunOpts | null {
    const list = serversFor();
    if (!list?.length) {
      error = "Pick a server.";
      return null;
    }
    return { servers: list, seconds, streams, capMb, sourceIp: s.sourceIp, expectedDown: s.expectedDown, expectedUp: s.expectedUp };
  }

  async function start() {
    error = "";
    message = "";
    const o = opts();
    if (o) await runOnce(o);
  }

  function schedule() {
    error = "";
    const every = Math.round(everyMin ?? 0);
    const n = Math.round(times ?? 0);
    if (every < 1 || every > 1440) return void (error = "Repeat every 1 to 1440 minutes.");
    if (n < 2 || n > 288) return void (error = "Repeat 2 to 288 times.");
    const o = opts();
    if (o) startRepeat(o, every, n);
  }

  function handOff() {
    if (!selectedCustom) return;
    const m = selectedCustom.url.trim().match(/^\[?([^\]]+?)\]?(?::(\d+))?$/);
    const host = m?.[1] ?? selectedCustom.url.trim();
    const port = m?.[2] ? Number(m[2]) : undefined;
    sendTo("iperf", { kind: host.includes(":") ? "ipv6" : /^\d+\.\d+\.\d+\.\d+$/.test(host) ? "ipv4" : "domain", value: host, port });
  }

  // Server editor.
  function newServer() {
    editError = "";
    editing = { id: crypto.randomUUID(), name: "", kind: "librespeed", url: "", uploadUrl: "", insecure: false };
  }

  async function saveServer() {
    if (!editing) return;
    editError = "";
    const c = { ...$state.snapshot(editing), name: editing.name.trim(), url: editing.url.trim(), uploadUrl: editing.uploadUrl.trim() } as CustomServer;
    if (c.kind === "iperf") {
      if (!c.name) return void (editError = "Give the server a name.");
      if (!/^[\w.:\-[\]]+$/.test(c.url)) return void (editError = "Enter a host or IP, optionally with :port.");
    } else {
      try {
        await invoke("speed_custom", { server: c });
      } catch (e) {
        return void (editError = String(e));
      }
    }
    const list = [...custom.filter((x) => x.id !== c.id), c].sort((a, b) => a.name.localeCompare(b.name));
    await saveCollection("speedtest_servers", list);
    custom = list;
    await resolve(c);
    s.serverId = c.id;
    editing = null;
  }

  async function removeServer(c: CustomServer) {
    if (!(await confirm(`Remove server "${c.name}"?`, { title: "Remove server", kind: "warning" }))) return;
    const list = custom.filter((x) => x.id !== c.id);
    await saveCollection("speedtest_servers", list);
    custom = list;
    if (s.serverId === c.id) s.serverId = "auto";
  }

  async function exportHistory(kind: "csv" | "json") {
    message = "";
    const path = await save({ defaultPath: `speed-test-history.${kind}`, filters: [{ name: kind.toUpperCase(), extensions: [kind] }] });
    if (!path) return;
    try {
      await invoke("speed_save", { path, contents: kind === "csv" ? historyCsv(live.history) : historyJson(live.history) });
      message = `Saved ${path.split(/[\\/]/).pop()}`;
    } catch (e) {
      error = String(e);
    }
  }

  async function clearHistory() {
    if (!(await confirm(`Delete all ${live.history.length} saved runs?`, { title: "Clear history", kind: "warning" }))) return;
    await saveHistory([]);
  }

  const URL_HINT: Record<CustomServer["kind"], string> = {
    librespeed: "https://speed.example.com (site root or its /backend folder)",
    openspeedtest: "http://host:3000 (or https://host:3001)",
    download: "https://host/large-file.bin",
    iperf: "host or IP, optional :port (default 5201)",
  };

  // Charts.
  const W = 600;
  const H = 120;
  function livePath(pts: { t: number; mbps: number }[], max: number): string {
    if (!pts.length) return "";
    return pts.map((p, i) => `${i ? "L" : "M"}${((p.t / seconds) * W).toFixed(1)},${(H - (p.mbps / max) * (H - 6)).toFixed(1)}`).join(" ");
  }
  const liveMax = $derived(Math.max(1, ...live.down.map((p) => p.mbps), ...live.up.map((p) => p.mbps)) * 1.1);
  const hist = $derived(live.history.slice(-100));
  const histMax = $derived(Math.max(1, ...hist.map((e) => Math.max(e.downMbps ?? 0, e.upMbps ?? 0))) * 1.1);
  function histPath(key: "downMbps" | "upMbps"): string {
    const n = hist.length;
    if (n < 2) return "";
    return hist
      .map((e, i) => [i, e[key]] as const)
      .filter(([, v]) => v !== null)
      .map(([i, v], j) => `${j ? "L" : "M"}${((i / (n - 1)) * W).toFixed(1)},${(H - ((v as number) / histMax) * (H - 6)).toFixed(1)}`)
      .join(" ");
  }
  const expLine = (v: number | null, max: number) => (v ? H - (v / max) * (H - 6) : null);

  function phaseLabel(p: string): string {
    return { pick: "Picking a server", latency: "Measuring latency", download: "Download", upload: "Upload" }[p] ?? "";
  }

  function countdown(t: number): string {
    const sec = Math.max(0, Math.round((t - now) / 1000));
    return sec >= 60 ? `${Math.floor(sec / 60)} min ${sec % 60} s` : `${sec} s`;
  }
</script>

<div class="panel">
  <header>
    <h1>Speed Test</h1>
    <p class="sub">
      Download, upload, latency and latency under load (bufferbloat) to a public server or your own. Uses real data, up to the cap below. Nothing runs
      until you click Start.
    </p>
  </header>

  <section class="card">
    <div class="grid">
      <label class="field wide">
        Server
        <select bind:value={s.serverId} disabled={live.running}>
          <option value="auto">Automatic (lowest latency)</option>
          {#each groups as [g, list] (g)}
            <optgroup label={g}>
              {#each list as x (x.id)}<option value={x.id}>{x.name}</option>{/each}
            </optgroup>
          {/each}
          {#if custom.length}
            <optgroup label="My servers">
              {#each custom as c (c.id)}<option value={c.id}>{c.name}{c.kind === "iperf" ? " (iperf3)" : ""}</option>{/each}
            </optgroup>
          {/if}
        </select>
      </label>
      <label class="field wide">
        Test
        <select bind:value={s.preset} disabled={live.running}>
          {#each PRESETS as p (p.id)}<option value={p.id}>{p.label}</option>{/each}
        </select>
      </label>
      {#if s.preset === "custom"}
        <label class="field">Seconds each way <input type="number" min="2" max="30" bind:value={s.seconds} use:selectOnFocus /></label>
        <label class="field">Streams <input type="number" min="1" max="16" bind:value={s.streams} use:selectOnFocus /></label>
        <label class="field">Data cap (MB) <input type="number" min="10" max="10000" bind:value={s.capMb} use:selectOnFocus /></label>
      {/if}
      <label class="field">
        Send from
        <select bind:value={s.sourceIp} disabled={live.running}>
          <option value="">Any interface</option>
          {#each addresses as a (a.ip)}<option value={a.ip}>{a.ip} ({a.name})</option>{/each}
        </select>
      </label>
      <label class="field">Expected down (Mbps) <input type="number" min="0" bind:value={s.expectedDown} placeholder="plan speed" /></label>
      <label class="field">Expected up (Mbps) <input type="number" min="0" bind:value={s.expectedUp} placeholder="plan speed" /></label>
    </div>
    <div class="row small-row">
      {#if !libre.length}
        <button class="secondary" onclick={loadLibre} disabled={libreBusy}>{libreBusy ? "Loading..." : "Load LibreSpeed servers"}</button>
        <span class="muted">Adds the public LibreSpeed list (from librespeed.org) to the picker and to automatic selection.</span>
      {:else}
        <span class="muted">{libre.length} LibreSpeed servers loaded.</span>
        <button class="link" onclick={() => ((libre = []), (s.includeLibrespeed = false))}>Remove</button>
      {/if}
    </div>
    {#if isMlab}
      <p class="warn">M-Lab publishes every test, including your public IP address, as open data for research. Use another server if that is not acceptable.</p>
    {/if}
    {#if s.serverId === "auto"}
      <p class="hint">Measures the connect time to each server (M-Lab left out) and tests the fastest to answer. Cloudflare usually wins: it answers from the nearest city.</p>
    {/if}

    <div class="row">
      {#if isIperf}
        <button class="primary" onclick={handOff}>Open in Throughput Tester</button>
        <span class="muted">iperf3 servers are tested with the Throughput Tester.</span>
      {:else if live.running}
        <button class="primary" onclick={stopRun}>Stop</button>
        <span class="muted">{phaseLabel(live.phase)}{live.status ? ` · ${live.status}` : ""}</span>
      {:else}
        <button class="primary" onclick={start} disabled={!!live.repeat}>Start</button>
      {/if}
      <span class="spacer"></span>
      {#if !isIperf}
        {#if live.repeat}
          <span class="muted">
            Run {live.repeat.total - live.repeat.left} of {live.repeat.total}{live.repeat.next ? `, next in ${countdown(live.repeat.next)}` : ""}
          </span>
          <button class="secondary" onclick={stopRepeat}>Stop schedule</button>
        {:else}
          <span class="muted">Repeat every</span>
          <input class="num" type="number" min="1" max="1440" bind:value={everyMin} placeholder="min" aria-label="Minutes between runs" disabled={live.running} />
          <span class="muted">min,</span>
          <input class="num" type="number" min="2" max="288" bind:value={times} placeholder="runs" aria-label="Number of runs" disabled={live.running} />
          <span class="muted">runs</span>
          <button class="secondary" onclick={schedule} disabled={live.running}>Schedule</button>
        {/if}
      {/if}
    </div>
    {#if live.repeat}<p class="hint">The schedule keeps running while you use other tools. It stops when the app closes.</p>{/if}
  </section>

  {#if error}<div class="error">{error}</div>{/if}
  {#if live.error}<div class="error">{live.error}</div>{/if}
  {#if message}<p class="muted">{message}</p>{/if}

  {#if live.running || live.down.length}
    <section class="card">
      <div class="gauge-row">
        <div class="gauge">
          <div class="big">{live.phase === "latency" || live.phase === "pick" ? fmtMs(live.pings.filter((p) => p !== null).at(-1)) : fmtMbps(live.gauge)}</div>
          <div class="muted">{live.running ? phaseLabel(live.phase) : "Finished"}</div>
        </div>
        <svg data-chart="Throughput during the test" class="chart" viewBox="0 0 {W} {H}" preserveAspectRatio="none" role="img" aria-label="Throughput during the test">
          <path d={livePath(live.down, liveMax)} class="down" />
          <path d={livePath(live.up, liveMax)} class="up" />
        </svg>
      </div>
      <div class="legend muted"><span class="sw down"></span> download <span class="sw up"></span> upload · scale {fmtMbps(liveMax / 1.1)}</div>
    </section>
  {/if}

  {#if r && !live.running}
    <section class="card">
      <div class="row">
        <h2>{r.server.name} <span class="muted">{r.host}</span></h2>
        <span class="spacer"></span>
        <ExportMenu build={() => buildReport(r, s.expectedDown, s.expectedUp)} name="speed-test" />
      </div>
      <div class="tiles">
        <div class="tile" class:flag={resultFlags.some((f) => f.startsWith("Download"))}>
          <div class="label">Download</div>
          <div class="big">{fmtMbps(r.download?.bytes ? r.download.mbps : null)}</div>
          <div class="muted">peak {fmtMbps(r.download?.peakMbps)} · {r.download?.streams ?? 0} streams</div>
        </div>
        <div class="tile" class:flag={resultFlags.some((f) => f.startsWith("Upload"))}>
          <div class="label">Upload</div>
          <div class="big">{r.upload ? fmtMbps(r.upload.bytes ? r.upload.mbps : null) : "-"}</div>
          <div class="muted">{r.upload ? `peak ${fmtMbps(r.upload.peakMbps)}` : "download only server"}</div>
        </div>
        <div class="tile">
          <div class="label">Latency (idle)</div>
          <div class="big">{fmtMs(r.idle.medianMs)}</div>
          <div class="muted">jitter {fmtMs(r.idle.jitterMs)} · {r.idle.lost} lost</div>
        </div>
        <div class="tile" class:flag={["C", "D", "F"].includes(grade)}>
          <div class="label">Bufferbloat</div>
          <div class="big">{grade || "-"}</div>
          <div class="muted">
            loaded {fmtMs(r.download?.loaded?.medianMs)} down · {fmtMs(r.upload?.loaded?.medianMs)} up
          </div>
        </div>
      </div>
      {#if grade}<p class="hint">{gradeNote(grade)}</p>{/if}
      {#each resultFlags as f (f)}<p class="warn">{f} (below {EXPECT_RATIO * 100}%).</p>{/each}
      {#each [r.download?.error, r.upload?.error].filter(Boolean) as e (e)}<p class="warn">{e}</p>{/each}
      {#each r.notes as n (n)}<p class="hint">{n}</p>{/each}
      <p class="hint">
        {(r.dataBytes / 1e6).toFixed(0)} MB used{r.publicIp ? ` · public IP ${r.publicIp}` : ""}{r.sourceIp ? ` · from ${r.sourceIp}` : ""} · {fmtTime(r.startedMs)}
      </p>
      {#if r.pickedFrom.length}
        <details>
          <summary class="muted">Picked from {r.pickedFrom.length} servers</summary>
          <table class="tbl">
            <tbody>
              {#each r.pickedFrom.slice(0, 15) as [name, ms] (name)}<tr><td>{name}</td><td class="mono">{ms === null ? "no answer" : fmtMs(ms)}</td></tr>{/each}
            </tbody>
          </table>
        </details>
      {/if}
    </section>
  {/if}

  <section class="card">
    <div class="row">
      <h2>My servers</h2>
      <span class="spacer"></span>
      <button class="secondary" onclick={newServer}>Add server</button>
    </div>
    {#if editing}
      <div class="grid editor">
        <label class="field">Name <input bind:value={editing.name} maxlength="120" placeholder="Lab LibreSpeed" /></label>
        <label class="field">
          Type
          <select bind:value={editing.kind}>
            <option value="librespeed">LibreSpeed</option>
            <option value="openspeedtest">OpenSpeedTest</option>
            <option value="download">Download URL</option>
            <option value="iperf">iperf3 server</option>
          </select>
        </label>
        <label class="field wide">{editing.kind === "iperf" ? "Host" : "URL"} <input class="mono" bind:value={editing.url} placeholder={URL_HINT[editing.kind]} spellcheck="false" /></label>
        {#if editing.kind === "download"}
          <label class="field wide">Upload URL (optional, accepts POST) <input class="mono" bind:value={editing.uploadUrl} placeholder="https://host/upload" spellcheck="false" /></label>
        {/if}
        {#if editing.kind !== "iperf"}
          <label class="check"><input type="checkbox" bind:checked={editing.insecure} /> Accept self-signed certificate</label>
        {/if}
      </div>
      {#if editError}<p class="warn">{editError}</p>{/if}
      <div class="row">
        <button class="secondary" onclick={() => (editing = null)}>Cancel</button>
        <button class="primary" onclick={saveServer}>Save server</button>
      </div>
    {/if}
    {#if custom.length}
      <table class="tbl">
        <tbody>
          {#each custom as c (c.id)}
            <tr>
              <td>{c.name}</td>
              <td class="muted">{ { librespeed: "LibreSpeed", openspeedtest: "OpenSpeedTest", download: "Download URL", iperf: "iperf3" }[c.kind] }{c.insecure ? ", any certificate" : ""}</td>
              <td class="mono url">{c.url}</td>
              <td class="actions">
                <button class="link" onclick={() => ((editError = ""), (editing = { ...c }))}>Edit</button>
                <button class="link" onclick={() => removeServer(c)}>Remove</button>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {:else if !editing}
      <p class="muted">Add your own LibreSpeed or OpenSpeedTest server, any large download URL, or an iperf3 server.</p>
    {/if}
  </section>

  <section class="card">
    <div class="row">
      <h2>History <span class="muted">{live.history.length} runs</span></h2>
      <span class="spacer"></span>
      {#if live.history.length}
        <button class="secondary" onclick={() => exportHistory("csv")}>CSV</button>
        <button class="secondary" onclick={() => exportHistory("json")}>JSON</button>
        <ExportMenu build={() => buildHistoryReport(live.history)} name="speed-test-history" />
        <button class="secondary" onclick={clearHistory}>Clear</button>
      {/if}
    </div>
    {#if hist.length > 1}
      <svg data-chart="Speed test history" class="chart hist" viewBox="0 0 {W} {H}" preserveAspectRatio="none" role="img" aria-label="Speed test history">
        {#if expLine(s.expectedDown, histMax) !== null}<line x1="0" x2={W} y1={expLine(s.expectedDown, histMax)} y2={expLine(s.expectedDown, histMax)} class="exp" />{/if}
        <path d={histPath("downMbps")} class="down" />
        <path d={histPath("upMbps")} class="up" />
      </svg>
      <div class="legend muted">
        <span class="sw down"></span> download <span class="sw up"></span> upload{s.expectedDown ? " · dashed: expected download" : ""} · last {hist.length} runs, scale {fmtMbps(histMax / 1.1)}
      </div>
    {/if}
    {#if history.length}
      <table class="tbl">
        <thead><tr><th>Time</th><th>Server</th><th>Down</th><th>Up</th><th>Idle</th><th>Bloat</th><th></th></tr></thead>
        <tbody>
          {#each history.slice(0, 50) as e (e.at)}
            <tr>
              <td class="mono">{fmtTime(e.at)}</td>
              <td>{e.server}</td>
              <td class="mono">{fmtMbps(e.downMbps)}</td>
              <td class="mono">{fmtMbps(e.upMbps)}</td>
              <td class="mono">{fmtMs(e.idleMs)}</td>
              <td>{e.grade}</td>
              <td class="flagcell">{e.flags.length ? "below expected" : ""}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if history.length > 50}<p class="muted">Showing the last 50; exports include all {history.length}.</p>{/if}
    {:else}
      <p class="muted">Runs are saved here on this computer.</p>
    {/if}
  </section>
</div>

<style>
  .panel {
    padding: 1.5rem 2rem;
    max-width: 1080px;
  }
  header h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }
  h2 {
    margin: 0;
    font-size: 1rem;
  }
  .sub {
    margin: 0 0 1rem;
    color: var(--muted);
    font-size: 0.85rem;
  }
  .card {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.8rem 1rem;
    margin-bottom: 0.9rem;
  }
  .mono {
    font-family: var(--mono);
  }
  .muted {
    color: var(--muted);
    font-size: 0.78rem;
  }
  .row {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    margin: 0.6rem 0 0;
    flex-wrap: wrap;
  }
  .small-row {
    margin-top: 0.5rem;
  }
  .spacer {
    flex: 1;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
    gap: 0.6rem 0.9rem;
  }
  .editor {
    margin: 0.6rem 0 0;
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    font-size: 0.76rem;
    color: var(--muted);
  }
  .field.wide {
    grid-column: span 2;
  }
  .check {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    font-size: 0.82rem;
    align-self: end;
    padding-bottom: 0.4rem;
  }
  input:not([type="checkbox"]),
  select {
    box-sizing: border-box;
    width: 100%;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.4rem 0.55rem;
    color: var(--fg);
    font-size: 0.82rem;
  }
  input.num {
    width: 4.5rem;
  }
  input:focus,
  select:focus {
    outline: none;
    border-color: var(--accent);
  }
  .hint {
    font-size: 0.78rem;
    color: var(--muted);
    margin: 0.5rem 0 0;
  }
  .warn {
    font-size: 0.8rem;
    color: var(--warn-fg, #b7791f);
    margin: 0.5rem 0 0;
  }
  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-size: 0.82rem;
    margin-bottom: 0.8rem;
  }
  .primary,
  .secondary {
    border-radius: 6px;
    padding: 0.42rem 1rem;
    font-size: 0.82rem;
    cursor: pointer;
    white-space: nowrap;
  }
  .primary {
    background: var(--accent);
    color: var(--accent-fg);
    border: 1px solid var(--accent);
    font-weight: 600;
  }
  .secondary {
    background: transparent;
    color: var(--fg);
    border: 1px solid var(--border);
  }
  .link {
    background: none;
    border: none;
    color: var(--accent);
    cursor: pointer;
    font-size: 0.78rem;
    padding: 0 0.2rem;
  }
  button:disabled {
    opacity: 0.55;
    cursor: default;
  }
  .gauge-row {
    display: flex;
    gap: 1rem;
    align-items: center;
  }
  .gauge {
    min-width: 10rem;
  }
  .big {
    font-size: 1.6rem;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
  }
  .chart {
    flex: 1;
    width: 100%;
    height: 120px;
    border: 1px solid var(--border);
    border-radius: 6px;
  }
  .chart.hist {
    margin-top: 0.6rem;
  }
  .chart path {
    fill: none;
    stroke-width: 2;
    vector-effect: non-scaling-stroke;
  }
  .chart .down,
  .sw.down {
    stroke: var(--accent);
    background: var(--accent);
  }
  .chart .up,
  .sw.up {
    stroke: #7c8cf8;
    background: #7c8cf8;
  }
  .chart .exp {
    stroke: var(--muted);
    stroke-dasharray: 6 4;
    vector-effect: non-scaling-stroke;
  }
  .legend {
    margin-top: 0.3rem;
  }
  .sw {
    display: inline-block;
    width: 0.8rem;
    height: 0.25rem;
    vertical-align: middle;
    margin-left: 0.3rem;
  }
  .tiles {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(190px, 1fr));
    gap: 0.6rem;
    margin-top: 0.6rem;
  }
  .tile {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.6rem 0.75rem;
  }
  .tile.flag {
    border-color: var(--warn-fg, #b7791f);
  }
  .label {
    font-size: 0.74rem;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .tbl {
    width: 100%;
    border-collapse: collapse;
    margin-top: 0.6rem;
    font-size: 0.8rem;
  }
  .tbl th {
    text-align: left;
    color: var(--muted);
    font-weight: 500;
    font-size: 0.74rem;
  }
  .tbl td,
  .tbl th {
    padding: 0.3rem 0.4rem;
    border-top: 1px solid var(--border);
  }
  .url {
    max-width: 20rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .actions {
    text-align: right;
    white-space: nowrap;
  }
  .flagcell {
    color: var(--warn-fg, #b7791f);
    font-size: 0.76rem;
  }
  details {
    margin-top: 0.5rem;
  }
</style>
