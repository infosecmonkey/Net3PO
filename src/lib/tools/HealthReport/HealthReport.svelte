<script lang="ts">
  // Client Health Report: one run checks addressing, gateway, DNS, Wi-Fi,
  // proxy, reachability and the clock, grades each result, and exports a
  // report or a short summary for a ticket.
  import { Channel, invoke } from "@tauri-apps/api/core";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { generatedNow } from "$lib/report/export";
  import type { Finding, Report, Section } from "$lib/report/types";
  import "../Wireless/wireless.css";

  type Status = "fail" | "warn" | "pass" | "info" | "skip";
  interface Check { section: string; title: string; status: Status; value: string; detail: string }
  interface Facts { host: string; os: string; osVersion: string; wifi: { ssid: string | null } | null; publicIp: string | null; isp: string | null }
  interface HealthReport { facts: Facts; checks: Check[]; pass: number; warn: number; fail: number; startedMs: number; tookMs: number }
  interface Progress { step: string; done: number; total: number }
  type Location = "notNeeded" | "notDetermined" | "denied" | "restricted" | "authorized";

  const KEY = "net3po.health.settings";
  const DEFAULT_TARGETS = "https://www.google.com\nhttps://www.cloudflare.com";
  const STATUS_LABEL: Record<Status, string> = { fail: "FAIL", warn: "WARN", pass: "PASS", info: "INFO", skip: "SKIPPED" };

  interface Settings { targets: string; internalName: string; externalName: string; ntpServer: string; wifi: boolean; internet: boolean; speed: boolean }
  function load(): Settings {
    const d: Settings = { targets: DEFAULT_TARGETS, internalName: "", externalName: "", ntpServer: "pool.ntp.org", wifi: true, internet: false, speed: false };
    try {
      return { ...d, ...JSON.parse(localStorage.getItem(KEY) ?? "{}") };
    } catch {
      return d;
    }
  }
  const saved = load();

  let targets = $state(saved.targets);
  let internalName = $state(saved.internalName);
  let externalName = $state(saved.externalName);
  let ntpServer = $state(saved.ntpServer);
  let wifi = $state(saved.wifi);
  let internet = $state(saved.internet);
  let speed = $state(saved.speed ?? false);
  let ticket = $state("");
  let location = $state("");
  let notes = $state("");

  let running = $state(false);
  let progress = $state<Progress | null>(null);
  let error = $state("");
  let report = $state<HealthReport | null>(null);
  let copied = $state(false);
  let services = $state<string[]>([]);
  let showInfo = $state(true);
  let wifiLocation = $state<Location>("notNeeded");

  invoke<string[]>("health_services").then((s) => (services = s)).catch(() => {});
  invoke<Location>("wifi_location").then((l) => (wifiLocation = l)).catch(() => {});

  $effect(() => {
    const s: Settings = { targets, internalName, externalName, ntpServer, wifi, internet, speed };
    localStorage.setItem(KEY, JSON.stringify(s));
  });

  const targetList = $derived(targets.split(/\r?\n/).map((t) => t.trim()).filter(Boolean));
  const needsLocation = $derived(wifi && (wifiLocation === "notDetermined" || wifiLocation === "denied" || wifiLocation === "restricted"));

  async function allowLocation() {
    await invoke("wifi_request_location");
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 500));
      wifiLocation = await invoke<Location>("wifi_location");
      if (wifiLocation !== "notDetermined") break;
    }
  }

  async function run() {
    if (running) return;
    if (targetList.length > 20) {
      error = "At most 20 targets.";
      return;
    }
    running = true;
    error = "";
    copied = false;
    progress = { step: "Starting", done: 0, total: 8 };
    const ch = new Channel<Progress>();
    ch.onmessage = (p) => (progress = p);
    try {
      report = await invoke<HealthReport>("health_run", {
        req: { targets: targetList, internalName, externalName, ntpServer, wifi, internet, speed },
        onProgress: ch,
      });
    } catch (e) {
      error = String(e);
    } finally {
      running = false;
      progress = null;
    }
  }

  function stop() {
    invoke("health_cancel").catch(() => {});
  }

  async function copySummary() {
    if (!report) return;
    let text = await invoke<string>("health_summary", { report, ticket, location });
    if (notes.trim()) text += `Notes: ${notes.trim()}\n`;
    await navigator.clipboard.writeText(text);
    copied = true;
    setTimeout(() => (copied = false), 1500);
  }

  const sections = $derived.by(() => {
    const out: { name: string; checks: Check[] }[] = [];
    for (const c of report?.checks ?? []) {
      if (!showInfo && (c.status === "info" || c.status === "pass")) continue;
      let s = out.find((x) => x.name === c.section);
      if (!s) out.push((s = { name: c.section, checks: [] }));
      s.checks.push(c);
    }
    return out;
  });

  const problems = $derived((report?.checks ?? []).filter((c) => c.status === "fail" || c.status === "warn").sort((a, b) => (a.status === b.status ? 0 : a.status === "fail" ? -1 : 1)));

  function when(ms: number) {
    return new Date(ms).toLocaleString();
  }

  function buildReport(r: HealthReport): Report {
    const sev = (s: Status): Finding["severity"] => (s === "skip" ? "info" : s);
    const os = r.facts.osVersion ? `${r.facts.os} ${r.facts.osVersion}` : r.facts.os;
    const head: Section = {
      title: "Summary",
      blocks: [
        {
          type: "keyValues",
          items: [
            ...(ticket.trim() ? [{ key: "Ticket", value: ticket.trim() }] : []),
            ...(location.trim() ? [{ key: "Location", value: location.trim() }] : []),
            { key: "Computer", value: r.facts.host || "-" },
            { key: "OS", value: os || "-" },
            { key: "Checked", value: when(r.startedMs) },
            { key: "Result", value: `${r.pass} pass, ${r.warn} warn, ${r.fail} fail` },
          ],
        },
        ...(notes.trim() ? [{ type: "paragraph" as const, text: notes.trim() }] : []),
        problems.length
          ? { type: "findings" as const, items: problems.map((c) => ({ severity: sev(c.status), category: c.section, title: `${c.title}: ${c.value}`, detail: c.detail || undefined })) }
          : { type: "paragraph" as const, text: "No problems found." },
      ],
    };
    const bySection: Section[] = [];
    for (const c of r.checks) {
      let s = bySection.find((x) => x.title === c.section);
      if (!s) bySection.push((s = { title: c.section, blocks: [{ type: "table", headers: ["Check", "Result", "Value", "Detail"], rows: [] }] }));
      const b = s.blocks[0];
      if (b.type === "table") b.rows.push([c.title, STATUS_LABEL[c.status], c.value, c.detail]);
    }
    return { title: "Client health report", subtitle: `${r.facts.host} - ${when(r.startedMs)}`, generated: generatedNow(), tool: "Client Health Report", sections: [head, ...bySection] };
  }

  const pct = $derived(progress ? Math.round((progress.done / Math.max(progress.total, 1)) * 100) : 0);
</script>

<div class="wl hr">
  <h1>Client Health Report</h1>
  <p class="wl-sub">One run checks this computer's address, gateway, DNS, Wi-Fi, proxy, reachability and clock, and grades each result for a ticket. No admin rights needed.</p>

  <div class="wl-row">
    <label class="wl-field grow">
      <span>Targets, one per line: a URL (HTTP check), host:port (TCP), or a host (TCP 443)</span>
      <textarea rows="3" bind:value={targets} placeholder="https://intranet.example.com&#10;fileserver.example.com:445"></textarea>
    </label>
  </div>
  <div class="wl-row">
    <label class="wl-field"><span>Internal name to resolve</span><input bind:value={internalName} placeholder="intranet.corp.example" /></label>
    <label class="wl-field"><span>Public name to resolve</span><input bind:value={externalName} placeholder="example.com" /></label>
    <label class="wl-field"><span>NTP server (blank skips)</span><input bind:value={ntpServer} placeholder="pool.ntp.org" /></label>
  </div>
  <div class="wl-row">
    <label class="wl-check"><input type="checkbox" bind:checked={wifi} /> Read the Wi-Fi link</label>
    <label class="wl-check" title={services.join("\n")}><input type="checkbox" bind:checked={internet} /> Public IP, ISP and captive portal (asks Cloudflare, Apple and RIPEstat)</label>
    <label class="wl-check" title="5 s each way to speed.cloudflare.com, 4 streams, up to 250 MB"><input type="checkbox" bind:checked={speed} /> Quick speed test (about 20 s, up to 250 MB of data)</label>
  </div>

  {#if needsLocation}
    <div class="wl-box small">
      macOS hides the Wi-Fi network name from apps without Location Services access. Signal and channel still work.
      {#if wifiLocation === "notDetermined"}<button class="btn" onclick={allowLocation}>Allow location</button>{:else}<span class="muted">Turn on Net3PO in System Settings &gt; Privacy &amp; Security &gt; Location Services.</span>{/if}
    </div>
  {/if}

  <div class="wl-row">
    {#if running}
      <button class="btn" onclick={stop}>Stop</button>
      <div class="prog">
        <div class="wl-bar"><i style={`width:${pct}%`}></i></div>
        <span class="small muted">{progress?.step ?? ""}</span>
      </div>
    {:else}
      <button class="btn go" onclick={run}>Run checks</button>
    {/if}
  </div>

  {#if error}<div class="wl-error">{error}</div>{/if}

  {#if report}
    <div class="wl-tiles">
      <div class="wl-tile"><div class="k">Computer</div><div class="v small-v">{report.facts.host || "-"}</div><div class="u">{report.facts.os} {report.facts.osVersion}</div></div>
      <div class="wl-tile"><div class="k">Fail</div><div class="v" class:bad={report.fail > 0}>{report.fail}</div></div>
      <div class="wl-tile"><div class="k">Warn</div><div class="v" class:warn={report.warn > 0}>{report.warn}</div></div>
      <div class="wl-tile"><div class="k">Pass</div><div class="v ok">{report.pass}</div><div class="u">in {(report.tookMs / 1000).toFixed(1)} s</div></div>
    </div>

    <div class="wl-box">
      <div class="wl-row tight">
        <label class="wl-field"><span>Ticket</span><input bind:value={ticket} placeholder="INC-0000" /></label>
        <label class="wl-field"><span>Location</span><input bind:value={location} placeholder="Building, floor, desk" /></label>
        <label class="wl-field grow"><span>Notes</span><input bind:value={notes} placeholder="What the user reported" /></label>
      </div>
      <div class="wl-row tight">
        <button class="btn" onclick={copySummary}>{copied ? "Copied" : "Copy summary"}</button>
        <ExportMenu build={() => (report ? buildReport(report) : null)} name={`health-${report.facts.host || "host"}`} />
        <label class="wl-check"><input type="checkbox" bind:checked={showInfo} /> Show passing and info rows</label>
      </div>
    </div>

    {#if problems.length === 0}
      <p class="ok small">No problems found.</p>
    {/if}

    {#each sections as s (s.name)}
      <h2>{s.name}</h2>
      <table>
        <tbody>
          {#each s.checks as c, i (i)}
            <tr>
              <td class="st"><span class={`pill ${c.status}`}>{STATUS_LABEL[c.status]}</span></td>
              <td class="t">{c.title}</td>
              <td class="mono">{c.value}</td>
              <td class="muted">{c.detail}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/each}
  {/if}
</div>

<style>
  .hr .grow { flex: 1 1 24rem; }
  .hr .wl-field input { min-width: 14rem; }
  .hr .prog { display: flex; flex-direction: column; gap: 0.2rem; min-width: 16rem; }
  .hr .tight { margin-bottom: 0.5rem; }
  .hr .small-v { font-size: 0.9rem; word-break: break-all; }
  .hr td.st { width: 5.5rem; }
  .hr td.t { width: 16rem; }
  .pill { display: inline-block; min-width: 3.6rem; text-align: center; border-radius: 3px; padding: 0 0.35rem; font-size: 0.7rem; font-weight: 600; border: 1px solid var(--border); color: var(--muted); }
  .pill.pass { color: var(--wl-ok); border-color: var(--wl-ok); }
  .pill.warn { color: var(--wl-dfs); border-color: var(--wl-dfs); }
  .pill.fail { color: #fff; background: var(--wl-bad); border-color: var(--wl-bad); }
</style>
