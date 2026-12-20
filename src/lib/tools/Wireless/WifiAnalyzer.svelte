<script lang="ts">
  // Wi-Fi Analyzer: live scan of nearby access points with signal history,
  // a channel graph per band and decoded beacon details.
  import { onDestroy } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { sendTo } from "$lib/sendto/sendto.svelte";
  import type { Report } from "$lib/report/types";
  import "./wireless.css";

  type Band = "2.4" | "5" | "6";
  type Location = "notNeeded" | "notDetermined" | "denied" | "restricted" | "authorized";
  interface Element { id: number; ext: number | null; name: string; len: number }
  interface Bss {
    ssid: string; hidden: boolean; bssid: string; vendor: string | null; virtualBssid: boolean;
    rssiDbm: number; noiseDbm: number | null; snrDb: number | null; signalApprox: boolean;
    band: Band; freqMhz: number | null; channel: number; widthMhz: number; centerChannel: number; lowChannel: number; highChannel: number;
    security: string; akm: string[]; ciphers: string[]; pmf: string | null;
    generation: string | null; streams: number | null; maxRateMbps: number | null; minBasicRate: number | null;
    country: string | null; stations: number | null; utilizationPct: number | null; roaming: string[]; wps: boolean;
    beaconInterval: number | null; connected: boolean; elements: Element[];
  }
  interface Link { ssid: string | null; bssid: string | null; rssiDbm: number | null; noiseDbm: number | null; txRateMbps: number | null; rxRateMbps: number | null; channel: number | null; band: Band | null; widthMhz: number | null }
  interface Scan { interface: string | null; link: Link | null; networks: Bss[]; warning: string | null; location: Location; os: string; atMs: number }
  interface Seen extends Bss { key: string; firstSeen: number; lastSeen: number; history: { t: number; v: number }[] }

  const HISTORY_POINTS = 200;
  const STALE_MS = 60_000;
  const FORGET_MS = 10 * 60_000;

  let running = $state(false);
  let busy = $state(false);
  let error = $state("");
  let intervalS = $state(5);
  let last = $state<Scan | null>(null);
  let seen = $state.raw<Map<string, Seen>>(new Map());
  let now = $state(Date.now());
  let bandFilter = $state<Band | "all">("all");
  let graphBand = $state<Band>("5");
  let query = $state("");
  let showStale = $state(true);
  let selected = $state<string | null>(null);
  let pinned = $state<string[]>([]);
  let hover = $state<string | null>(null);
  let sortKey = $state<keyof Bss | "lastSeen">("rssiDbm");
  let sortDir = $state<1 | -1>(-1);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let graphW = $state(900);
  let histW = $state(900);
  let asked = $state(false);

  function apply(s: Scan) {
    const t = s.atMs || Date.now();
    const next = new Map(seen);
    s.networks.forEach((n, i) => {
      const key = n.bssid || `${n.band}-${n.channel}-${i}`;
      const prev = next.get(key);
      const history = prev ? [...prev.history, { t, v: n.rssiDbm }].slice(-HISTORY_POINTS) : [{ t, v: n.rssiDbm }];
      next.set(key, { ...n, key, firstSeen: prev?.firstSeen ?? t, lastSeen: t, history });
    });
    for (const [k, v] of next) if (t - v.lastSeen > FORGET_MS) next.delete(k);
    seen = next;
    last = s;
    now = t;
  }

  async function tick() {
    if (!running) return;
    busy = true;
    try {
      apply(await invoke<Scan>("wifi_scan"));
      error = "";
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
    if (running) timer = setTimeout(tick, intervalS * 1000);
  }

  function start() {
    if (running) return;
    running = true;
    tick();
  }
  function stop() {
    running = false;
    clearTimeout(timer);
  }
  function clearAll() {
    seen = new Map();
    selected = null;
    pinned = [];
  }
  onDestroy(stop);

  async function allowLocation() {
    asked = true;
    await invoke("wifi_request_location");
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 1000));
      const st = await invoke<Location>("wifi_location");
      if (st !== "notDetermined") {
        if (last) last = { ...last, location: st };
        if (st === "authorized" && !running) start();
        return;
      }
    }
  }

  const all = $derived([...seen.values()]);
  const visible = $derived(
    all
      .filter((n) => bandFilter === "all" || n.band === bandFilter)
      .filter((n) => showStale || now - n.lastSeen <= STALE_MS)
      .filter((n) => {
        const q = query.trim().toLowerCase();
        if (!q) return true;
        return n.ssid.toLowerCase().includes(q) || n.bssid.toLowerCase().includes(q) || (n.vendor ?? "").toLowerCase().includes(q) || String(n.channel) === q;
      })
      .sort((a, b) => {
        const x = a[sortKey as keyof Seen] as unknown;
        const y = b[sortKey as keyof Seen] as unknown;
        if (typeof x === "number" && typeof y === "number") return (x - y) * sortDir;
        return String(x ?? "").localeCompare(String(y ?? "")) * sortDir;
      }),
  );
  const sel = $derived(selected ? (seen.get(selected) ?? null) : null);
  const ssidCount = $derived(new Set(all.filter((n) => !n.hidden).map((n) => n.ssid)).size);
  const perBand = $derived({
    "2.4": all.filter((n) => n.band === "2.4").length,
    "5": all.filter((n) => n.band === "5").length,
    "6": all.filter((n) => n.band === "6").length,
  });
  const needsLocation = $derived(last?.os === "macos" && last.location !== "authorized" && last.location !== "notNeeded");

  function sortBy(k: keyof Bss | "lastSeen") {
    if (sortKey === k) sortDir = sortDir === 1 ? -1 : 1;
    else {
      sortKey = k;
      sortDir = k === "rssiDbm" || k === "maxRateMbps" || k === "lastSeen" ? -1 : 1;
    }
  }

  function togglePin(k: string) {
    pinned = pinned.includes(k) ? pinned.filter((x) => x !== k) : [...pinned, k].slice(-8);
  }

  function hue(s: string) {
    let h = 0;
    for (const c of s) h = (h * 31 + c.charCodeAt(0)) >>> 0;
    return h % 360;
  }
  const color = (n: Seen) => `hsl(${hue(n.ssid || n.key)} 65% 52%)`;
  const label = (n: Seen) => (n.hidden ? "(hidden)" : n.ssid);
  const sigClass = (v: number) => (v >= -67 ? "ok" : v >= -75 ? "warn" : "bad");
  const sigPct = (v: number) => Math.max(0, Math.min(100, ((v + 100) / 70) * 100));
  const ago = (t: number) => {
    const s = Math.round((now - t) / 1000);
    return s < 5 ? "now" : s < 90 ? `${s}s` : `${Math.round(s / 60)}m`;
  };

  // Channel graph geometry: x in channel numbers, y in dBm.
  const RANGE: Record<Band, [number, number]> = { "2.4": [-1, 16], "5": [30, 179], "6": [-3, 237] };
  function ticks(b: Band): { ch: number; label: boolean }[] {
    if (b === "2.4") return Array.from({ length: 14 }, (_, i) => ({ ch: i + 1, label: true }));
    if (b === "5") {
      const chs = [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165, 169, 173, 177];
      return chs.map((ch) => ({ ch, label: [36, 52, 64, 100, 116, 132, 144, 149, 165, 177].includes(ch) }));
    }
    return Array.from({ length: 59 }, (_, i) => ({ ch: 1 + i * 4, label: i % 4 === 0 }));
  }
  const G_H = 230;
  const G_PAD = { l: 38, r: 10, t: 10, b: 24 };
  const gx = (ch: number) => {
    const [a, b] = RANGE[graphBand];
    return G_PAD.l + ((ch - a) / (b - a)) * (graphW - G_PAD.l - G_PAD.r);
  };
  const gy = (dbm: number) => G_PAD.t + ((-20 - Math.max(-100, Math.min(-20, dbm))) / 80) * (G_H - G_PAD.t - G_PAD.b);
  function shape(n: Seen) {
    const half = graphBand === "2.4" ? 2.2 : 2;
    const x0 = gx(n.lowChannel - half), x1 = gx(n.highChannel + half);
    const slope = Math.min((x1 - x0) * 0.18, 10);
    const base = gy(-100), top = gy(n.rssiDbm);
    return `M${x0},${base} L${x0 + slope},${top} L${x1 - slope},${top} L${x1},${base}`;
  }
  const graphAps = $derived(
    all.filter((n) => n.band === graphBand && (showStale || now - n.lastSeen <= STALE_MS)).sort((a, b) => a.rssiDbm - b.rssiDbm),
  );

  // Signal history: pinned APs, or the five strongest.
  const H_H = 200;
  const H_PAD = { l: 38, r: 10, t: 10, b: 22 };
  const histAps = $derived(
    pinned.length
      ? pinned.map((k) => seen.get(k)).filter((n): n is Seen => !!n)
      : all.filter((n) => now - n.lastSeen <= STALE_MS).sort((a, b) => b.rssiDbm - a.rssiDbm).slice(0, 5),
  );
  const histStart = $derived(Math.min(...all.flatMap((n) => n.history.map((h) => h.t)), now));
  const hx = (t: number) => {
    const span = Math.max(now - histStart, 30_000);
    return H_PAD.l + ((t - (now - span)) / span) * (histW - H_PAD.l - H_PAD.r);
  };
  const hy = (dbm: number) => H_PAD.t + ((-20 - Math.max(-100, Math.min(-20, dbm))) / 80) * (H_H - H_PAD.t - H_PAD.b);
  const path = (n: Seen) => n.history.map((p, i) => `${i ? "L" : "M"}${hx(p.t).toFixed(1)},${hy(p.v).toFixed(1)}`).join(" ");

  function toPlanner() {
    const aps = all.filter((n) => n.band === graphBand && now - n.lastSeen <= STALE_MS);
    if (!aps.length) return;
    const lines = aps.map((n) => `${(label(n) + " " + n.bssid.slice(-5)).replace(/[:,\n]/g, " ").trim()}: ${n.channel}/${n.widthMhz}`);
    sendTo("wifi-channels", { kind: "text", value: `band: ${graphBand}\n${lines.join("\n")}` });
  }

  function report(): Report | null {
    if (!all.length) return null;
    const rows = visible.map((n) => [
      label(n), n.bssid, n.vendor ?? "", `${n.rssiDbm}${n.signalApprox ? " (approx)" : ""}`, n.band, String(n.channel), String(n.widthMhz),
      n.security, n.generation ?? "", n.maxRateMbps != null ? String(n.maxRateMbps) : "", n.stations != null ? String(n.stations) : "",
      n.utilizationPct != null ? `${n.utilizationPct}%` : "", n.roaming.join(" "),
    ]);
    const l = last?.link;
    return {
      title: "Wi-Fi scan",
      subtitle: `${all.length} BSSIDs, ${ssidCount} SSIDs${last?.interface ? ` on ${last.interface}` : ""}`,
      tool: "Wi-Fi Analyzer",
      sections: [
        ...(l
          ? [{
              title: "Connected",
              blocks: [{
                type: "keyValues" as const,
                items: [
                  { key: "SSID", value: l.ssid ?? "" },
                  { key: "BSSID", value: l.bssid ?? "" },
                  { key: "Signal", value: l.rssiDbm != null ? `${l.rssiDbm} dBm` : "" },
                  { key: "Noise", value: l.noiseDbm != null ? `${l.noiseDbm} dBm` : "" },
                  { key: "Channel", value: l.channel != null ? `${l.channel}${l.widthMhz ? `/${l.widthMhz}` : ""} (${l.band ?? ""} GHz)` : "" },
                  { key: "Tx rate", value: l.txRateMbps != null ? `${l.txRateMbps} Mbps` : "" },
                ].filter((x) => x.value),
              }],
            }]
          : []),
        {
          title: "Access points",
          blocks: [{ type: "table", headers: ["SSID", "BSSID", "Vendor", "Signal dBm", "Band", "Ch", "Width", "Security", "Generation", "Max Mbps", "Clients", "Util", "Roaming"], rows }],
        },
      ],
    };
  }
</script>

<div class="wl">
  <header>
    <h1>Wi-Fi Analyzer</h1>
    <p class="wl-sub">Live scan of nearby access points: signal over time, channel use per band, and what each beacon advertises (width, security, Wi-Fi generation, load, roaming features).</p>
  </header>

  <div class="wl-row">
    {#if running}
      <button class="btn stop" onclick={stop}>Stop</button>
    {:else}
      <button class="btn go" onclick={start}>Start scanning</button>
    {/if}
    <label class="wl-field"><span>Every</span>
      <select bind:value={intervalS}>{#each [3, 5, 10, 30, 60] as s (s)}<option value={s}>{s} s</option>{/each}</select>
    </label>
    <div class="wl-field"><span>Band</span>
      <div class="wl-seg">
        {#each ["all", "2.4", "5", "6"] as const as b (b)}<button class:on={bandFilter === b} onclick={() => (bandFilter = b)}>{b === "all" ? "All" : `${b} GHz`}</button>{/each}
      </div>
    </div>
    <label class="wl-field"><span>Filter</span><input bind:value={query} placeholder="SSID, BSSID, vendor or channel" spellcheck="false" style="width:15rem" /></label>
    <label class="wl-check"><input type="checkbox" bind:checked={showStale} /> Keep APs no longer heard</label>
    <span class="small muted">{#if busy}Scanning...{:else if last}Last scan {ago(last.atMs)} ago{/if}</span>
    <div style="margin-left:auto;display:flex;gap:0.5rem;align-items:center">
      {#if all.length}<button class="wl-link" onclick={clearAll}>Clear</button>{/if}
      <ExportMenu build={report} name="wifi-scan" />
    </div>
  </div>

  {#if error}<div class="wl-error">{error}</div>{/if}
  {#if needsLocation}
    <div class="wl-box notice">
      <div>
        <strong>Location access needed for names and details.</strong>
        <span class="small">macOS hides SSIDs, BSSIDs and beacon contents from apps without Location Services access. Signal and channel still work.</span>
        {#if last?.location === "denied" || last?.location === "restricted" || asked}
          <span class="small muted">If no prompt appears, open System Settings &gt; Privacy &amp; Security &gt; Location Services and turn on Net3PO.</span>
        {/if}
      </div>
      {#if last?.location === "notDetermined"}<button class="btn go" onclick={allowLocation}>Allow location</button>{/if}
    </div>
  {:else if last?.warning}
    <div class="wl-box notice small">{last.warning}</div>
  {/if}

  {#if !last && !running}
    <p class="small muted">Start scanning to list access points. Nothing is sent: the scan only listens for beacons your Wi-Fi adapter already hears. A scan takes a few seconds and can briefly slow your own Wi-Fi traffic.</p>
  {/if}

  {#if last}
    <div class="wl-tiles">
      {#if last.link}
        {@const l = last.link}
        <div class="wl-tile conn">
          <div class="k">Connected{l.ssid ? `: ${l.ssid}` : ""}</div>
          <div class="v {l.rssiDbm != null ? sigClass(l.rssiDbm) : ''}">{l.rssiDbm ?? "?"} dBm</div>
          <div class="u">
            {#if l.channel}ch {l.channel}{l.widthMhz ? `/${l.widthMhz}` : ""}, {l.band} GHz{/if}
            {#if l.noiseDbm != null}, SNR {(l.rssiDbm ?? 0) - l.noiseDbm} dB{/if}
            {#if l.txRateMbps}, {l.txRateMbps} Mbps{/if}
          </div>
        </div>
      {/if}
      <div class="wl-tile"><div class="k">BSSIDs</div><div class="v">{all.length}</div><div class="u">{ssidCount} SSIDs</div></div>
      <div class="wl-tile"><div class="k">By band</div><div class="v small-v">{perBand["2.4"]} / {perBand["5"]} / {perBand["6"]}</div><div class="u">2.4 / 5 / 6 GHz</div></div>
    </div>

    <div class="graphs">
      <div class="wl-box g">
        <div class="ghead">
          <strong class="small">Channels</strong>
          <div class="wl-seg">
            {#each ["2.4", "5", "6"] as const as b (b)}<button class:on={graphBand === b} onclick={() => (graphBand = b)}>{b} GHz</button>{/each}
          </div>
          <button class="wl-link" onclick={toPlanner} title="Check these APs for overlap in the Wi-Fi Channel Planner">Check in Channel Planner</button>
        </div>
        <div bind:clientWidth={graphW}>
          <svg data-chart="Channels, {graphBand} GHz" width={graphW} height={G_H} role="img" aria-label="Access points by channel">
            {#each [-30, -50, -67, -80, -90] as d (d)}
              <line x1={G_PAD.l} x2={graphW - G_PAD.r} y1={gy(d)} y2={gy(d)} class="grid" />
              <text x={G_PAD.l - 4} y={gy(d) + 3} class="axis" text-anchor="end">{d}</text>
            {/each}
            {#each ticks(graphBand) as t (t.ch)}
              <line x1={gx(t.ch)} x2={gx(t.ch)} y1={G_H - G_PAD.b} y2={G_H - G_PAD.b + 3} class="grid" />
              {#if t.label}<text x={gx(t.ch)} y={G_H - 8} class="axis" text-anchor="middle">{t.ch}</text>{/if}
            {/each}
            {#each graphAps as n (n.key)}
              {@const stale = now - n.lastSeen > STALE_MS}
              <path
                d={shape(n)}
                style="--c:{color(n)}"
                class="ap"
                class:stale
                class:hl={hover === n.key || selected === n.key}
                role="presentation"
                onmouseenter={() => (hover = n.key)}
                onmouseleave={() => (hover = null)}
                onclick={() => (selected = n.key)}
              ><title>{label(n)} {n.bssid} {n.rssiDbm} dBm ch {n.channel}/{n.widthMhz}</title></path>
              {#if n.rssiDbm > -85}
                <text x={gx(n.centerChannel)} y={gy(n.rssiDbm) - 3} class="aplbl" text-anchor="middle" style="fill:{color(n)}">{label(n)}</text>
              {/if}
            {/each}
          </svg>
        </div>
      </div>
      <div class="wl-box g">
        <div class="ghead">
          <strong class="small">Signal over time</strong>
          <span class="small muted">{pinned.length ? "Pinned APs" : "Five strongest; pin rows to choose"}</span>
          {#if pinned.length}<button class="wl-link" onclick={() => (pinned = [])}>Unpin all</button>{/if}
        </div>
        <div bind:clientWidth={histW}>
          <svg data-chart="Signal over time" width={histW} height={H_H} role="img" aria-label="Signal history">
            {#each [-30, -50, -67, -80, -90] as d (d)}
              <line x1={H_PAD.l} x2={histW - H_PAD.r} y1={hy(d)} y2={hy(d)} class="grid" class:target={d === -67} />
              <text x={H_PAD.l - 4} y={hy(d) + 3} class="axis" text-anchor="end">{d}</text>
            {/each}
            {#each histAps as n (n.key)}
              <path d={path(n)} class="line" class:hl={hover === n.key || selected === n.key} style="stroke:{color(n)}" />
            {/each}
            <text x={histW - H_PAD.r} y={H_H - 6} class="axis" text-anchor="end">now</text>
            <text x={H_PAD.l} y={H_H - 6} class="axis">{ago(now - Math.max(now - histStart, 30_000))} ago</text>
          </svg>
        </div>
        <div class="legend">
          {#each histAps as n (n.key)}<span class="small"><i style="background:{color(n)}"></i>{label(n)} <span class="muted mono">{n.bssid.slice(-5)}</span></span>{/each}
        </div>
      </div>
    </div>

    <div class="tablewrap">
      <table class="aps">
        <thead>
          <tr>
            <th title="Pin to the signal chart"></th>
            {#each [["ssid", "SSID"], ["bssid", "BSSID"], ["vendor", "Vendor"], ["rssiDbm", "Signal"], ["channel", "Ch"], ["widthMhz", "Width"], ["security", "Security"], ["generation", "Gen"], ["maxRateMbps", "Max Mbps"], ["stations", "Clients"], ["utilizationPct", "Util"], ["lastSeen", "Seen"]] as [k, t] (k)}
              <th class:r={["rssiDbm", "channel", "widthMhz", "maxRateMbps", "stations", "utilizationPct"].includes(k)}>
                <button class="sort" onclick={() => sortBy(k as keyof Bss)}>{t}{sortKey === k ? (sortDir === 1 ? " ▲" : " ▼") : ""}</button>
              </th>
            {/each}
          </tr>
        </thead>
        <tbody>
          {#each visible as n (n.key)}
            {@const stale = now - n.lastSeen > STALE_MS}
            <tr
              class:sel={selected === n.key}
              class:dim={stale}
              class:hov={hover === n.key}
              onclick={() => (selected = selected === n.key ? null : n.key)}
              onmouseenter={() => (hover = n.key)}
              onmouseleave={() => (hover = null)}
            >
              <td><input type="checkbox" checked={pinned.includes(n.key)} onclick={(e) => { e.stopPropagation(); togglePin(n.key); }} aria-label="Pin" /></td>
              <td><i class="dot" style="background:{color(n)}"></i>{#if n.hidden}<span class="muted">(hidden)</span>{:else}{n.ssid}{/if}{#if n.connected} <span class="wl-badge psc">connected</span>{/if}</td>
              <td class="mono small">{n.bssid || "-"}</td>
              <td class="small">{n.vendor ?? (n.virtualBssid ? "virtual" : "")}</td>
              <td class="r mono">
                <span class={sigClass(n.rssiDbm)}>{n.signalApprox ? "~" : ""}{n.rssiDbm}</span>
                <div class="wl-bar sig"><i style="width:{sigPct(n.rssiDbm)}%"></i></div>
              </td>
              <td class="r mono">{n.channel}</td>
              <td class="r mono">{n.widthMhz}</td>
              <td class="small">{n.security}</td>
              <td class="small">{n.generation ?? ""}</td>
              <td class="r mono small">{n.maxRateMbps ?? ""}</td>
              <td class="r mono small">{n.stations ?? ""}</td>
              <td class="r mono small">{n.utilizationPct != null ? `${n.utilizationPct}%` : ""}</td>
              <td class="small muted">{ago(n.lastSeen)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if all.length && !visible.length}<p class="small muted">No access point matches the filter.</p>{/if}
    </div>

    {#if sel}
      <div class="wl-box details">
        <div class="ghead">
          <strong>{label(sel)}</strong>
          <span class="mono small">{sel.bssid}</span>
          {#if sel.bssid}<button class="wl-link" onclick={() => sendTo("mac-vendor", { kind: "mac", value: sel!.bssid })}>MAC Vendor Lookup</button>{/if}
          <button class="wl-link" style="margin-left:auto" onclick={() => (selected = null)}>Close</button>
        </div>
        <div class="dgrid">
          <div>
            <table>
              <tbody>
                <tr><td class="muted">Signal</td><td class="mono">{sel.signalApprox ? "about " : ""}{sel.rssiDbm} dBm{#if sel.noiseDbm != null}, noise {sel.noiseDbm} dBm, SNR {sel.snrDb} dB{/if}</td></tr>
                <tr><td class="muted">Channel</td><td class="mono">{sel.channel} ({sel.band} GHz{sel.freqMhz ? `, ${sel.freqMhz} MHz` : ""}), {sel.widthMhz} MHz{sel.widthMhz > 20 ? `, center ${sel.centerChannel}, spans ${sel.lowChannel} to ${sel.highChannel}` : ""}</td></tr>
                <tr><td class="muted">Vendor</td><td>{sel.vendor ?? (sel.virtualBssid ? "Locally administered BSSID (usually an extra SSID on the AP)" : "unknown")}</td></tr>
                <tr><td class="muted">Security</td><td>{sel.security}{#if sel.akm.length} <span class="muted small">({sel.akm.join(", ")})</span>{/if}</td></tr>
                {#if sel.ciphers.length}<tr><td class="muted">Ciphers</td><td>{sel.ciphers.join(", ")}</td></tr>{/if}
                {#if sel.pmf}<tr><td class="muted">PMF (802.11w)</td><td>{sel.pmf}</td></tr>{/if}
                <tr><td class="muted">Generation</td><td>{sel.generation ?? "unknown"}{sel.streams ? `, ${sel.streams} spatial stream${sel.streams > 1 ? "s" : ""}` : ""}{sel.maxRateMbps ? `, up to ${sel.maxRateMbps} Mbps` : ""}</td></tr>
                {#if sel.minBasicRate != null}<tr><td class="muted">Lowest basic rate</td><td>{sel.minBasicRate} Mbps{sel.minBasicRate < 12 ? " (low basic rates cost airtime)" : ""}</td></tr>{/if}
                {#if sel.stations != null}<tr><td class="muted">BSS load</td><td>{sel.stations} clients, {sel.utilizationPct}% channel utilization</td></tr>{/if}
                <tr><td class="muted">Roaming</td><td>{sel.roaming.length ? sel.roaming.join(", ") : "none advertised"}</td></tr>
                {#if sel.country}<tr><td class="muted">Country</td><td>{sel.country}</td></tr>{/if}
                {#if sel.beaconInterval}<tr><td class="muted">Beacon interval</td><td>{sel.beaconInterval} TU</td></tr>{/if}
                {#if sel.wps}<tr><td class="muted">WPS</td><td class="warn">enabled</td></tr>{/if}
                <tr><td class="muted">First seen</td><td>{new Date(sel.firstSeen).toLocaleTimeString()}</td></tr>
              </tbody>
            </table>
          </div>
          <div>
            <div class="wl-lbl">Information elements in the beacon</div>
            {#if sel.elements.length}
              <table>
                <thead><tr><th class="r">ID</th><th>Element</th><th class="r">Bytes</th></tr></thead>
                <tbody>
                  {#each sel.elements as e, i (i)}
                    <tr><td class="r mono small">{e.id}{e.ext != null ? `/${e.ext}` : ""}</td><td class="small">{e.name}</td><td class="r mono small">{e.len}</td></tr>
                  {/each}
                </tbody>
              </table>
            {:else}
              <p class="small muted">The OS did not provide the beacon contents for this AP.</p>
            {/if}
          </div>
        </div>
      </div>
    {/if}
  {/if}
</div>

<style>
  .btn {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.4rem 0.9rem;
    font-size: 0.85rem;
    cursor: pointer;
    background: var(--input-bg);
    color: var(--fg);
  }
  .btn.go {
    background: var(--accent);
    color: var(--accent-fg);
    border-color: var(--accent);
    font-weight: 600;
  }
  .notice {
    display: flex;
    gap: 1rem;
    align-items: center;
    justify-content: space-between;
    border-color: #c69026;
  }
  .notice > div {
    display: flex;
    flex-direction: column;
    gap: 0.2rem;
  }
  .conn {
    border-color: var(--accent);
  }
  .small-v {
    font-size: 0.95rem !important;
  }
  .graphs {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 1rem;
  }
  @media (max-width: 1100px) {
    .graphs {
      grid-template-columns: 1fr;
    }
  }
  .g {
    padding: 0.6rem 0.8rem;
    min-width: 0;
  }
  .ghead {
    display: flex;
    gap: 0.8rem;
    align-items: center;
    margin-bottom: 0.4rem;
    flex-wrap: wrap;
  }
  svg {
    display: block;
  }
  .grid {
    stroke: var(--border);
    stroke-width: 1;
  }
  .grid.target {
    stroke-dasharray: 4 3;
  }
  .axis {
    fill: var(--muted);
    font-size: 10px;
    font-family: var(--mono);
  }
  .ap {
    fill: color-mix(in srgb, var(--c) 18%, transparent);
    stroke: var(--c);
    stroke-width: 1.5;
    cursor: pointer;
  }
  .ap.stale {
    stroke-dasharray: 3 3;
    opacity: 0.5;
  }
  .ap.hl {
    fill: color-mix(in srgb, var(--c) 40%, transparent);
    stroke-width: 2.5;
  }
  .aplbl {
    font-size: 10px;
    pointer-events: none;
  }
  .line {
    fill: none;
    stroke-width: 1.8;
  }
  .line.hl {
    stroke-width: 3.5;
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3rem 0.9rem;
    margin-top: 0.3rem;
  }
  .legend i,
  .dot {
    display: inline-block;
    width: 0.6rem;
    height: 0.6rem;
    border-radius: 50%;
    margin-right: 0.35rem;
    vertical-align: baseline;
  }
  .tablewrap {
    overflow-x: auto;
    margin-top: 0.5rem;
  }
  .aps tbody tr {
    cursor: pointer;
  }
  .aps tr.hov td {
    background: color-mix(in srgb, var(--accent) 7%, transparent);
  }
  .sort {
    background: none;
    border: none;
    color: inherit;
    font: inherit;
    cursor: pointer;
    padding: 0;
    white-space: nowrap;
  }
  .sig {
    width: 3.5rem;
    height: 0.3rem;
    margin: 0.15rem 0 0 auto;
  }
  .details {
    margin-top: 1rem;
  }
  .dgrid {
    display: grid;
    grid-template-columns: 1.4fr 1fr;
    gap: 1rem;
  }
  @media (max-width: 1000px) {
    .dgrid {
      grid-template-columns: 1fr;
    }
  }
  .details td:first-child {
    white-space: nowrap;
    width: 1%;
  }
</style>
