<script lang="ts">
  // Wi-Fi channel plan for 2.4, 5 and 6 GHz by regulatory domain and width,
  // with DFS and PSC marked, plus an overlap check for a list of AP channels.
  import { invoke } from "@tauri-apps/api/core";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import type { Report } from "$lib/report/types";
  import { receive } from "$lib/sendto/sendto.svelte";
  import "./wireless.css";

  type Band = "2.4" | "5" | "6";
  type Domain = "fcc" | "etsi" | "uk" | "japan";
  interface Ch { channel: number; centerMhz: number; allowed: boolean; dfs: boolean; psc: boolean; subBand: string; note: string }
  interface Bonded { centerChannel: number; widthMhz: number; centerMhz: number; lowMhz: number; highMhz: number; channels: number[]; allowed: boolean; dfs: boolean; label: string }
  interface Plan { channels: Ch[]; bonded: Bonded[]; widths: number[]; recommended: number[]; notes: string[] }
  interface Ap { label: string; primary: number; widthMhz: number; lowMhz: number; highMhz: number; warnings: string[] }
  interface Check { aps: Ap[]; conflicts: { a: number; b: number; kind: string; overlapMhz: number }[]; errors: string[] }

  const DOMAINS: { id: Domain; label: string }[] = [
    { id: "fcc", label: "FCC (US)" },
    { id: "etsi", label: "ETSI (EU)" },
    { id: "uk", label: "UK (Ofcom)" },
    { id: "japan", label: "Japan (MIC)" },
  ];

  let band = $state<Band>("5");
  let domain = $state<Domain>("fcc");
  let width = $state(80);
  let plan = $state<Plan | null>(null);
  let error = $state("");
  let hideBlocked = $state(false);
  let apText = $state("");
  let check = $state<Check | null>(null);
  let hover = $state<number | null>(null);

  const WIDTHS: Record<Band, number[]> = { "2.4": [20, 40], "5": [20, 40, 80, 160], "6": [20, 40, 80, 160, 320] };

  $effect(() => {
    if (!WIDTHS[band].includes(width)) width = band === "2.4" ? 20 : 80;
  });

  $effect(() => {
    const b = band, d = domain, w = width;
    if (!WIDTHS[b].includes(w)) return;
    invoke<Plan>("wifi_channel_plan", { band: b, domain: d, width: w })
      .then((p) => {
        plan = p;
        error = "";
      })
      .catch((e) => (error = String(e)));
  });

  $effect(() => {
    const b = band, d = domain, t = apText;
    if (!t.trim()) {
      check = null;
      return;
    }
    const timer = setTimeout(() => {
      invoke<Check>("wifi_channel_check", { band: b, domain: d, input: t }).then((r) => (check = r));
    }, 200);
    return () => clearTimeout(timer);
  });

  // Send To from the Wi-Fi Analyzer: an optional "band: 5" line, then APs.
  receive("wifi-channels", (v) => {
    const lines = v.value.split("\n");
    const m = /^band:\s*(2\.4|5|6)\s*$/.exec(lines[0] ?? "");
    if (m) {
      band = m[1] as Band;
      lines.shift();
    }
    apText = lines.join("\n");
  });

  const blocks = $derived((plan?.bonded ?? []).filter((b) => !hideBlocked || b.allowed));
  const cols = $derived(plan?.channels.length ?? 0);
  const colOf = (ch: number) => (plan?.channels.findIndex((c) => c.channel === ch) ?? -1) + 1;
  const hovered = $derived(blocks.find((b) => b.centerChannel === hover) ?? null);
  // 2.4 GHz 40 MHz blocks overlap each other; show them one per row.
  const stacked = $derived(band === "2.4" && width === 40);

  function domainLabel(d: Domain) {
    return DOMAINS.find((x) => x.id === d)?.label ?? d;
  }

  function report(): Report | null {
    if (!plan) return null;
    const p = plan;
    const sections: Report["sections"] = [
      {
        title: `${width} MHz channels`,
        blocks: [
          {
            type: "table",
            headers: ["Channel", "Center MHz", "Range MHz", "20 MHz channels", "DFS", "Allowed"],
            rows: p.bonded.map((b) => [
              `${b.centerChannel}${b.label ? ` (${b.label})` : ""}`,
              String(b.centerMhz),
              `${b.lowMhz} to ${b.highMhz}`,
              b.channels.join(", "),
              b.dfs ? "DFS" : "",
              b.allowed ? "yes" : "no",
            ]),
          },
        ],
      },
      {
        title: "20 MHz channels",
        blocks: [
          {
            type: "table",
            headers: ["Channel", "Center MHz", "Sub-band", "Allowed", "DFS", "PSC", "Note"],
            rows: p.channels.map((c) => [String(c.channel), String(c.centerMhz), c.subBand, c.allowed ? "yes" : "no", c.dfs ? "DFS" : "", c.psc ? "PSC" : "", c.note]),
          },
        ],
      },
    ];
    if (check && check.aps.length) {
      sections.push({
        title: "AP channel check",
        blocks: [
          {
            type: "table",
            headers: ["AP", "Channel", "Range MHz", "Warnings"],
            rows: check.aps.map((a) => [a.label, `${a.primary}/${a.widthMhz}`, `${a.lowMhz} to ${a.highMhz}`, a.warnings.join(", ")]),
          },
          {
            type: "findings",
            items: check.conflicts.length
              ? check.conflicts.map((c) => ({
                  severity: c.kind === "co-channel" ? ("warn" as const) : ("info" as const),
                  title: `${check!.aps[c.a].label} and ${check!.aps[c.b].label}: ${c.kind}`,
                  detail: `${c.overlapMhz} MHz shared`,
                }))
              : [{ severity: "pass" as const, title: "No overlapping channels" }],
          },
        ],
      });
    }
    sections.push({ title: "Notes", blocks: p.notes.map((n) => ({ type: "paragraph" as const, text: n })) });
    return {
      title: `Wi-Fi channel plan: ${band} GHz, ${domainLabel(domain)}`,
      subtitle: `${width} MHz, recommended 20 MHz channels ${p.recommended.join(", ")}`,
      tool: "Wi-Fi Channel Planner",
      sections,
    };
  }
</script>

<div class="wl">
  <header>
    <h1>Wi-Fi Channel Planner</h1>
    <p class="wl-sub">Channels per band, regulatory domain and width, with DFS and 6 GHz PSC channels marked. Paste your AP channels to find co-channel and overlapping APs.</p>
  </header>

  <div class="wl-row">
    <div class="wl-field">
      <span>Band</span>
      <div class="wl-seg">
        {#each ["2.4", "5", "6"] as const as b (b)}<button class:on={band === b} onclick={() => (band = b)}>{b} GHz</button>{/each}
      </div>
    </div>
    <label class="wl-field">
      <span>Regulatory domain</span>
      <select bind:value={domain}>{#each DOMAINS as d (d.id)}<option value={d.id}>{d.label}</option>{/each}</select>
    </label>
    <div class="wl-field">
      <span>Width</span>
      <div class="wl-seg">
        {#each WIDTHS[band] as w (w)}<button class:on={width === w} onclick={() => (width = w)}>{w} MHz</button>{/each}
      </div>
    </div>
    <label class="wl-check"><input type="checkbox" bind:checked={hideBlocked} /> Hide channels not allowed</label>
    <div style="margin-left:auto"><ExportMenu build={report} name={`wifi-channels-${band}ghz`} /></div>
  </div>

  {#if error}<div class="wl-error">{error}</div>{/if}

  {#if plan}
    <div class="legend small muted">
      <span><i class="sw ok"></i> Allowed</span>
      <span><i class="sw dfs"></i> DFS</span>
      <span><i class="sw no"></i> Not allowed</span>
      {#if band === "6"}<span><i class="dot"></i> PSC</span>{/if}
      <span><i class="sw rec"></i> Recommended</span>
    </div>
    <div class="spectrum" style="--cols: {cols}">
      <div class="cells" style="grid-template-columns: repeat({cols}, minmax(1.6rem, 1fr))">
        {#each plan.channels as c (c.channel)}
          <div
            class="cell"
            class:no={!c.allowed}
            class:dfs={c.allowed && c.dfs}
            class:rec={plan.recommended.includes(c.channel)}
            class:hl={hovered?.channels.includes(c.channel)}
            title={`${c.channel}: ${c.centerMhz} MHz, ${c.subBand}${c.dfs ? ", DFS" : ""}${c.psc ? ", PSC" : ""}${c.allowed ? "" : ", not allowed"}${c.note ? `. ${c.note}` : ""}`}
          >
            <span class="num">{c.channel}</span>
            {#if c.psc}<i class="dot"></i>{/if}
          </div>
        {/each}
      </div>
      <div class="blocks" class:stacked style="grid-template-columns: repeat({cols}, minmax(1.6rem, 1fr))">
        {#each blocks as b, i (b.centerChannel + b.label)}
          {@const start = colOf(b.channels[0])}
          {@const end = colOf(b.channels[b.channels.length - 1])}
          {#if start > 0 && end > 0}
            <div
              class="block"
              class:no={!b.allowed}
              class:dfs={b.allowed && b.dfs}
              style="grid-column: {start} / {end + 1}; {stacked ? `grid-row: ${i + 1}` : b.label === '320-2' ? 'grid-row: 2' : ''}"
              role="presentation"
              onmouseenter={() => (hover = b.centerChannel)}
              onmouseleave={() => (hover = null)}
              title={`${b.centerChannel}${b.label ? ` ${b.label}` : ""}: ${b.lowMhz} to ${b.highMhz} MHz`}
            >
              {width > 20 ? b.centerChannel : ""}
            </div>
          {/if}
        {/each}
      </div>
    </div>

    <h2>{width} MHz channels</h2>
    <table>
      <thead><tr><th>Channel</th><th class="r">Center MHz</th><th>Range MHz</th><th>20 MHz channels (any can be primary)</th><th></th></tr></thead>
      <tbody>
        {#each blocks as b (b.centerChannel + b.label)}
          <tr class:dim={!b.allowed} onmouseenter={() => (hover = b.centerChannel)} onmouseleave={() => (hover = null)}>
            <td class="mono">{b.centerChannel}{#if b.label} <span class="wl-badge">{b.label}</span>{/if}</td>
            <td class="mono r">{b.centerMhz}</td>
            <td class="mono">{b.lowMhz} to {b.highMhz}</td>
            <td class="mono">{b.channels.join(", ")}</td>
            <td>
              {#if !b.allowed}<span class="wl-badge no">not allowed</span>{/if}
              {#if b.dfs}<span class="wl-badge dfs">DFS</span>{/if}
              {#if band === "6" && b.channels.some((c) => plan?.channels.find((x) => x.channel === c)?.psc)}<span class="wl-badge psc">has PSC</span>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>

    {#if plan.channels.some((c) => c.note)}
      <h2>Channel rules</h2>
      <table>
        <tbody>
          {#each plan.channels.filter((c) => c.note) as c (c.channel)}
            <tr><td class="mono">{c.channel}</td><td class="small">{c.note}</td></tr>
          {/each}
        </tbody>
      </table>
    {/if}

    <ul class="wl-notes">
      {#each plan.notes as n (n)}<li>{n}</li>{/each}
    </ul>

    <h2>Check AP channels</h2>
    <p class="small muted" style="margin:0 0 0.4rem">
      One AP per line or comma: <span class="mono">36</span>, <span class="mono">36/80</span>, <span class="mono">AP-2F: 149/40</span>. In 2.4 GHz, <span class="mono">6/40+</span> or <span class="mono">6/40-</span> sets the secondary channel.
    </p>
    <textarea bind:value={apText} rows="4" spellcheck="false" placeholder={band === "2.4" ? "AP1: 1\nAP2: 6\nAP3: 11" : band === "5" ? "AP1: 36/80\nAP2: 52/80\nAP3: 149/80" : "AP1: 37/80\nAP2: 53/80"}></textarea>
    {#if check}
      {#if check.errors.length}<div class="wl-error" style="margin-top:0.5rem">{check.errors.join("\n")}</div>{/if}
      {#if check.aps.length}
        <table style="margin-top:0.6rem">
          <thead><tr><th>AP</th><th>Channel</th><th>Range MHz</th><th>Notes</th></tr></thead>
          <tbody>
            {#each check.aps as a, i (i)}
              <tr>
                <td>{a.label}</td>
                <td class="mono">{a.primary}/{a.widthMhz}</td>
                <td class="mono">{a.lowMhz} to {a.highMhz}</td>
                <td class="small">{#each a.warnings as w (w)}<span class="wl-badge" class:dfs={w === "DFS"} class:no={w.startsWith("not allowed")}>{w}</span> {/each}</td>
              </tr>
            {/each}
          </tbody>
        </table>
        <h2>Overlaps</h2>
        {#if check.conflicts.length === 0}
          <p class="small ok">No two APs share spectrum.</p>
        {:else}
          <ul class="wl-notes" style="color:var(--fg)">
            {#each check.conflicts as c, i (i)}
              <li>
                <span class={c.kind === "co-channel" ? "warn" : ""}>{c.kind === "co-channel" ? "Co-channel" : "Overlapping"}</span>:
                {check.aps[c.a].label} ({check.aps[c.a].primary}/{check.aps[c.a].widthMhz}) and {check.aps[c.b].label} ({check.aps[c.b].primary}/{check.aps[c.b].widthMhz}), {c.overlapMhz} MHz shared
              </li>
            {/each}
          </ul>
          <p class="small muted">Co-channel APs share airtime if they hear each other. Overlapping but different primaries is worse: neither defers cleanly to the other. Distance and walls decide whether it matters.</p>
        {/if}
      {/if}
    {/if}
  {/if}
</div>

<style>
  .legend {
    display: flex;
    gap: 1rem;
    margin-bottom: 0.4rem;
    align-items: center;
  }
  .legend span {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
  }
  .sw {
    display: inline-block;
    width: 0.8rem;
    height: 0.8rem;
    border-radius: 2px;
    border: 1px solid var(--border);
  }
  .sw.ok {
    background: color-mix(in srgb, var(--accent) 22%, transparent);
  }
  .sw.dfs {
    background: color-mix(in srgb, #c69026 35%, transparent);
  }
  .sw.no {
    background: repeating-linear-gradient(45deg, var(--border) 0 2px, transparent 2px 5px);
  }
  .sw.rec {
    border: 2px solid var(--accent);
  }
  .dot {
    display: inline-block;
    width: 0.4rem;
    height: 0.4rem;
    border-radius: 50%;
    background: var(--accent);
  }
  .spectrum {
    overflow-x: auto;
    padding-bottom: 0.3rem;
  }
  .cells,
  .blocks {
    display: grid;
    gap: 2px;
  }
  .cell {
    position: relative;
    height: 2.1rem;
    border-radius: 3px;
    background: color-mix(in srgb, var(--accent) 22%, transparent);
    border: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: center;
    font-family: var(--mono);
    font-size: 0.66rem;
  }
  .cell.dfs {
    background: color-mix(in srgb, #c69026 35%, transparent);
  }
  .cell.no {
    background: repeating-linear-gradient(45deg, var(--border) 0 2px, transparent 2px 5px);
    color: var(--muted);
  }
  .cell.rec {
    border: 2px solid var(--accent);
  }
  .cell.hl {
    outline: 2px solid var(--fg);
  }
  .cell .dot {
    position: absolute;
    top: 3px;
    right: 3px;
  }
  .blocks {
    margin-top: 4px;
  }
  .block {
    height: 1.4rem;
    border-radius: 3px;
    background: color-mix(in srgb, var(--accent) 45%, transparent);
    font-family: var(--mono);
    font-size: 0.68rem;
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: default;
    color: var(--fg);
  }
  .block.dfs {
    background: color-mix(in srgb, #c69026 55%, transparent);
  }
  .block.no {
    background: repeating-linear-gradient(45deg, var(--border) 0 2px, transparent 2px 5px);
    color: var(--muted);
  }
  .block:hover {
    outline: 2px solid var(--fg);
  }
</style>
