<script lang="ts">
  // Wi-Fi Site Survey: load a floor plan, set its scale, click where you
  // stand to take a scan, and see signal, SNR, noise, AP count, co-channel,
  // roaming overlap or link rate as a heatmap.
  import { invoke } from "@tauri-apps/api/core";
  import { ask, open, save } from "@tauri-apps/plugin-dialog";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { safeName } from "$lib/report/export";
  import type { Report } from "$lib/report/types";
  import {
    METRICS,
    M_PER_FT,
    goodness,
    mergeScans,
    ramp,
    survey,
    type Band,
    type LinkReading,
    type Metric,
    type Reading,
    type Sample,
    type SurveyFile,
  } from "./survey.svelte";
  import "./wireless.css";

  type Location = "notNeeded" | "notDetermined" | "denied" | "restricted" | "authorized";
  interface SurveyScan { atMs: number; readings: Reading[]; link: LinkReading | null; warning: string | null; location: Location; noBssids: boolean }
  interface Grid { cols: number; rows: number; values: (number | null)[]; min: number | null; max: number | null; points: number }
  interface Heatmap { grid: Grid; coveragePct: number | null }
  interface Ap { bssid: string; ssid: string; band: Band; channel: number; widthMhz: number; bestDbm: number; heard: number; x: number; y: number }
  type Mode = "survey" | "scale" | "delete";

  /** Grid cells along the plan's long side. */
  const GRID_LONG = 160;
  /** Largest canvas side in device pixels; also the exported picture size. */
  const CANVAS_MAX = 2000;
  /** Default fill radius around each point, metres (or plan share without a scale). */
  const RADIUS_M = 8;
  const IMAGE_EXT = ["png", "jpg", "jpeg", "gif", "webp", "bmp"];
  const SURVEY_EXT = ["n3survey", "json"];

  let mode = $state<Mode>("survey");
  let metric = $state<Metric>("signal");
  let threshold = $state(METRICS.signal.threshold);
  let ssid = $state("");
  let band = $state<Band | "">("");
  let opacity = $state(0.6);
  let radiusM = $state(RADIUS_M);
  let scansPerPoint = $state(1);
  let showPoints = $state(true);
  let showAps = $state(false);
  let error = $state("");
  let info = $state("");
  let scanning = $state<{ x: number; y: number; n: number } | null>(null);
  let lastScan = $state<SurveyScan | null>(null);
  let heat = $state.raw<Heatmap | null>(null);
  let aps = $state.raw<Ap[]>([]);
  let planImg = $state.raw<HTMLImageElement | null>(null);
  let canvas = $state<HTMLCanvasElement | null>(null);
  let scaleA = $state<{ x: number; y: number } | null>(null);
  let scaleB = $state<{ x: number; y: number } | null>(null);
  let scaleDist = $state("");
  let blankW = $state(40);
  let blankH = $state(25);
  let asked = $state(false);

  const def = $derived(METRICS[metric]);
  const plan = $derived(survey.plan);
  const samples = $derived(survey.samples);
  const pxPerM = $derived(survey.scale.pxPerM);
  const unit = $derived(survey.scale.unit);
  const ssids = $derived([...new Set(samples.flatMap((s) => s.readings.map((r) => r.ssid)).filter(Boolean))].sort());
  const k = $derived(plan ? Math.min(1, CANVAS_MAX / Math.max(plan.width, plan.height)) : 1);
  const radiusPx = $derived(plan ? (pxPerM > 0 ? radiusM * (unit === "ft" ? M_PER_FT : 1) * pxPerM : Math.max(plan.width, plan.height) * 0.15) : 0);
  const needsLocation = $derived(!!lastScan && (lastScan.noBssids || lastScan.location === "denied" || lastScan.location === "notDetermined") && lastScan.location !== "notNeeded" && lastScan.location !== "authorized");

  /** Plan pixels as a distance in the survey's unit. */
  function dist(px: number): string {
    if (!pxPerM) return `${Math.round(px)} px`;
    const m = px / pxPerM;
    return unit === "ft" ? `${(m / M_PER_FT).toFixed(1)} ft` : `${m.toFixed(1)} m`;
  }

  function changeMetric(m: Metric) {
    metric = m;
    threshold = METRICS[m].threshold;
  }

  // Load the plan picture whenever the plan changes.
  $effect(() => {
    const p = plan;
    if (!p?.image) {
      planImg = null;
      return;
    }
    const img = new Image();
    img.onload = () => (planImg = img);
    img.onerror = () => (error = "could not show the floor plan picture");
    img.src = p.image;
  });

  // Recompute the heatmap and AP list when inputs change.
  let seq = 0;
  $effect(() => {
    const p = plan;
    const input = { samples, metric, filter: { ssid, bssid: "", band }, radius: radiusPx, threshold };
    if (!p) return;
    const long = Math.max(p.width, p.height);
    const cols = Math.max(1, Math.round((GRID_LONG * p.width) / long));
    const rows = Math.max(1, Math.round((GRID_LONG * p.height) / long));
    const mine = ++seq;
    const timer = setTimeout(async () => {
      try {
        const h = await invoke<Heatmap>("survey_heatmap", { ...input, width: p.width, height: p.height, cols, rows });
        const a = await invoke<Ap[]>("survey_aps", { samples: input.samples });
        if (mine === seq) {
          heat = h;
          aps = a;
        }
      } catch (e) {
        if (mine === seq) error = String(e);
      }
    }, 120);
    return () => clearTimeout(timer);
  });

  // Redraw the canvas.
  $effect(() => {
    draw(canvas, plan, planImg, heat, opacity, showPoints, showAps, aps, samples, scanning, scaleA, scaleB, mode, def, threshold);
  });

  function draw(
    c: HTMLCanvasElement | null,
    p: typeof plan,
    img: HTMLImageElement | null,
    h: Heatmap | null,
    alpha: number,
    points: boolean,
    apsOn: boolean,
    apList: Ap[],
    pts: Sample[],
    pending: typeof scanning,
    sa: typeof scaleA,
    sb: typeof scaleB,
    m: Mode,
    d: typeof def,
    thr: number,
  ) {
    if (!c || !p) return;
    const W = Math.round(p.width * k);
    const H = Math.round(p.height * k);
    if (c.width !== W) c.width = W;
    if (c.height !== H) c.height = H;
    const ctx = c.getContext("2d");
    if (!ctx) return;
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, W, H);
    ctx.setTransform(k, 0, 0, k, 0, 0);
    const unitPx = Math.max(p.width, p.height) / 160;
    if (img) {
      ctx.drawImage(img, 0, 0, p.width, p.height);
    } else if (pxPerM > 0) {
      // Blank plan: a grid line every 5 m.
      ctx.strokeStyle = "#e3e6ea";
      ctx.lineWidth = unitPx / 6;
      const step = 5 * pxPerM;
      for (let x = 0; x <= p.width; x += step) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, p.height); ctx.stroke(); }
      for (let y = 0; y <= p.height; y += step) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(p.width, y); ctx.stroke(); }
    }

    if (h && h.grid.points > 0) {
      const g = h.grid;
      const off = document.createElement("canvas");
      off.width = g.cols;
      off.height = g.rows;
      const octx = off.getContext("2d");
      if (octx) {
        const data = octx.createImageData(g.cols, g.rows);
        g.values.forEach((v, i) => {
          if (v == null) return;
          const [r, gr, b] = ramp(goodness(d, v));
          data.data[i * 4] = r;
          data.data[i * 4 + 1] = gr;
          data.data[i * 4 + 2] = b;
          data.data[i * 4 + 3] = Math.round(alpha * 255);
        });
        octx.putImageData(data, 0, 0);
        ctx.imageSmoothingEnabled = true;
        ctx.imageSmoothingQuality = "high";
        ctx.drawImage(off, 0, 0, p.width, p.height);
      }
    }

    if (points) {
      for (const s of pts) {
        ctx.beginPath();
        ctx.arc(s.x, s.y, unitPx * 0.7, 0, Math.PI * 2);
        ctx.fillStyle = "#1f2937";
        ctx.fill();
        ctx.lineWidth = unitPx * 0.25;
        ctx.strokeStyle = "#ffffff";
        ctx.stroke();
      }
    }
    if (apsOn) {
      ctx.font = `600 ${unitPx * 1.6}px -apple-system, "Segoe UI", sans-serif`;
      ctx.textBaseline = "middle";
      for (const a of apList.slice(0, 60)) {
        const s = unitPx * 1.2;
        ctx.fillStyle = "#2563eb";
        ctx.strokeStyle = "#ffffff";
        ctx.lineWidth = unitPx * 0.25;
        ctx.beginPath();
        ctx.rect(a.x - s, a.y - s, s * 2, s * 2);
        ctx.fill();
        ctx.stroke();
        const label = `${a.ssid || a.bssid} ch${a.channel}`;
        ctx.lineWidth = unitPx * 0.5;
        ctx.strokeText(label, a.x + s * 1.6, a.y);
        ctx.fillStyle = "#1e3a8a";
        ctx.fillText(label, a.x + s * 1.6, a.y);
      }
    }
    if (pending) {
      ctx.beginPath();
      ctx.arc(pending.x, pending.y, unitPx * 1.4, 0, Math.PI * 2);
      ctx.strokeStyle = "#c2410c";
      ctx.lineWidth = unitPx * 0.4;
      ctx.stroke();
    }
    if (m === "scale") {
      ctx.strokeStyle = "#c2410c";
      ctx.fillStyle = "#c2410c";
      ctx.lineWidth = unitPx * 0.35;
      for (const q of [sa, sb]) if (q) { ctx.beginPath(); ctx.arc(q.x, q.y, unitPx * 0.8, 0, Math.PI * 2); ctx.fill(); }
      if (sa && sb) { ctx.beginPath(); ctx.moveTo(sa.x, sa.y); ctx.lineTo(sb.x, sb.y); ctx.stroke(); }
    }

    // Legend, drawn into the picture so exports carry it.
    if (h && h.grid.points > 0) {
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      const fs = Math.max(11, Math.round(W / 90));
      const bw = Math.min(W * 0.4, fs * 22);
      const bh = fs * 0.9;
      const pad = fs * 0.6;
      const x0 = pad * 2;
      const y0 = H - pad * 2 - bh - fs * 2.6;
      ctx.fillStyle = "rgba(255,255,255,0.88)";
      ctx.fillRect(x0 - pad, y0 - pad, bw + pad * 2, bh + fs * 2.6 + pad * 2);
      for (let i = 0; i < bw; i++) {
        const v = d.lo + ((d.hi - d.lo) * i) / bw;
        const [r, g, b] = ramp(goodness(d, v));
        ctx.fillStyle = `rgb(${r},${g},${b})`;
        ctx.fillRect(x0 + i, y0 + fs * 1.3, 1.5, bh);
      }
      ctx.fillStyle = "#1f2937";
      ctx.font = `600 ${fs}px -apple-system, "Segoe UI", sans-serif`;
      ctx.textBaseline = "top";
      ctx.textAlign = "left";
      ctx.fillText(`${d.label} (${d.unit})${ssid ? `, ${ssid}` : ""}${band ? `, ${band} GHz` : ""}`, x0, y0);
      ctx.font = `${fs * 0.9}px -apple-system, "Segoe UI", sans-serif`;
      const ly = y0 + fs * 1.3 + bh + fs * 0.3;
      ctx.fillText(String(d.lo), x0, ly);
      ctx.textAlign = "right";
      ctx.fillText(String(d.hi), x0 + bw, ly);
      const tx = x0 + (bw * (thr - d.lo)) / (d.hi - d.lo);
      if (tx > x0 && tx < x0 + bw) {
        ctx.fillRect(tx - 1, y0 + fs * 1.1, 2, bh + fs * 0.4);
        ctx.textAlign = "center";
        ctx.fillText(String(thr), tx, ly);
      }
      ctx.textAlign = "left";
    }
  }

  /** Canvas click position in plan pixels. */
  function planPoint(e: MouseEvent): { x: number; y: number } | null {
    if (!canvas || !plan) return null;
    const r = canvas.getBoundingClientRect();
    const x = ((e.clientX - r.left) / r.width) * plan.width;
    const y = ((e.clientY - r.top) / r.height) * plan.height;
    if (!(x >= 0 && y >= 0 && x <= plan.width && y <= plan.height)) return null;
    return { x, y };
  }

  async function onCanvasClick(e: MouseEvent) {
    const p = planPoint(e);
    if (!p || !plan) return;
    error = "";
    if (mode === "scale") {
      if (!scaleA || scaleB) {
        scaleA = p;
        scaleB = null;
      } else scaleB = p;
      return;
    }
    if (mode === "delete") {
      const r = canvas!.getBoundingClientRect();
      const tol = (14 / r.width) * plan.width;
      let best = -1;
      let bestD = tol * tol;
      samples.forEach((s, i) => {
        const d = (s.x - p.x) ** 2 + (s.y - p.y) ** 2;
        if (d <= bestD) { bestD = d; best = i; }
      });
      if (best >= 0) removeSample(best);
      return;
    }
    if (scanning) return;
    await scanAt(p);
  }

  async function scanAt(p: { x: number; y: number }) {
    const scans: SurveyScan[] = [];
    try {
      for (let i = 0; i < scansPerPoint; i++) {
        scanning = { ...p, n: i + 1 };
        scans.push(await invoke<SurveyScan>("survey_scan"));
      }
      const last = scans[scans.length - 1];
      lastScan = last;
      const merged = mergeScans(scans);
      const s: Sample = { x: p.x, y: p.y, atMs: last.atMs || Date.now(), readings: merged.readings, link: merged.link };
      survey.samples = [...survey.samples, s];
      survey.dirty = true;
      info = `Point ${survey.samples.length}: ${merged.readings.length} APs heard`;
    } catch (e) {
      error = String(e);
    } finally {
      scanning = null;
    }
  }

  function removeSample(i: number) {
    survey.samples = survey.samples.filter((_, j) => j !== i);
    survey.dirty = true;
  }

  function undo() {
    if (samples.length) removeSample(samples.length - 1);
  }

  function applyScale() {
    const d = Number(scaleDist);
    if (!scaleA || !scaleB || !(d > 0)) {
      error = "Click two points on the plan, then enter the real distance between them.";
      return;
    }
    const px = Math.hypot(scaleB.x - scaleA.x, scaleB.y - scaleA.y);
    const m = unit === "ft" ? d * M_PER_FT : d;
    survey.scale = { pxPerM: px / m, unit };
    survey.dirty = true;
    scaleA = scaleB = null;
    scaleDist = "";
    mode = "survey";
    info = `Scale set: ${(px / m).toFixed(1)} px per metre`;
  }

  function setUnit(u: "m" | "ft") {
    survey.scale = { ...survey.scale, unit: u };
  }

  async function confirmDiscard(): Promise<boolean> {
    if (!survey.dirty || !survey.samples.length) return true;
    return ask("Discard the current survey points? Save the survey first to keep them.", { title: "Wi-Fi Site Survey", kind: "warning" });
  }

  async function openPlan() {
    error = "";
    if (!(await confirmDiscard())) return;
    const path = await open({ multiple: false, filters: [{ name: "Floor plan", extensions: IMAGE_EXT }] });
    if (typeof path !== "string") return;
    try {
      const url = await invoke<string>("survey_read_image", { path });
      const img = await new Promise<HTMLImageElement>((res, rej) => {
        const i = new Image();
        i.onload = () => res(i);
        i.onerror = () => rej(new Error("could not read the picture"));
        i.src = url;
      });
      const name = path.split(/[\\/]/).pop() ?? "plan";
      survey.clear();
      survey.name = name.replace(/\.[^.]+$/, "");
      survey.plan = { name, image: url, width: img.naturalWidth, height: img.naturalHeight };
      mode = "scale";
      info = "Set the scale: click two points a known distance apart (a doorway or wall), then enter the distance.";
    } catch (e) {
      error = String(e);
    }
  }

  async function blankPlan() {
    error = "";
    if (!(await confirmDiscard())) return;
    const w = Number(blankW);
    const h = Number(blankH);
    if (!(w > 0 && h > 0 && w <= 1000 && h <= 1000)) {
      error = "Blank plan size must be 1 to 1000 on each side.";
      return;
    }
    const u = unit;
    const toM = u === "ft" ? M_PER_FT : 1;
    const pxPerM = Math.min(40, 4000 / Math.max(w * toM, h * toM));
    survey.clear();
    survey.name = "Blank plan";
    survey.plan = { name: "", image: "", width: Math.round(w * toM * pxPerM), height: Math.round(h * toM * pxPerM) };
    survey.scale = { pxPerM, unit: u };
    mode = "survey";
  }

  async function openSurvey() {
    error = "";
    if (!(await confirmDiscard())) return;
    const path = await open({ multiple: false, filters: [{ name: "Net3PO survey", extensions: SURVEY_EXT }] });
    if (typeof path !== "string") return;
    try {
      survey.load(await invoke<SurveyFile>("survey_open", { path }));
      mode = "survey";
      info = `Opened ${survey.samples.length} points`;
    } catch (e) {
      error = String(e);
    }
  }

  async function saveSurvey() {
    const f = survey.file();
    if (!f) return;
    const path = await save({ defaultPath: `${safeName(survey.name || "survey")}.n3survey`, filters: [{ name: "Net3PO survey", extensions: SURVEY_EXT }] });
    if (!path) return;
    try {
      await invoke("survey_save", { path, survey: f });
      survey.dirty = false;
      info = `Saved ${path.split(/[\\/]/).pop()}`;
    } catch (e) {
      error = String(e);
    }
  }

  async function newSurvey() {
    if (!(await confirmDiscard())) return;
    survey.clear();
    heat = null;
    aps = [];
    lastScan = null;
    info = "";
  }

  async function allowLocation() {
    asked = true;
    await invoke("wifi_request_location");
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 1000));
      const st = await invoke<Location>("wifi_location");
      if (st !== "notDetermined") {
        if (lastScan) lastScan = { ...lastScan, location: st };
        return;
      }
    }
  }

  function strongest(s: Sample): Reading | undefined {
    return s.readings.find((r) => (!ssid || r.ssid === ssid) && (!band || r.band === band));
  }

  function fmtVal(v: number | null | undefined): string {
    if (v == null) return "";
    return Number.isInteger(v) ? String(v) : v.toFixed(1);
  }

  function pointValue(s: Sample): number | null {
    const hits = s.readings.filter((r) => (!ssid || r.ssid === ssid) && (!band || r.band === band));
    const best = hits[0];
    switch (metric) {
      case "signal": return best?.rssiDbm ?? null;
      case "snr": return best ? best.rssiDbm - (best.noiseDbm ?? -95) : null;
      case "noise": {
        const n = s.readings.map((r) => r.noiseDbm).filter((x): x is number => x != null);
        return n.length ? Math.min(...n) : (s.link?.noiseDbm ?? null);
      }
      case "apCount": return hits.filter((r) => r.rssiDbm >= -75).length;
      case "secondSignal": return hits[1]?.rssiDbm ?? null;
      case "txRate": return s.link?.txRateMbps ?? null;
      // Co-channel needs the radio grouping in Rust; the heatmap shows it.
      case "coChannel": return null;
    }
  }

  function meets(v: number | null): boolean | null {
    if (v == null) return null;
    return def.lowerBetter ? v <= threshold : v >= threshold;
  }

  function areaText(): string {
    if (!plan || !pxPerM) return "";
    const m2 = (plan.width / pxPerM) * (plan.height / pxPerM);
    return unit === "ft" ? `${Math.round(m2 / (M_PER_FT * M_PER_FT))} sq ft` : `${Math.round(m2)} m²`;
  }

  function report(): Report | null {
    if (!plan) return null;
    const filterText = [ssid && `SSID ${ssid}`, band && `${band} GHz`].filter(Boolean).join(", ") || "all networks";
    return {
      title: `Wi-Fi site survey: ${survey.name || "survey"}`,
      subtitle: `${def.label} heatmap, ${filterText}`,
      tool: "Wi-Fi Site Survey",
      sections: [
        {
          title: "Summary",
          blocks: [
            {
              type: "keyValues",
              items: [
                { key: "Floor plan", value: plan.name || "Blank plan" },
                { key: "Plan size", value: pxPerM ? `${dist(plan.width)} x ${dist(plan.height)} (${areaText()})` : `${plan.width} x ${plan.height} px (no scale set)` },
                { key: "Points", value: String(samples.length) },
                { key: "Metric", value: `${def.label} (${def.unit})` },
                { key: "Networks", value: filterText },
                { key: "Requirement", value: `${def.lowerBetter ? "at most" : "at least"} ${threshold} ${def.unit}` },
                { key: "Area meeting it", value: heat?.coveragePct != null ? `${heat.coveragePct.toFixed(0)}% of the surveyed area` : "no data" },
                { key: "Fill radius", value: dist(radiusPx) },
              ],
            },
            { type: "paragraph", text: `${def.help} Areas more than ${dist(radiusPx)} from any point are left blank. Values between points are interpolated (inverse distance weighting) and do not account for walls.` },
          ],
        },
        ...(aps.length
          ? [{
              title: "Access points",
              blocks: [{
                type: "table" as const,
                headers: ["SSID", "BSSID", "Band", "Ch", "Width", "Best dBm", "Points heard"],
                rows: aps.map((a) => [a.ssid || "(hidden)", a.bssid, `${a.band} GHz`, String(a.channel), a.widthMhz ? `${a.widthMhz} MHz` : "", String(a.bestDbm), String(a.heard)]),
              }],
            }]
          : []),
        {
          title: "Survey points",
          blocks: [{
            type: "table",
            headers: ["#", "Time", "X", "Y", "Strongest", "Signal dBm", def.label, "Meets"],
            rows: samples.map((s, i) => {
              const st = strongest(s);
              const v = pointValue(s);
              const ok = meets(v);
              return [String(i + 1), new Date(s.atMs).toLocaleTimeString(), dist(s.x), dist(s.y), st ? st.ssid || st.bssid || `ch ${st.channel}` : "", st ? String(st.rssiDbm) : "", fmtVal(v), ok == null ? "" : ok ? "yes" : "no"];
            }),
          }],
        },
        ...(survey.notes.trim() ? [{ title: "Notes", blocks: [{ type: "paragraph" as const, text: survey.notes.trim() }] }] : []),
      ],
    };
  }

  const covClass = $derived(heat?.coveragePct == null ? "" : heat.coveragePct >= 95 ? "ok" : heat.coveragePct >= 80 ? "warn" : "bad");
</script>

<div class="wl">
  <header>
    <h1>Wi-Fi Site Survey</h1>
    <p class="wl-sub">Walk a floor plan and click where you stand to take a scan. Builds signal, SNR, noise, AP count, co-channel, roaming overlap and link rate heatmaps from the points.</p>
  </header>

  <div class="wl-row">
    <button class="btn go" onclick={openPlan}>Open floor plan</button>
    <button class="btn" onclick={openSurvey}>Open survey</button>
    {#if plan}
      <button class="btn" onclick={saveSurvey}>Save survey{survey.dirty ? " *" : ""}</button>
      <button class="wl-link" onclick={newSurvey}>New</button>
    {/if}
    <div style="margin-left:auto">
      <ExportMenu build={report} name={`survey-${survey.name || "plan"}`} disabled={!plan} />
    </div>
  </div>

  {#if error}<div class="wl-error">{error}</div>{/if}

  {#if !plan}
    <div class="wl-box">
      <p class="small">Open a floor plan picture (PNG, JPEG, GIF, WebP or BMP; export PDF plans to PNG first), or start on a blank grid:</p>
      <div class="wl-row" style="margin:0">
        <label class="wl-field"><span>Width</span><input class="wl-num" type="number" min="1" max="1000" bind:value={blankW} /></label>
        <label class="wl-field"><span>Depth</span><input class="wl-num" type="number" min="1" max="1000" bind:value={blankH} /></label>
        <div class="wl-field"><span>Unit</span>
          <div class="wl-seg">{#each ["m", "ft"] as const as u (u)}<button class:on={unit === u} onclick={() => setUnit(u)}>{u}</button>{/each}</div>
        </div>
        <button class="btn" onclick={blankPlan}>Blank plan</button>
      </div>
      <ul class="wl-notes">
        <li>Each point runs a normal Wi-Fi scan (a few seconds). Stand still at the spot you clicked until it finishes.</li>
        <li>Take points every few metres along corridors and inside rooms; the heatmap only fills within the fill radius of a point.</li>
        <li>Scans only listen for beacons. Results depend on this computer's adapter and antennas, which are usually weaker than a phone's or a dedicated survey adapter's.</li>
      </ul>
    </div>
  {:else}
    <div class="wl-row">
      <div class="wl-field"><span>Click to</span>
        <div class="wl-seg">
          <button class:on={mode === "survey"} onclick={() => (mode = "survey")}>Scan here</button>
          <button class:on={mode === "scale"} onclick={() => { mode = "scale"; scaleA = scaleB = null; }}>Set scale</button>
          <button class:on={mode === "delete"} onclick={() => (mode = "delete")}>Delete point</button>
        </div>
      </div>
      {#if mode === "survey"}
        <label class="wl-field"><span>Scans per point</span>
          <select bind:value={scansPerPoint}>{#each [1, 2, 3] as n (n)}<option value={n}>{n}{n > 1 ? " (averaged)" : ""}</option>{/each}</select>
        </label>
      {/if}
      {#if mode === "scale"}
        <label class="wl-field"><span>Distance between the two points</span>
          <input class="wl-num" type="number" min="0" step="any" bind:value={scaleDist} placeholder={scaleA && scaleB ? "distance" : "click 2 points"} onkeydown={(e) => e.key === "Enter" && applyScale()} />
        </label>
        <div class="wl-field"><span>Unit</span>
          <div class="wl-seg">{#each ["m", "ft"] as const as u (u)}<button class:on={unit === u} onclick={() => setUnit(u)}>{u}</button>{/each}</div>
        </div>
        <button class="btn go" onclick={applyScale} disabled={!scaleA || !scaleB}>Set scale</button>
      {/if}
      {#if samples.length}<button class="wl-link" onclick={undo}>Undo last point</button>{/if}
      <span class="small muted">
        {#if scanning}Scanning point {samples.length + 1}{scansPerPoint > 1 ? ` (${scanning.n} of ${scansPerPoint})` : ""}... stay put{:else}{info}{/if}
      </span>
    </div>

    {#if needsLocation}
      <div class="wl-box notice">
        <div>
          <strong>Location access needed for SSIDs and BSSIDs.</strong>
          <span class="small">macOS hides network names and BSSIDs without Location Services access. Signal heatmaps still work, but SSID filters, AP positions and co-channel counts need it.</span>
          {#if lastScan?.location === "denied" || asked}<span class="small muted">If no prompt appears, open System Settings &gt; Privacy &amp; Security &gt; Location Services and turn on Net3PO.</span>{/if}
        </div>
        {#if lastScan?.location === "notDetermined"}<button class="btn go" onclick={allowLocation}>Allow location</button>{/if}
      </div>
    {:else if lastScan?.warning}
      <div class="wl-box notice small">{lastScan.warning}</div>
    {/if}

    <div class="wl-row">
      <label class="wl-field"><span>Heatmap</span>
        <select value={metric} onchange={(e) => changeMetric(e.currentTarget.value as Metric)}>
          {#each Object.entries(METRICS) as [id, m] (id)}<option value={id}>{m.label}</option>{/each}
        </select>
      </label>
      <label class="wl-field"><span>SSID</span>
        <select bind:value={ssid}><option value="">All networks</option>{#each ssids as s (s)}<option value={s}>{s}</option>{/each}</select>
      </label>
      <div class="wl-field"><span>Band</span>
        <div class="wl-seg">
          {#each ["", "2.4", "5", "6"] as const as b (b)}<button class:on={band === b} onclick={() => (band = b)}>{b ? `${b} GHz` : "All"}</button>{/each}
        </div>
      </div>
      <label class="wl-field"><span>Requirement ({def.lowerBetter ? "at most" : "at least"}, {def.unit})</span><input class="wl-num" type="number" step="any" bind:value={threshold} /></label>
      <label class="wl-field"><span>Fill radius ({pxPerM ? unit : "share of plan"})</span>
        {#if pxPerM}<input class="wl-num" type="number" min="1" max="200" step="any" bind:value={radiusM} />{:else}<input class="wl-num" disabled value="15%" />{/if}
      </label>
      <label class="wl-field"><span>Opacity</span><input type="range" min="0.1" max="1" step="0.05" bind:value={opacity} /></label>
      <label class="wl-check"><input type="checkbox" bind:checked={showPoints} /> Points</label>
      <label class="wl-check"><input type="checkbox" bind:checked={showAps} /> Estimated APs</label>
    </div>
    <p class="small muted" style="margin:-0.4rem 0 0.8rem">{def.help}</p>

    <div class="wl-tiles">
      <div class="wl-tile"><div class="k">Points</div><div class="v">{samples.length}</div><div class="u">{heat ? `${heat.grid.points} with ${def.label.toLowerCase()} data` : ""}</div></div>
      <div class="wl-tile"><div class="k">Meets requirement</div><div class="v {covClass}">{heat?.coveragePct != null ? `${heat.coveragePct.toFixed(0)}%` : "-"}</div><div class="u">of the surveyed area</div></div>
      <div class="wl-tile"><div class="k">{def.label} range</div><div class="v small-v">{heat?.grid.min != null ? `${fmtVal(heat.grid.min)} to ${fmtVal(heat.grid.max)}` : "-"}</div><div class="u">{def.unit}</div></div>
      <div class="wl-tile"><div class="k">APs heard</div><div class="v">{aps.length}</div><div class="u">{ssids.length} SSIDs</div></div>
      <div class="wl-tile"><div class="k">Plan</div><div class="v small-v">{pxPerM ? `${dist(plan.width)} x ${dist(plan.height)}` : "no scale"}</div><div class="u">{pxPerM ? areaText() : "Set scale for distances"}</div></div>
    </div>

    <div class="plan" class:crosshair={mode !== "delete"} class:busy={!!scanning}>
      <canvas
        bind:this={canvas}
        data-chart="{def.label} heatmap{ssid ? `, ${ssid}` : ''}{band ? `, ${band} GHz` : ''}"
        onclick={onCanvasClick}
        aria-label="Floor plan with {def.label} heatmap; click to {mode === 'survey' ? 'scan at that spot' : mode === 'scale' ? 'set a scale point' : 'delete the nearest point'}"
      ></canvas>
    </div>

    {#if aps.length}
      <h2>Access points</h2>
      <div class="scroll">
        <table>
          <thead><tr><th>SSID</th><th>BSSID</th><th>Band</th><th class="r">Ch</th><th class="r">Width</th><th class="r">Best dBm</th><th class="r">Points</th></tr></thead>
          <tbody>
            {#each aps as a (a.bssid)}
              <tr class:dim={!!ssid && a.ssid !== ssid}>
                <td>{a.ssid || "(hidden)"}</td><td class="mono">{a.bssid}</td><td>{a.band} GHz</td><td class="r mono">{a.channel}</td><td class="r">{a.widthMhz || ""}</td><td class="r mono">{a.bestDbm}</td><td class="r">{a.heard}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    {#if samples.length}
      <h2>Points</h2>
      <div class="scroll">
        <table>
          <thead><tr><th>#</th><th>Time</th><th>Position</th><th>Strongest</th><th class="r">dBm</th><th class="r">{def.label}</th><th class="r">APs</th><th></th></tr></thead>
          <tbody>
            {#each samples as s, i (i)}
              {@const st = strongest(s)}
              {@const v = pointValue(s)}
              {@const ok = meets(v)}
              <tr>
                <td>{i + 1}</td>
                <td class="mono small">{new Date(s.atMs).toLocaleTimeString()}</td>
                <td class="mono small">{dist(s.x)}, {dist(s.y)}</td>
                <td>{st ? st.ssid || st.bssid || `ch ${st.channel}` : ""}</td>
                <td class="r mono">{st?.rssiDbm ?? ""}</td>
                <td class="r mono {ok == null ? '' : ok ? 'ok' : 'bad'}">{fmtVal(v)}</td>
                <td class="r">{s.readings.length}</td>
                <td class="r"><button class="wl-link" onclick={() => removeSample(i)}>Delete</button></td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    <h2>Notes</h2>
    <textarea bind:value={survey.notes} oninput={() => (survey.dirty = true)} placeholder="Building, floor, adapter used, anything to remember. Saved with the survey and included in the report." maxlength="20000"></textarea>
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
  .btn:disabled {
    opacity: 0.5;
    cursor: default;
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
  .small-v {
    font-size: 0.95rem !important;
  }
  .plan {
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
    line-height: 0;
    margin-bottom: 1rem;
  }
  .plan canvas {
    width: 100%;
    height: auto;
    display: block;
  }
  .plan.crosshair canvas {
    cursor: crosshair;
  }
  .plan.busy canvas {
    cursor: progress;
  }
  .scroll {
    max-height: 22rem;
    overflow: auto;
    margin-bottom: 1rem;
  }
</style>
