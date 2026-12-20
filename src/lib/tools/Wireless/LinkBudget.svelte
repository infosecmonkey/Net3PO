<script lang="ts">
  // RF link budget: EIRP, free-space path loss, received level, fade margin,
  // SNR and Fresnel clearance, with wall and obstacle losses, plus a power
  // and antenna gain converter.
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import type { Report } from "$lib/report/types";
  import "./wireless.css";

  interface Result { eirpDbm: number; eirpMw: number; fsplDb: number; rxDbm: number; marginDb: number; snrDb: number; fresnelM: number; fresnel60M: number; maxDistanceM: number }
  interface Material { name: string; lossDb: [number, number, number] }
  interface Converted { dbm: number; mw: number; w: number; dbw: number; dbi: number; dbd: number }

  const UNITS = { m: 1, km: 1000, ft: 0.3048, mi: 1609.344 } as const;
  type Unit = keyof typeof UNITS;
  const FREQS = [
    { label: "2.4 GHz (ch 6)", mhz: 2437 },
    { label: "5 GHz (ch 36)", mhz: 5180 },
    { label: "5 GHz (ch 100)", mhz: 5500 },
    { label: "5.8 GHz (ch 157)", mhz: 5785 },
    { label: "6 GHz (ch 37)", mhz: 6135 },
  ];

  let txPower = $state(20);
  let txCable = $state(0);
  let txGain = $state(3);
  let rxGain = $state(3);
  let rxCable = $state(0);
  let freq = $state(5180);
  let distance = $state(30);
  let unit = $state<Unit>("m");
  let manualLoss = $state(0);
  let sensitivity = $state(-82);
  let noise = $state(-92);
  let materials = $state<Material[]>([]);
  let obstacles = $state<{ name: string; count: number }[]>([]);
  let pick = $state("");
  let result = $state<Result | null>(null);
  let error = $state("");

  let convValue = $state(20);
  let convUnit = $state("dbm");
  let conv = $state<Converted | null>(null);
  let convError = $state("");

  onMount(async () => {
    materials = await invoke<Material[]>("rf_materials");
  });

  const bandIndex = $derived(freq < 3000 ? 0 : freq < 5925 ? 1 : 2);
  const obstacleLoss = $derived(
    obstacles.reduce((sum, o) => sum + (materials.find((m) => m.name === o.name)?.lossDb[bandIndex] ?? 0) * o.count, 0),
  );
  const distanceM = $derived((Number(distance) || 0) * UNITS[unit]);

  $effect(() => {
    const input = {
      txPowerDbm: Number(txPower),
      txCableDb: Number(txCable) || 0,
      txGainDbi: Number(txGain) || 0,
      rxGainDbi: Number(rxGain) || 0,
      rxCableDb: Number(rxCable) || 0,
      freqMhz: Number(freq),
      distanceM: distanceM,
      extraLossDb: (Number(manualLoss) || 0) + obstacleLoss,
      rxSensitivityDbm: Number(sensitivity),
      noiseDbm: Number(noise),
    };
    invoke<Result>("rf_link_budget", { input })
      .then((r) => {
        result = r;
        error = "";
      })
      .catch((e) => {
        result = null;
        error = String(e);
      });
  });

  $effect(() => {
    const v = Number(convValue), u = convUnit;
    invoke<Converted>("rf_convert", { value: v, unit: u })
      .then((c) => {
        conv = c;
        convError = "";
      })
      .catch((e) => {
        conv = null;
        convError = String(e);
      });
  });

  function addObstacle() {
    if (!pick) return;
    const o = obstacles.find((x) => x.name === pick);
    if (o) o.count += 1;
    else obstacles.push({ name: pick, count: 1 });
    pick = "";
  }

  function dist(m: number): string {
    if (unit === "ft" || unit === "mi") {
      const ft = m / 0.3048;
      return ft >= 5280 ? `${(ft / 5280).toFixed(2)} mi` : `${Math.round(ft)} ft`;
    }
    return m >= 1000 ? `${(m / 1000).toFixed(2)} km` : `${m.toFixed(1)} m`;
  }
  function len(m: number): string {
    return unit === "ft" || unit === "mi" ? `${(m / 0.3048).toFixed(1)} ft` : `${m.toFixed(2)} m`;
  }
  const marginClass = (m: number) => (m < 0 ? "bad" : m < 10 ? "warn" : "ok");
  const fmt = (v: number) => (Math.abs(v) >= 1000 || (v !== 0 && Math.abs(v) < 0.01) ? v.toExponential(3) : String(v));

  function report(): Report | null {
    if (!result) return null;
    const r = result;
    return {
      title: `RF link budget: ${dist(distanceM)} at ${freq} MHz`,
      subtitle: `Fade margin ${r.marginDb} dB, SNR ${r.snrDb} dB`,
      tool: "RF Link Budget",
      sections: [
        {
          title: "Inputs",
          blocks: [
            {
              type: "keyValues",
              items: [
                { key: "Transmit power", value: `${txPower} dBm` },
                { key: "Transmit cable loss", value: `${txCable} dB` },
                { key: "Transmit antenna gain", value: `${txGain} dBi` },
                { key: "Receive antenna gain", value: `${rxGain} dBi` },
                { key: "Receive cable loss", value: `${rxCable} dB` },
                { key: "Frequency", value: `${freq} MHz` },
                { key: "Distance", value: dist(distanceM) },
                { key: "Obstacles", value: obstacles.map((o) => `${o.count} x ${o.name}`).join(", ") || "none" },
                { key: "Other losses", value: `${(Number(manualLoss) || 0) + obstacleLoss} dB total` },
                { key: "Receive sensitivity", value: `${sensitivity} dBm` },
                { key: "Noise floor", value: `${noise} dBm` },
              ],
            },
          ],
        },
        {
          title: "Result",
          blocks: [
            {
              type: "keyValues",
              items: [
                { key: "EIRP", value: `${r.eirpDbm} dBm (${r.eirpMw} mW)` },
                { key: "Free-space path loss", value: `${r.fsplDb} dB` },
                { key: "Received level", value: `${r.rxDbm} dBm` },
                { key: "Fade margin", value: `${r.marginDb} dB` },
                { key: "SNR", value: `${r.snrDb} dB` },
                { key: "First Fresnel zone radius (midpoint)", value: len(r.fresnelM) },
                { key: "60 percent clearance", value: len(r.fresnel60M) },
                { key: "Distance at 0 dB margin", value: dist(r.maxDistanceM) },
              ],
            },
          ],
        },
        {
          title: "Assumptions",
          blocks: [{ type: "paragraph", text: "Free-space loss plus the listed obstacle losses. Obstacle losses are typical values; real walls vary. Outdoor links also need clear line of sight and Fresnel clearance; plan 10 to 20 dB fade margin for rain, fading and alignment." }],
        },
      ],
    };
  }
</script>

<div class="wl">
  <header>
    <h1>RF Link Budget</h1>
    <p class="wl-sub">EIRP, free-space path loss, received signal, fade margin, SNR and Fresnel clearance for a point-to-point bridge or an AP through walls.</p>
  </header>

  <div class="cols">
    <div>
      <div class="wl-box">
        <div class="wl-lbl" style="margin-bottom:0.5rem">Transmitter</div>
        <div class="wl-row">
          <label class="wl-field"><span>Power (dBm)</span><input class="wl-num" type="number" step="0.5" bind:value={txPower} use:selectOnFocus /></label>
          <label class="wl-field"><span>Cable loss (dB)</span><input class="wl-num" type="number" step="0.5" min="0" bind:value={txCable} use:selectOnFocus /></label>
          <label class="wl-field"><span>Antenna gain (dBi)</span><input class="wl-num" type="number" step="0.5" bind:value={txGain} use:selectOnFocus /></label>
        </div>
        <div class="wl-lbl" style="margin-bottom:0.5rem">Path</div>
        <div class="wl-row">
          <label class="wl-field"><span>Frequency (MHz)</span><input class="wl-num" type="number" bind:value={freq} use:selectOnFocus /></label>
          <label class="wl-field"><span>Preset</span>
            <select onchange={(e) => { const v = Number(e.currentTarget.value); if (v) freq = v; e.currentTarget.value = ""; }}>
              <option value="">choose...</option>
              {#each FREQS as f (f.mhz)}<option value={f.mhz}>{f.label}</option>{/each}
            </select>
          </label>
          <label class="wl-field"><span>Distance</span><input class="wl-num" type="number" min="0" step="any" bind:value={distance} use:selectOnFocus /></label>
          <label class="wl-field"><span>Unit</span>
            <select bind:value={unit}>{#each Object.keys(UNITS) as u (u)}<option value={u}>{u}</option>{/each}</select>
          </label>
        </div>
        <div class="wl-row">
          <label class="wl-field"><span>Add obstacle</span>
            <select bind:value={pick} onchange={addObstacle}>
              <option value="">choose a wall or obstacle...</option>
              {#each materials as m (m.name)}<option value={m.name}>{m.name} ({m.lossDb[bandIndex]} dB)</option>{/each}
            </select>
          </label>
          <label class="wl-field"><span>Other loss (dB)</span><input class="wl-num" type="number" min="0" step="0.5" bind:value={manualLoss} use:selectOnFocus /></label>
        </div>
        {#if obstacles.length}
          <div class="obs">
            {#each obstacles as o, i (o.name)}
              <span class="wl-badge">
                <input class="cnt" type="number" min="1" max="50" bind:value={o.count} aria-label="Count" /> x {o.name}
                ({(materials.find((m) => m.name === o.name)?.lossDb[bandIndex] ?? 0) * o.count} dB)
                <button class="wl-link" onclick={() => obstacles.splice(i, 1)} aria-label="Remove">x</button>
              </span>
            {/each}
            <span class="small muted">Typical values at {["2.4", "5", "6"][bandIndex]} GHz; real walls vary.</span>
          </div>
        {/if}
        <div class="wl-lbl" style="margin:0.7rem 0 0.5rem">Receiver</div>
        <div class="wl-row">
          <label class="wl-field"><span>Antenna gain (dBi)</span><input class="wl-num" type="number" step="0.5" bind:value={rxGain} use:selectOnFocus /></label>
          <label class="wl-field"><span>Cable loss (dB)</span><input class="wl-num" type="number" step="0.5" min="0" bind:value={rxCable} use:selectOnFocus /></label>
          <label class="wl-field"><span>Sensitivity (dBm)</span><input class="wl-num" type="number" step="1" bind:value={sensitivity} use:selectOnFocus /></label>
          <label class="wl-field"><span>Noise floor (dBm)</span><input class="wl-num" type="number" step="1" bind:value={noise} use:selectOnFocus /></label>
        </div>
        <p class="small muted" style="margin:0">Sensitivity is the level the radio needs for the rate you want; take it from the data sheet. The 802.11 minimum is -82 dBm for MCS0 at 20 MHz; high MCS rates need far more signal.</p>
      </div>
    </div>

    <div>
      {#if error}<div class="wl-error">{error}</div>{/if}
      {#if result}
        <div style="display:flex;justify-content:flex-end"><ExportMenu build={report} name="rf-link-budget" /></div>
        <div class="wl-tiles">
          <div class="wl-tile"><div class="k">EIRP</div><div class="v">{result.eirpDbm} dBm</div><div class="u">{result.eirpMw} mW</div></div>
          <div class="wl-tile"><div class="k">Free-space loss</div><div class="v">{result.fsplDb} dB</div></div>
          <div class="wl-tile"><div class="k">Received level</div><div class="v">{result.rxDbm} dBm</div></div>
          <div class="wl-tile"><div class="k">Fade margin</div><div class="v {marginClass(result.marginDb)}">{result.marginDb} dB</div><div class="u">above sensitivity</div></div>
          <div class="wl-tile"><div class="k">SNR</div><div class="v {result.snrDb < 20 ? (result.snrDb < 10 ? 'bad' : 'warn') : 'ok'}">{result.snrDb} dB</div></div>
          <div class="wl-tile"><div class="k">Fresnel zone (midpoint)</div><div class="v">{len(result.fresnelM)}</div><div class="u">keep {len(result.fresnel60M)} clear (60%)</div></div>
          <div class="wl-tile"><div class="k">Range at 0 dB margin</div><div class="v">{dist(result.maxDistanceM)}</div><div class="u">same losses</div></div>
        </div>
        <ul class="wl-notes">
          <li>Outdoor bridges: plan 10 to 20 dB of fade margin and clear line of sight through 60 percent of the first Fresnel zone.</li>
          <li>Indoor: aim for -67 dBm or better and 25 dB SNR for voice and video, -70 dBm and 20 dB for data.</li>
          <li>Check the EIRP against the limit for the band and country.</li>
        </ul>
      {/if}

      <h2>Unit converter</h2>
      <div class="wl-row">
        <label class="wl-field"><span>Value</span><input class="wl-num" type="number" step="any" bind:value={convValue} use:selectOnFocus /></label>
        <label class="wl-field"><span>Unit</span>
          <select bind:value={convUnit}>
            <option value="dbm">dBm</option><option value="mw">mW</option><option value="w">W</option><option value="dbw">dBW</option>
            <option value="dbi">dBi</option><option value="dbd">dBd</option>
          </select>
        </label>
      </div>
      {#if convError}<div class="wl-error">{convError}</div>{/if}
      {#if conv}
        {#if convUnit === "dbi" || convUnit === "dbd"}
          <div class="wl-tiles">
            <div class="wl-tile"><div class="k">dBi</div><div class="v">{conv.dbi}</div></div>
            <div class="wl-tile"><div class="k">dBd</div><div class="v">{conv.dbd}</div></div>
          </div>
          <p class="small muted">dBi = dBd + 2.15 (a dipole has 2.15 dBi gain).</p>
        {:else}
          <div class="wl-tiles">
            <div class="wl-tile"><div class="k">dBm</div><div class="v">{conv.dbm}</div></div>
            <div class="wl-tile"><div class="k">mW</div><div class="v">{fmt(conv.mw)}</div></div>
            <div class="wl-tile"><div class="k">W</div><div class="v">{fmt(conv.w)}</div></div>
            <div class="wl-tile"><div class="k">dBW</div><div class="v">{conv.dbw}</div></div>
          </div>
          <p class="small muted">+3 dB doubles the power, +10 dB is ten times.</p>
        {/if}
      {/if}
    </div>
  </div>
</div>

<style>
  .cols {
    display: grid;
    grid-template-columns: minmax(0, 1.1fr) minmax(0, 1fr);
    gap: 1.2rem;
    align-items: start;
  }
  @media (max-width: 1000px) {
    .cols {
      grid-template-columns: 1fr;
    }
  }
  .obs {
    display: flex;
    flex-wrap: wrap;
    gap: 0.4rem;
    align-items: center;
  }
  .obs .wl-badge {
    font-size: 0.76rem;
    color: var(--fg);
    padding: 0.15rem 0.4rem;
  }
  .cnt {
    width: 3rem;
    padding: 0.05rem 0.25rem !important;
    font-size: 0.76rem !important;
  }
</style>
