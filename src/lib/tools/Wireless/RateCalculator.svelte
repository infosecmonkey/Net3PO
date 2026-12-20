<script lang="ts">
  // 802.11n/ac/ax/be PHY rates by MCS, streams, width and guard interval;
  // frame airtime at a legacy rate vs a modern MCS; beacon overhead.
  import { invoke } from "@tauri-apps/api/core";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import type { Report } from "$lib/report/types";
  import "./wireless.css";

  type Phy = "ht" | "vht" | "he" | "eht";
  interface Row { mcs: number; htIndex: number | null; modulation: string; coding: string; rateMbps: number; valid: boolean }
  interface Table { rows: Row[]; tones: number; symbolUs: number; guardIntervals: number[]; widths: number[]; maxNss: number }

  const PHYS: { id: Phy; label: string; widths: number[]; gis: number[]; nss: number }[] = [
    { id: "ht", label: "Wi-Fi 4 (802.11n)", widths: [20, 40], gis: [800, 400], nss: 4 },
    { id: "vht", label: "Wi-Fi 5 (802.11ac)", widths: [20, 40, 80, 160], gis: [800, 400], nss: 8 },
    { id: "he", label: "Wi-Fi 6 / 6E (802.11ax)", widths: [20, 40, 80, 160], gis: [800, 1600, 3200], nss: 8 },
    { id: "eht", label: "Wi-Fi 7 (802.11be)", widths: [20, 40, 80, 160, 320], gis: [800, 1600, 3200], nss: 8 },
  ];
  const LEGACY = [1, 2, 5.5, 11, 6, 9, 12, 18, 24, 36, 48, 54];

  let phy = $state<Phy>("he");
  let width = $state(80);
  let nss = $state(2);
  let gi = $state(800);
  let table = $state<Table | null>(null);
  let error = $state("");
  let selected = $state(11);

  let bytes = $state(1500);
  let legacyRate = $state(1);
  let in24 = $state(true);
  let airtime = $state<{ legacyUs: number; modernUs: number } | null>(null);
  let airError = $state("");

  let bSize = $state(300);
  let bRate = $state(1);
  let bInterval = $state(100);
  let bSsids = $state(4);
  let bAps = $state(3);
  let beacon = $state<{ airtimeUs: number; beaconsPerSec: number; utilizationPct: number } | null>(null);
  let bError = $state("");

  const def = $derived(PHYS.find((p) => p.id === phy)!);

  $effect(() => {
    const d = def;
    if (!d.widths.includes(width)) width = d.widths[d.widths.length - 1] >= 80 ? 80 : 40;
    if (!d.gis.includes(gi)) gi = 800;
    if (nss > d.nss) nss = d.nss;
  });

  const query = $derived({ phy, widthMhz: width, nss: Number(nss), giNs: gi });

  $effect(() => {
    const q = query;
    if (!def.widths.includes(q.widthMhz) || !def.gis.includes(q.giNs)) return;
    invoke<Table>("wifi_rate_table", { query: q })
      .then((t) => {
        table = t;
        error = "";
        if (selected > t.rows.length - 1 || !t.rows[selected]?.valid) selected = t.rows.filter((r) => r.valid).at(-1)?.mcs ?? 0;
      })
      .catch((e) => (error = String(e)));
  });

  $effect(() => {
    const q = query, m = selected, b = Number(bytes), lr = Number(legacyRate), band = in24;
    if (!table) return;
    invoke<{ legacyUs: number; modernUs: number }>("wifi_airtime", { bytes: b, legacyRate: lr, in24ghz: band, query: q, mcs: m })
      .then((a) => {
        airtime = a;
        airError = "";
      })
      .catch((e) => {
        airtime = null;
        airError = String(e);
      });
  });

  $effect(() => {
    const input = { bytes: Number(bSize), rateMbps: Number(bRate), intervalTu: Number(bInterval), ssids: Number(bSsids), aps: Number(bAps), in24ghz: in24 };
    invoke<{ airtimeUs: number; beaconsPerSec: number; utilizationPct: number }>("wifi_beacons", { input })
      .then((r) => {
        beacon = r;
        bError = "";
      })
      .catch((e) => {
        beacon = null;
        bError = String(e);
      });
  });

  // Typical single-client TCP goodput: about 50 to 70 percent of the PHY rate.
  const tcp = (r: number) => `${Math.round(r * 0.5)} to ${Math.round(r * 0.7)}`;
  const giLabel = (g: number) => `${g / 1000} us`;

  function report(): Report | null {
    if (!table) return null;
    return {
      title: `802.11 rates: ${def.label}, ${width} MHz, ${nss} stream${nss > 1 ? "s" : ""}, GI ${giLabel(gi)}`,
      subtitle: `${table.tones} data subcarriers, ${table.symbolUs} us symbols`,
      tool: "802.11 Rate Calculator",
      sections: [
        {
          title: "PHY rates",
          blocks: [
            {
              type: "table",
              headers: phy === "ht" ? ["MCS", "HT index", "Modulation", "Coding", "PHY Mbps", "Typical TCP Mbps"] : ["MCS", "Modulation", "Coding", "PHY Mbps", "Typical TCP Mbps"],
              rows: table.rows.map((r) => {
                const cells = [String(r.mcs), r.modulation, r.coding, r.valid ? String(r.rateMbps) : "not valid", r.valid ? tcp(r.rateMbps) : ""];
                if (phy === "ht") cells.splice(1, 0, String(r.htIndex ?? ""));
                return cells;
              }),
            },
          ],
        },
        ...(airtime
          ? [
              {
                title: `Airtime for a ${bytes} byte frame`,
                blocks: [
                  {
                    type: "keyValues" as const,
                    items: [
                      { key: `${legacyRate} Mbps legacy`, value: `${airtime.legacyUs} us` },
                      { key: `MCS ${selected}`, value: `${airtime.modernUs} us (approximate)` },
                    ],
                  },
                ],
              },
            ]
          : []),
        ...(beacon
          ? [
              {
                title: "Beacon overhead",
                blocks: [
                  {
                    type: "keyValues" as const,
                    items: [
                      { key: "Beacon", value: `${bSize} bytes at ${bRate} Mbps, every ${bInterval} TU` },
                      { key: "SSIDs x APs on the channel", value: `${bSsids} x ${bAps}` },
                      { key: "Airtime per beacon", value: `${beacon.airtimeUs} us` },
                      { key: "Beacons per second", value: String(beacon.beaconsPerSec) },
                      { key: "Channel airtime used", value: `${beacon.utilizationPct} percent` },
                    ],
                  },
                ],
              },
            ]
          : []),
        {
          title: "Assumptions",
          blocks: [{ type: "paragraph", text: "PHY rates are for a full-width channel (no OFDMA resource units). Typical TCP is 50 to 70 percent of the PHY rate for one client in good conditions. Airtime counts one frame with its preamble, without contention, ACK or aggregation." }],
        },
      ],
    };
  }
</script>

<div class="wl">
  <header>
    <h1>802.11 Rate Calculator</h1>
    <p class="wl-sub">PHY data rate for every MCS by Wi-Fi generation, channel width, spatial streams and guard interval, how long a frame takes on air, and how much of a channel beacons use.</p>
  </header>

  <div class="wl-row">
    <label class="wl-field"><span>Standard</span>
      <select bind:value={phy}>{#each PHYS as p (p.id)}<option value={p.id}>{p.label}</option>{/each}</select>
    </label>
    <div class="wl-field"><span>Width</span>
      <div class="wl-seg">{#each def.widths as w (w)}<button class:on={width === w} onclick={() => (width = w)}>{w}</button>{/each}</div>
    </div>
    <div class="wl-field"><span>Spatial streams</span>
      <div class="wl-seg">{#each Array.from({ length: def.nss }, (_, i) => i + 1) as n (n)}<button class:on={nss === n} onclick={() => (nss = n)}>{n}</button>{/each}</div>
    </div>
    <div class="wl-field"><span>Guard interval</span>
      <div class="wl-seg">{#each def.gis as g (g)}<button class:on={gi === g} onclick={() => (gi = g)}>{giLabel(g)}</button>{/each}</div>
    </div>
    <div style="margin-left:auto"><ExportMenu build={report} name="wifi-rates" /></div>
  </div>

  {#if error}<div class="wl-error">{error}</div>{/if}

  {#if table}
    <table class="rates">
      <thead>
        <tr>
          <th>MCS</th>
          {#if phy === "ht"}<th>HT index</th>{/if}
          <th>Modulation</th><th>Coding</th><th class="r">PHY Mbps</th><th class="r">Typical TCP Mbps</th><th></th>
        </tr>
      </thead>
      <tbody>
        {#each table.rows as r (r.mcs)}
          <tr class:sel={selected === r.mcs} class:dim={!r.valid} onclick={() => r.valid && (selected = r.mcs)}>
            <td class="mono">{r.mcs}</td>
            {#if phy === "ht"}<td class="mono">{r.htIndex}</td>{/if}
            <td>{r.modulation}</td>
            <td class="mono">{r.coding}</td>
            <td class="mono r">{r.valid ? r.rateMbps : "not valid"}</td>
            <td class="mono r muted">{r.valid ? tcp(r.rateMbps) : ""}</td>
            <td style="width:30%">{#if r.valid}<div class="wl-bar"><i style="width:{(r.rateMbps / Math.max(...table.rows.map((x) => x.rateMbps))) * 100}%"></i></div>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
    <p class="small muted">{table.tones} data subcarriers, {table.symbolUs} us per symbol. Full-width channel; a client on an OFDMA resource unit gets a share. Click a row to use it below.</p>
  {/if}

  <div class="two">
    <div class="wl-box">
      <h2 style="margin-top:0">Frame airtime</h2>
      <div class="wl-row">
        <label class="wl-field"><span>Frame size (bytes)</span><input class="wl-num" type="number" min="14" max="11454" bind:value={bytes} use:selectOnFocus /></label>
        <label class="wl-field"><span>Legacy rate</span>
          <select bind:value={legacyRate}>{#each LEGACY as l (l)}<option value={l}>{l} Mbps</option>{/each}</select>
        </label>
        <label class="wl-check"><input type="checkbox" bind:checked={in24} /> 2.4 GHz</label>
      </div>
      {#if airError}<div class="wl-error">{airError}</div>{/if}
      {#if airtime}
        <div class="wl-tiles">
          <div class="wl-tile"><div class="k">At {legacyRate} Mbps</div><div class="v">{airtime.legacyUs} us</div></div>
          <div class="wl-tile"><div class="k">At MCS {selected}, {width} MHz, {nss}SS</div><div class="v">{airtime.modernUs} us</div><div class="u">approximate</div></div>
          <div class="wl-tile"><div class="k">Difference</div><div class="v">{Math.round(airtime.legacyUs / Math.max(airtime.modernUs, 1))}x</div><div class="u">longer at the legacy rate</div></div>
        </div>
        <p class="small muted">One frame with its preamble. Contention, ACKs and aggregation are not counted.</p>
      {/if}
    </div>

    <div class="wl-box">
      <h2 style="margin-top:0">Beacon overhead</h2>
      <div class="wl-row">
        <label class="wl-field"><span>Beacon size (bytes)</span><input class="wl-num" type="number" min="24" max="2304" bind:value={bSize} use:selectOnFocus /></label>
        <label class="wl-field"><span>Lowest basic rate</span>
          <select bind:value={bRate}>{#each LEGACY as l (l)}<option value={l}>{l} Mbps</option>{/each}</select>
        </label>
        <label class="wl-field"><span>Interval (TU)</span><input class="wl-num" type="number" min="1" max="65535" bind:value={bInterval} use:selectOnFocus /></label>
        <label class="wl-field"><span>SSIDs per AP</span><input class="wl-num" type="number" min="1" max="64" bind:value={bSsids} use:selectOnFocus /></label>
        <label class="wl-field"><span>APs heard on the channel</span><input class="wl-num" type="number" min="1" max="1000" bind:value={bAps} use:selectOnFocus /></label>
      </div>
      {#if bError}<div class="wl-error">{bError}</div>{/if}
      {#if beacon}
        <div class="wl-tiles">
          <div class="wl-tile"><div class="k">Per beacon</div><div class="v">{beacon.airtimeUs} us</div></div>
          <div class="wl-tile"><div class="k">Beacons per second</div><div class="v">{beacon.beaconsPerSec}</div></div>
          <div class="wl-tile"><div class="k">Channel airtime</div><div class="v {beacon.utilizationPct >= 20 ? 'bad' : beacon.utilizationPct >= 10 ? 'warn' : 'ok'}">{beacon.utilizationPct}%</div><div class="wl-bar"><i style="width:{Math.min(beacon.utilizationPct, 100)}%"></i></div></div>
        </div>
        <p class="small muted">Every SSID on every AP the client hears on this channel beacons on its own. Fewer SSIDs and a higher lowest basic rate (for example 12 or 24 Mbps) cut this sharply.</p>
      {/if}
    </div>
  </div>
</div>

<style>
  .rates tbody tr {
    cursor: pointer;
  }
  .two {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 1rem;
    margin-top: 1rem;
  }
  @media (max-width: 1000px) {
    .two {
      grid-template-columns: 1fr;
    }
  }
</style>
