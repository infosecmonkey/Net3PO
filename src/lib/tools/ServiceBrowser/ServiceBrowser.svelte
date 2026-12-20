<script lang="ts">
  import { onDestroy } from "svelte";
  import { invoke, Channel } from "@tauri-apps/api/core";
  import { openUrl } from "@tauri-apps/plugin-opener";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { registerResults, unlessBlank } from "$lib/results.svelte";
  import type { NetInterface } from "$lib/tools/types";
  import { buildBrowseReport } from "./report";
  import { deviceName, ipKey, matches, shortType, type BrowseEvent, type Device } from "./types";

  let interfaces = $state<NetInterface[]>([]);
  let iface = $state("");
  let seconds = $state(6);
  let useMdns = $state(true);
  let useSsdp = $state(true);

  let running = $state(false);
  let error = $state("");
  let warnings = $state<string[]>([]);
  let devices = $state<Device[]>([]);
  let serviceTypes = $state<string[]>([]);
  let status = $state("");
  let filter = $state("");
  let open = $state<Record<string, boolean>>({});
  let runId = 0;

  $effect(() => {
    invoke<NetInterface[]>("dhcp_interfaces")
      .then((list) => (interfaces = list))
      .catch((e) => (error = String(e)));
  });

  const shown = $derived(devices.filter((d) => matches(d, filter.trim())));
  const serviceCount = $derived(devices.reduce((n, d) => n + d.services.length, 0));
  const exposed = $derived(devices.filter((d) => d.services.some((s) => s.remoteAccess) || d.upnp?.igd).length);

  function upsert(d: Device) {
    const rest = devices.filter((x) => x.ip !== d.ip);
    devices = [...rest, d].sort((a, b) => ipKey(a.ip).localeCompare(ipKey(b.ip)));
  }

  async function browse() {
    error = "";
    warnings = [];
    devices = [];
    serviceTypes = [];
    open = {};
    status = "Starting";
    running = true;
    runId = Math.floor(Math.random() * 0x7fffffff);

    const channel = new Channel<BrowseEvent>();
    channel.onmessage = (ev) => {
      switch (ev.type) {
        case "started":
          status = `Browsing on ${ev.interface} (${ev.address})`;
          break;
        case "device":
          upsert(ev.device);
          break;
        case "warning":
          if (!warnings.includes(ev.message)) warnings = [...warnings, ev.message];
          break;
        case "stopped":
          if (ev.error) error = ev.error;
          serviceTypes = ev.serviceTypes;
          status = `Done: ${ev.devices} device${ev.devices === 1 ? "" : "s"}, ${ev.packets} answer${ev.packets === 1 ? "" : "s"}.`;
          running = false;
          break;
      }
    };

    const config = { interface: iface, seconds, mdns: useMdns, ssdp: useSsdp };
    try {
      await invoke("service_browse", { runId, config, onEvent: channel });
    } catch (e) {
      error = String(e);
      status = "";
      running = false;
    }
  }

  async function stop() {
    try {
      await invoke("service_browse_stop", { runId });
    } catch {
      // ignore
    }
  }

  function clear() {
    devices = [];
    serviceTypes = [];
    warnings = [];
    error = "";
    status = "";
    filter = "";
    open = {};
  }

  onDestroy(
    registerResults({
      id: "service-browser",
      label: "mDNS / UPnP Browser",
      busy: () => running,
      clear,
      snapshot: () =>
        unlessBlank(
          { iface, devices: $state.snapshot(devices).slice(0, 300), serviceTypes: $state.snapshot(serviceTypes), status },
          { iface: "", devices: [], serviceTypes: [], status: "" },
        ),
      restore: (d: Record<string, unknown>) => {
        if (typeof d.iface === "string") iface = d.iface;
        if (Array.isArray(d.devices)) devices = (d.devices as Device[]).filter((x) => x && typeof x.ip === "string" && Array.isArray(x.services));
        if (Array.isArray(d.serviceTypes)) serviceTypes = d.serviceTypes.filter((x): x is string => typeof x === "string");
        if (typeof d.status === "string") status = d.status;
      },
    }),
  );
</script>

<div class="panel">
  <header>
    <h1>mDNS / UPnP Browser</h1>
    <p class="sub">
      What is advertising on this segment: Bonjour / DNS-SD services (printers, cast targets, NAS,
      SSH, HomeKit) and SSDP / UPnP devices, grouped by address. Local link only, no admin rights.
    </p>
  </header>

  <div class="grid">
    <div class="field grow">
      <label for="sb-iface">Interface</label>
      <select id="sb-iface" bind:value={iface} disabled={running}>
        <option value="">Default</option>
        {#each interfaces as i (i.name + i.ip)}
          <option value={i.name}>{i.name} ({i.ip}/{i.prefix})</option>
        {/each}
      </select>
    </div>
    <div class="field">
      <label for="sb-secs">Listen (s)</label>
      <input id="sb-secs" type="number" min="2" max="30" bind:value={seconds} disabled={running} />
    </div>
    <div class="field checks">
      <span class="lbl">Protocols</span>
      <div class="checkrow">
        <label class="check"><input type="checkbox" bind:checked={useMdns} disabled={running} /> mDNS</label>
        <label class="check"><input type="checkbox" bind:checked={useSsdp} disabled={running} /> SSDP / UPnP</label>
      </div>
    </div>
  </div>

  <div class="row">
    {#if running}
      <button class="action stop" onclick={stop}>Stop</button>
    {:else}
      <button class="action" onclick={browse} disabled={!useMdns && !useSsdp}>Browse</button>
    {/if}
    {#if status}<span class="done muted mono">{status}{running ? "..." : ""}</span>{/if}
  </div>

  {#if error}
    <div class="error mono">{error}</div>
  {/if}
  {#each warnings as w (w)}
    <div class="warn">{w}</div>
  {/each}

  {#if devices.length > 0}
    <div class="summary">
      <span><b>{devices.length}</b> device{devices.length === 1 ? "" : "s"}</span>
      <span><b>{serviceCount}</b> service{serviceCount === 1 ? "" : "s"}</span>
      {#if exposed > 0}
        <span class="exposed"><b>{exposed}</b> with remote access or UPnP port mapping</span>
      {/if}
      <input class="filter" placeholder="Filter: name, type, port, vendor" bind:value={filter} spellcheck="false" />
      <ExportMenu build={() => buildBrowseReport(iface, devices, serviceTypes, warnings)} name="mdns-upnp-devices" />
    </div>

    <div class="cards">
      {#each shown as d (d.ip)}
        {@const remote = d.services.filter((s) => s.remoteAccess)}
        <div class="card">
          <div class="card-head">
            <div class="title">
              <span class="name">{deviceName(d)}</span>
              <span class="mono ip">{d.ip}</span>
            </div>
            <div class="tags">
              {#if d.mdns}<span class="tag">mDNS</span>{/if}
              {#if d.ssdp}<span class="tag">UPnP</span>{/if}
              {#if d.upnp?.igd}<span class="tag bad" title="Internet Gateway Device: hosts can ask it to open inbound ports">IGD</span>{/if}
              {#if remote.length}<span class="tag warnt" title="Advertises remote access services">remote access</span>{/if}
            </div>
          </div>

          <div class="meta">
            {#if d.model}<div><span class="k">Model</span> {d.model}</div>{/if}
            {#if d.upnp && (d.upnp.manufacturer || d.upnp.modelNumber)}
              <div>
                <span class="k">UPnP</span>
                {[d.upnp.manufacturer, d.upnp.modelName, d.upnp.modelNumber].filter(Boolean).join(" / ")}
                {#if d.upnp.deviceType}<span class="dim"> ({d.upnp.deviceType})</span>{/if}
              </div>
            {/if}
            {#if d.hostnames.length}<div><span class="k">Host</span> <span class="mono">{d.hostnames.join(", ")}</span></div>{/if}
            {#if d.ssdpServer}<div><span class="k">Server</span> <span class="mono">{d.ssdpServer}</span></div>{/if}
            {#if d.upnp?.presentationUrl}
              {@const url = d.upnp.presentationUrl}
              <div>
                <span class="k">Admin</span>
                <button class="link mono" onclick={() => void openUrl(url)}>{url}</button>
              </div>
            {/if}
          </div>

          {#if d.services.length}
            <table>
              <tbody>
                {#each d.services as s, i (s.serviceType + s.instance + i)}
                  <tr class:remote={s.remoteAccess}>
                    <td class="svc">{s.label || shortType(s.serviceType)}</td>
                    <td class="mono dim">{shortType(s.serviceType)}</td>
                    <td class="mono">{s.port ?? ""}</td>
                    <td class="inst">{s.instance}</td>
                  </tr>
                  {#if open[d.ip] && s.txt.length}
                    <tr class="txtrow"><td colspan="4" class="mono">{s.txt.join("  ")}</td></tr>
                  {/if}
                {/each}
              </tbody>
            </table>
          {/if}

          {#if d.ssdpTypes.length || d.upnp?.services.length || d.services.some((s) => s.txt.length)}
            <button class="more" onclick={() => (open = { ...open, [d.ip]: !open[d.ip] })}>
              {open[d.ip] ? "Less" : "Details"}
            </button>
            {#if open[d.ip]}
              {#if d.ssdpTypes.length}
                <div class="detail"><span class="k">SSDP</span> <span class="mono">{d.ssdpTypes.join(", ")}</span></div>
              {/if}
              {#if d.upnp?.services.length}
                <div class="detail"><span class="k">UPnP services</span> <span class="mono">{d.upnp.services.join(", ")}</span></div>
              {/if}
              {#if d.location}
                <div class="detail"><span class="k">Description</span> <span class="mono">{d.location}</span></div>
              {/if}
            {/if}
          {/if}
        </div>
      {/each}
    </div>
    {#if shown.length === 0}<p class="muted small">No device matches the filter.</p>{/if}
  {:else if !running && status.startsWith("Done") && !error}
    <div class="warn">
      Nothing answered. Check the interface, that this is not a guest network with client isolation,
      and that the OS firewall allows the app to receive UDP (macOS and Windows may ask once).
    </div>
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
    flex: 1 1 110px;
  }

  .field.grow {
    flex: 2 1 240px;
  }

  .field.checks {
    flex: 2 1 220px;
  }

  label,
  .lbl {
    font-size: 0.78rem;
    color: var(--muted);
    margin-bottom: 0.3rem;
  }

  .checkrow {
    display: flex;
    gap: 1rem;
    align-items: center;
    min-height: 2.1rem;
  }

  label.check {
    display: flex;
    align-items: center;
    gap: 0.35rem;
    margin: 0;
    color: var(--fg);
    font-size: 0.85rem;
  }

  input:not([type="checkbox"]),
  select {
    width: 100%;
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.55rem;
    color: var(--fg);
    font-size: 0.88rem;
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

  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.75rem;
    margin: 0.3rem 0 1rem;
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

  .action:disabled {
    opacity: 0.5;
    cursor: default;
  }

  .action.stop {
    background: var(--btn-bg);
    border-color: var(--error-border);
    color: var(--error-fg);
  }

  .done {
    font-size: 0.8rem;
  }

  .muted,
  .dim {
    color: var(--muted);
  }

  .small {
    font-size: 0.8rem;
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
    gap: 1rem;
    font-size: 0.85rem;
    margin: 0.4rem 0 0.8rem;
  }

  .summary .exposed {
    color: var(--st-warn);
  }

  .summary .filter {
    flex: 1 1 220px;
    width: auto;
    max-width: 360px;
    margin-left: auto;
  }

  .cards {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(420px, 1fr));
    gap: 0.75rem;
  }

  .card {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.7rem 0.85rem;
    min-width: 0;
  }

  .card-head {
    display: flex;
    justify-content: space-between;
    gap: 0.5rem;
    align-items: flex-start;
    margin-bottom: 0.35rem;
  }

  .title {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }

  .name {
    font-weight: 600;
    font-size: 0.92rem;
    word-break: break-word;
  }

  .ip {
    font-size: 0.8rem;
    color: var(--muted);
  }

  .tags {
    display: flex;
    gap: 0.3rem;
    flex-wrap: wrap;
    justify-content: flex-end;
  }

  .tag {
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 0 0.35rem;
    font-size: 0.68rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: var(--muted);
    white-space: nowrap;
  }

  .tag.warnt {
    color: var(--st-warn);
    border-color: var(--st-warn);
  }

  .tag.bad {
    color: var(--st-bad);
    border-color: var(--st-bad);
    font-weight: 700;
  }

  .meta {
    font-size: 0.8rem;
    display: flex;
    flex-direction: column;
    gap: 0.15rem;
    margin-bottom: 0.45rem;
    word-break: break-word;
  }

  .k {
    color: var(--muted);
    display: inline-block;
    min-width: 4.2rem;
  }

  table {
    border-collapse: collapse;
    width: 100%;
    font-size: 0.78rem;
  }

  td {
    padding: 0.2rem 0.4rem 0.2rem 0;
    border-top: 1px solid var(--border);
    vertical-align: top;
    word-break: break-word;
  }

  td.svc {
    white-space: nowrap;
  }

  td.inst {
    color: var(--muted);
  }

  tr.remote td.svc {
    color: var(--st-warn);
    font-weight: 600;
  }

  tr.txtrow td {
    border-top: none;
    color: var(--muted);
    font-size: 0.72rem;
    padding-bottom: 0.35rem;
  }

  .more {
    background: none;
    border: none;
    color: var(--accent);
    font-size: 0.78rem;
    padding: 0.35rem 0 0;
    cursor: pointer;
  }

  .detail {
    font-size: 0.76rem;
    margin-top: 0.25rem;
    word-break: break-word;
  }

  .link {
    background: none;
    border: none;
    padding: 0;
    color: var(--accent);
    cursor: pointer;
    font-size: 0.8rem;
    text-align: left;
    word-break: break-all;
  }
</style>
