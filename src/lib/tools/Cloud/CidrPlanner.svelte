<script lang="ts">
  // Cloud CIDR Planner: carve a VPC / VNet range into subnets per tier and
  // zone after the addresses each provider reserves, around ranges already
  // in use, and export Terraform, FortiGate objects or CSV.
  import { invoke } from "@tauri-apps/api/core";
  import { save } from "@tauri-apps/plugin-dialog";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import type { Report, Section } from "$lib/report/types";
  import { receive } from "$lib/sendto/sendto.svelte";
  import { AZURE_SPECIAL, PROVIDERS, cidr as st, newTier, span, type Plan, type Subnet } from "./cidr.svelte";
  import "../Wireless/wireless.css";

  const PALETTE = ["#4e79a7", "#f28e2b", "#59a14f", "#b07aa1", "#e15759", "#76b7b2", "#c9a227", "#9c755f"];
  const PREFIXES = Array.from({ length: 23 }, (_, i) => String(i + 8));

  type ExportKind = "terraform" | "fortigate" | "csv";
  const EXPORTS: { id: ExportKind; label: string; ext: string }[] = [
    { id: "terraform", label: "Terraform", ext: "tf" },
    { id: "fortigate", label: "FortiGate objects", ext: "txt" },
    { id: "csv", label: "CSV", ext: "csv" },
  ];

  let exportKind = $state<ExportKind | null>(null);
  let exportText = $state("");
  let exportNote = $state("");
  let open = $state<string | null>(null);

  const info = $derived(PROVIDERS.find((p) => p.id === st.provider) ?? PROVIDERS[0]);
  const plan = $derived(st.plan);

  // Plan as you type.
  $effect(() => {
    const req = st.request();
    if (!req.vpc.trim()) {
      st.plan = null;
      st.error = "";
      return;
    }
    const timer = setTimeout(() => {
      invoke<Plan>("cidr_plan", { request: req })
        .then((p) => {
          st.plan = p;
          st.error = "";
        })
        .catch((e) => {
          st.plan = null;
          st.error = String(e);
        });
    }, 200);
    return () => clearTimeout(timer);
  });

  // Refresh an open export when the plan changes.
  $effect(() => {
    const k = exportKind;
    const p = plan;
    if (!k || !p) return;
    void showExport(k);
  });

  receive("cidr-planner", (v) => {
    st.vpc = v.value;
  });

  function addTier() {
    st.tiers = [...st.tiers, newTier()];
  }

  function removeTier(id: number) {
    st.tiers = st.tiers.filter((t) => t.id !== id);
    if (!st.tiers.length) st.tiers = [newTier()];
  }

  function presetThreeTier() {
    const keep = st.tiers.filter((t) => t.name.trim() || t.hosts.trim() || t.prefix || t.fixed.trim());
    st.tiers = [...keep, newTier("public", "250"), newTier("private", "1000"), newTier("data", "250")];
  }

  function presetAzure() {
    const have = new Set(st.tiers.map((t) => t.name.trim()));
    const keep = st.tiers.filter((t) => t.name.trim() || t.hosts.trim() || t.prefix || t.fixed.trim());
    st.tiers = [...keep, ...AZURE_SPECIAL.filter((s) => !have.has(s.name)).map((s) => newTier(s.name, "", false, String(s.prefix)))];
  }

  function tierColor(tier: string): string {
    const names = [...new Set((plan?.subnets ?? []).map((s) => s.tier))];
    const i = names.indexOf(tier);
    return PALETTE[(i < 0 ? 0 : i) % PALETTE.length];
  }

  const vpcSpan = $derived(plan ? span(plan.vpc) : null);
  function x(c: string): { x: number; w: number } {
    if (!vpcSpan) return { x: 0, w: 0 };
    const s = span(c);
    return { x: ((s.start - vpcSpan.start) / vpcSpan.size) * 1000, w: Math.max((s.size / vpcSpan.size) * 1000, 0.6) };
  }

  const tierNames = $derived([...new Set((plan?.subnets ?? []).map((s) => s.tier))]);
  const spare = $derived((plan?.blocks ?? []).filter((b) => b.kind === "spare").flatMap((b) => b.cidr.split(", ")));
  const conflictBlocks = $derived((plan?.conflicts ?? []).flatMap((c) => c.overlap.split(", ")));
  const usedPct = $derived(plan ? Math.round((plan.allocated / plan.vpcSize) * 1000) / 10 : 0);

  function fmt(n: number) {
    return n.toLocaleString();
  }

  async function showExport(kind: ExportKind) {
    exportKind = kind;
    exportNote = "";
    try {
      exportText = await invoke<string>("cidr_export", { request: st.request(), kind });
    } catch (e) {
      exportText = "";
      exportNote = String(e);
    }
  }

  async function copyExport() {
    await navigator.clipboard.writeText(exportText);
    exportNote = "Copied.";
  }

  async function saveExport() {
    const e = EXPORTS.find((x) => x.id === exportKind);
    if (!e) return;
    const stem = (st.name.trim() || "cidr-plan").replace(/[^\w.-]+/g, "-");
    const path = await save({ defaultPath: `${stem}.${e.ext}`, filters: [{ name: e.label, extensions: [e.ext] }] });
    if (!path) return;
    try {
      await invoke("cidr_save_text", { path, contents: exportText });
      exportNote = `Saved ${path}`;
    } catch (err) {
      exportNote = String(err);
    }
  }

  function report(): Report | null {
    const p = plan;
    if (!p) return null;
    const sections: Section[] = [
      {
        title: "Summary",
        blocks: [
          {
            type: "keyValues",
            items: [
              { key: "Provider", value: p.providerLabel },
              { key: "VPC", value: p.vpc },
              { key: "Addresses", value: fmt(p.vpcSize) },
              { key: "Planned", value: `${fmt(p.allocated)} (${usedPct}%)` },
              { key: "Free", value: fmt(p.freeSize) },
              { key: "Subnets", value: String(p.subnets.length) },
            ],
          },
          { type: "paragraph", text: info.reserved },
        ],
      },
      {
        title: "Subnets",
        blocks: [
          {
            type: "table",
            headers: ["Name", "Tier", "Zone", "CIDR", "Usable range", "Usable", "Asked", `Reserved by ${p.providerLabel}`],
            rows: p.subnets.map((s) => [s.name, s.tier, s.zone, s.cidr, `${s.firstUsable} - ${s.lastUsable}`, fmt(s.usable), s.hostsAsked ? fmt(s.hostsAsked) : "", reservedShort(s)]),
          },
        ],
      },
    ];
    if (p.blocks.length) {
      sections.push({
        title: "Summary routes and spare room",
        blocks: [{ type: "table", headers: ["Block", "CIDR", "Kind"], rows: p.blocks.map((b) => [b.label, b.cidr, b.kind]) }],
      });
    }
    if (p.free.length) {
      sections.push({ title: "Free space", blocks: [{ type: "paragraph", text: p.free.join(", ") + (p.freeTruncated ? " (list cut short)" : "") }] });
    }
    const findings = [
      ...p.conflicts.map((c) => ({ severity: "warn" as const, title: `${c.entry} is in use`, detail: `Overlaps ${c.overlap}; the plan avoids it.` })),
      ...p.warnings.map((w) => ({ severity: "warn" as const, title: w })),
      { severity: "info" as const, title: `${p.providerLabel} reserved addresses`, detail: `${info.reserved} Do not assign them to instances, appliances, load balancers or static routes.` },
    ];
    if (findings.length) sections.push({ title: "Checks", blocks: [{ type: "findings", items: findings }] });
    return {
      title: `CIDR plan: ${p.vpc}${st.name.trim() ? ` (${st.name.trim()})` : ""}`,
      subtitle: `${p.providerLabel}, ${p.subnets.length} subnets`,
      tool: "Cloud CIDR Planner",
      sections,
    };
  }

  function reservedShort(s: Subnet): string {
    if (!s.reserved.length) return "none";
    const base = s.reserved[0].ip.split(".").slice(0, 3).join(".");
    return s.reserved
      .map((r, i) => (i && r.ip.startsWith(base + ".") ? "." + r.ip.split(".")[3] : r.ip))
      .join(", ");
  }

  function isPerZone(s: Subnet): boolean {
    return st.tiers.some((t) => t.perZone && t.name.trim() === s.tier);
  }

  function setEdit(name: string, change: Partial<{ prefix: string; fixed: string }>) {
    const cur = st.edits[name] ?? { prefix: "", fixed: "" };
    st.edits = { ...st.edits, [name]: { ...cur, ...change } };
  }

  function clearEdit(name: string) {
    const { [name]: _, ...rest } = st.edits;
    st.edits = rest;
  }

  function reservedTitle(s: Subnet) {
    return s.reserved.map((r) => `${r.ip}  ${r.role}`).join("\n");
  }
</script>

<div class="wl">
  <header>
    <h1>Cloud CIDR Planner</h1>
    <p class="wl-sub">Carve a VPC or VNet range into subnets per tier and zone, sized after the addresses each cloud keeps, around ranges already in use. Export Terraform, FortiGate address objects or CSV.</p>
  </header>

  <div class="wl-row">
    <div class="wl-field">
      <span>Provider</span>
      <div class="wl-seg">
        {#each PROVIDERS as p (p.id)}<button class:on={st.provider === p.id} onclick={() => (st.provider = p.id)}>{p.label}</button>{/each}
      </div>
    </div>
    <label class="wl-field">
      <span>{st.provider === "azure" ? "VNet range" : st.provider === "oci" ? "VCN range" : "VPC range"}</span>
      <input class="mono" style="width: 11rem" bind:value={st.vpc} placeholder="10.0.0.0/16" spellcheck="false" />
    </label>
    <label class="wl-field">
      <span>Name</span>
      <input style="width: 8rem" bind:value={st.name} placeholder="prod" maxlength="128" />
    </label>
    <div style="margin-left:auto"><ExportMenu build={report} name={`cidr-plan-${(st.name || plan?.vpc || "").replace(/[^\w.-]+/g, "-")}`} disabled={!plan} /></div>
  </div>

  <div class="wl-row">
    <label class="wl-field" style="flex: 1; min-width: 16rem">
      <span>{info.zones}</span>
      <input bind:value={st.zones} placeholder={info.zonesHint} maxlength="2000" />
    </label>
    <div class="wl-field">
      <span>Group by</span>
      <div class="wl-seg">
        <button class:on={st.order === "tier"} onclick={() => (st.order = "tier")} title="Each tier gets one block, so it summarizes into one route or firewall object">Tier</button>
        <button class:on={st.order === "zone"} onclick={() => (st.order = "zone")} title="Each zone gets one block holding all its tiers">Zone</button>
      </div>
    </div>
    <label class="wl-field" title="Room for zones you add later, kept free in each block">
      <span>Spare zones</span>
      <input class="wl-num" style="width: 5rem" bind:value={st.spareZones} placeholder="0" inputmode="numeric" />
    </label>
    <label class="wl-field" title="Tokens: {'{vpc}'}, {'{tier}'}, {'{zone}'}, {'{n}'}">
      <span>Name pattern</span>
      <input class="mono" style="width: 12rem" bind:value={st.pattern} placeholder={"{vpc}-{tier}-{zone}"} maxlength="128" spellcheck="false" />
    </label>
  </div>

  <div class="wl-box">
    <div class="tier-head">
      <h2>Tiers</h2>
      <button class="wl-link" onclick={presetThreeTier}>Add public, private, data</button>
      {#if st.provider === "azure"}<button class="wl-link" onclick={presetAzure}>Add Azure gateway, firewall, Bastion and Route Server subnets</button>{/if}
    </div>
    <table class="tiers">
      <thead>
        <tr><th>Name</th><th title="One subnet per zone, or a single subnet with this exact name">Every zone</th><th>Hosts each</th><th title="Size each subnet for this much more than the hosts asked for">Headroom %</th><th>or prefix</th><th>Fixed CIDR</th><th></th></tr>
      </thead>
      <tbody>
        {#each st.tiers as t (t.id)}
          <tr>
            <td><input bind:value={t.name} placeholder="private" maxlength="128" /></td>
            <td class="c"><input type="checkbox" bind:checked={t.perZone} /></td>
            <td><input class="wl-num" bind:value={t.hosts} placeholder="hosts" inputmode="numeric" disabled={!!t.prefix || (!t.perZone && !!t.fixed.trim())} /></td>
            <td><input class="wl-num" style="width: 4.5rem" bind:value={t.headroom} placeholder="0" inputmode="numeric" disabled={!!t.prefix || (!t.perZone && !!t.fixed.trim())} /></td>
            <td>
              <select bind:value={t.prefix} disabled={!t.perZone && !!t.fixed.trim()}>
                <option value="">auto</option>
                {#each PREFIXES as p (p)}<option value={p}>/{p}</option>{/each}
              </select>
            </td>
            <td><input class="mono" style="width: 10rem" bind:value={t.fixed} placeholder={t.perZone ? "" : "any free"} disabled={t.perZone} spellcheck="false" /></td>
            <td><button class="wl-link" onclick={() => removeTier(t.id)} title="Remove">Remove</button></td>
          </tr>
        {/each}
      </tbody>
    </table>
    <button class="wl-link" onclick={addTier}>Add tier</button>
  </div>

  <details class="wl-box" open={!!st.inUse.trim()}>
    <summary class="small">Ranges in use (on premises, other VPCs, VPN peers)</summary>
    <textarea bind:value={st.inUse} placeholder={"One CIDR per line or comma separated; # starts a comment"} spellcheck="false"></textarea>
  </details>

  {#if st.error}<div class="wl-error">{st.error}</div>{/if}

  {#if plan}
    <div class="wl-tiles">
      <div class="wl-tile"><div class="k">VPC</div><div class="v">{plan.vpc}</div><div class="u">{fmt(plan.vpcSize)} addresses</div></div>
      <div class="wl-tile"><div class="k">Planned</div><div class="v">{usedPct}%</div><div class="u">{fmt(plan.allocated)} addresses incl. spare</div></div>
      <div class="wl-tile"><div class="k">Free</div><div class="v">{fmt(plan.freeSize)}</div><div class="u">addresses left</div></div>
      <div class="wl-tile"><div class="k">Subnets</div><div class="v">{plan.subnets.length}</div><div class="u">{fmt(plan.subnets.reduce((n, s) => n + s.usable, 0))} usable hosts</div></div>
    </div>

    <ul class="checks">
        <li class="muted">{info.reserved} Do not assign them to instances, appliances, load balancers or static routes; the Reserved column lists them for each subnet.</li>
        {#each plan.conflicts as c (c.entry)}<li class="warn">{c.entry} is in use and overlaps {c.overlap}; the plan avoids it.</li>{/each}
        {#each plan.warnings as w, i (i)}<li class="warn">{w}</li>{/each}
        {#if plan.ignored.length}<li class="muted">Not a CIDR, ignored: {plan.ignored.join(", ")}</li>{/if}
    </ul>

    <h2>Address map</h2>
    <svg class="map" viewBox="0 0 1000 44" preserveAspectRatio="none" data-chart={`Address map: ${plan.vpc}`} role="img" aria-label="Address map">
      <rect x="0" y="0" width="1000" height="44" fill="#8b93a1" fill-opacity="0.18" />
      {#each spare as c (c)}{@const r = x(c)}<rect x={r.x} y="0" width={r.w} height="44" fill="#8b93a1" fill-opacity="0.45"><title>{c} spare</title></rect>{/each}
      {#each conflictBlocks as c (c)}{@const r = x(c)}<rect x={r.x} y="0" width={r.w} height="44" fill="#c94a4a" fill-opacity="0.8"><title>{c} in use</title></rect>{/each}
      {#each plan.subnets as s (s.cidr)}{@const r = x(s.cidr)}<rect x={r.x} y="0" width={r.w} height="44" fill={tierColor(s.tier)} stroke="#000" stroke-opacity="0.35" stroke-width="0.6" vector-effect="non-scaling-stroke"><title>{s.name} {s.cidr}</title></rect>{/each}
    </svg>
    <div class="legend small muted">
      {#each tierNames as t (t)}<span><i class="sw" style="background: {tierColor(t)}"></i> {t}</span>{/each}
      {#if spare.length}<span><i class="sw" style="background: rgba(139,147,161,0.45)"></i> Spare</span>{/if}
      {#if conflictBlocks.length}<span><i class="sw" style="background: rgba(201,74,74,0.8)"></i> In use</span>{/if}
      <span><i class="sw" style="background: rgba(139,147,161,0.18)"></i> Free</span>
    </div>

    <h2>Subnets</h2>
    <table>
      <thead><tr><th>Name</th><th>Tier</th><th>Zone</th><th>CIDR</th><th>Usable range</th><th class="r">Usable</th><th class="r">Asked</th><th>Reserved by {plan.providerLabel}</th></tr></thead>
      <tbody>
        {#each plan.subnets as s (s.cidr)}
          <tr class:sel={open === s.cidr} onclick={() => (open = open === s.cidr ? null : s.cidr)} title={reservedTitle(s)}>
            <td><i class="sw" style="background: {tierColor(s.tier)}"></i> {s.name}{#if s.fixed} <span class="wl-badge">fixed</span>{:else if s.overridden} <span class="wl-badge">edited</span>{/if}</td>
            <td>{s.tier}</td>
            <td>{s.zone}</td>
            <td class="mono">{s.cidr}</td>
            <td class="mono">{s.firstUsable} - {s.lastUsable}</td>
            <td class="r mono">{fmt(s.usable)}</td>
            <td class="r mono">{s.hostsAsked ? fmt(s.hostsAsked) : ""}</td>
            <td class="mono small">{reservedShort(s)}</td>
          </tr>
          {#if open === s.cidr}
            <tr class="detail"><td colspan="8">
              <div class="small">Reserved: {#each s.reserved as r, i (r.ip)}{i ? ", " : ""}<span class="mono">{r.ip}</span> {r.role}{/each}{#if !s.reserved.length}none{/if}. Netmask <span class="mono">{s.netmask}</span>.</div>
              {#if isPerZone(s)}
                <div class="edit">
                  <span class="small muted">Change this subnet only:</span>
                  <select value={st.edits[s.name]?.prefix ?? ""} onchange={(e) => setEdit(s.name, { prefix: e.currentTarget.value })}>
                    <option value="">tier size</option>
                    {#each PREFIXES as p (p)}<option value={p}>/{p}</option>{/each}
                  </select>
                  <input class="mono" style="width: 10rem" value={st.edits[s.name]?.fixed ?? ""} placeholder="or a fixed CIDR" spellcheck="false" onchange={(e) => setEdit(s.name, { fixed: e.currentTarget.value })} />
                  {#if st.edits[s.name]}<button class="wl-link" onclick={() => clearEdit(s.name)}>Back to the tier</button>{/if}
                </div>
              {/if}
            </td></tr>
          {/if}
        {/each}
      </tbody>
    </table>
    <p class="small muted">Click a row to see what each reserved address is for, or to give that one subnet its own size or a fixed CIDR.</p>

    {#if plan.blocks.length}
      <h2>Summary routes and spare room</h2>
      <table>
        <thead><tr><th>Block</th><th>CIDR</th><th>Use</th></tr></thead>
        <tbody>
          {#each plan.blocks as b, i (i)}
            <tr class:dim={b.kind === "spare"}><td>{b.label}</td><td class="mono">{b.cidr}</td><td>{b.kind === "spare" ? "Kept free for later" : b.kind === "tier" ? "Summarizes the tier" : "Summarizes the zone"}</td></tr>
          {/each}
        </tbody>
      </table>
    {/if}

    {#if plan.free.length}
      <h2>Free space</h2>
      <p class="mono small">{plan.free.join(", ")}{plan.freeTruncated ? " ..." : ""}</p>
    {/if}

    <h2>Export</h2>
    <div class="wl-row">
      <div class="wl-seg">
        {#each EXPORTS as e (e.id)}<button class:on={exportKind === e.id} onclick={() => showExport(e.id)}>{e.label}</button>{/each}
      </div>
      {#if exportKind}
        <button class="wl-link" onclick={copyExport} disabled={!exportText}>Copy</button>
        <button class="wl-link" onclick={saveExport} disabled={!exportText}>Save</button>
        <span class="small muted">{exportNote}</span>
      {/if}
    </div>
    {#if exportKind}
      <textarea class="out" readonly value={exportText}></textarea>
      {#if exportKind === "fortigate"}<p class="small muted">An address object per subnet and an address group per tier with two or more subnets. Review before pasting into the CLI.</p>{/if}
    {/if}
  {:else if !st.error}
    <p class="muted small">Enter the VPC range and at least one tier.</p>
  {/if}
</div>

<style>
  .tier-head {
    display: flex;
    align-items: baseline;
    gap: 1rem;
    flex-wrap: wrap;
  }
  .tier-head h2 {
    margin: 0 0 0.5rem;
  }
  table.tiers td {
    border-bottom: none;
    padding: 0.2rem 0.4rem 0.2rem 0;
  }
  table.tiers td.c {
    text-align: center;
  }
  table.tiers input:not([type="checkbox"]) {
    width: 100%;
  }
  table.tiers td:first-child {
    width: 30%;
  }
  .checks {
    margin: 0 0 0.8rem;
    padding-left: 1.1rem;
    font-size: 0.82rem;
  }
  .checks li {
    margin-bottom: 0.2rem;
  }
  .map {
    width: 100%;
    height: 44px;
    display: block;
    border: 1px solid var(--border);
    border-radius: 4px;
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 1rem;
    margin: 0.4rem 0 0.2rem;
  }
  .legend span {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
  }
  .sw {
    display: inline-block;
    width: 0.75rem;
    height: 0.75rem;
    border-radius: 2px;
    vertical-align: -1px;
  }
  tbody tr {
    cursor: default;
  }
  tr.detail td {
    background: color-mix(in srgb, var(--accent) 6%, transparent);
  }
  .edit {
    display: flex;
    align-items: center;
    gap: 0.6rem;
    margin-top: 0.4rem;
    flex-wrap: wrap;
  }
  textarea.out {
    min-height: 14rem;
    font-size: 0.78rem;
  }
  details summary {
    cursor: pointer;
    color: var(--muted);
  }
  details textarea {
    margin-top: 0.5rem;
  }
</style>
