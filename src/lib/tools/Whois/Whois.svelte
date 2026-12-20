<script lang="ts">
  // WHOIS / RDAP: registration for a domain, IP, prefix or ASN, from the
  // registry IANA lists for it (WHOIS for TLDs without RDAP), plus optional
  // routing data from RIPEstat. Nothing is sent until Look up is clicked.
  import { invoke } from "@tauri-apps/api/core";
  import { onDestroy } from "svelte";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { registerResults, unlessBlank } from "$lib/results.svelte";
  import { receive } from "$lib/sendto/sendto.svelte";
  import { buildWhoisReport } from "./report";
  import { day, daysUntil, rpkiLabel, type LookupResult, type RdapContact } from "./types";

  const ROUTING_KEY = "net3po.whois.routing";

  let query = $state("");
  let routing = $state(loadRouting());
  let result = $state<LookupResult | null>(null);
  let busy = $state(false);
  let error = $state("");
  let seq = 0;

  function loadRouting(): boolean {
    try {
      return localStorage.getItem(ROUTING_KEY) !== "off";
    } catch {
      return true;
    }
  }

  function setRouting(on: boolean) {
    routing = on;
    try {
      localStorage.setItem(ROUTING_KEY, on ? "on" : "off");
    } catch {
      // Not remembered; the choice still applies now.
    }
  }

  async function lookUp() {
    const q = query.trim();
    if (!q) {
      error = "Enter a domain, IP address, prefix or AS number.";
      return;
    }
    const mine = ++seq;
    busy = true;
    error = "";
    try {
      const r = await invoke<LookupResult>("whois_lookup", { query: q, routing });
      if (mine === seq) result = r;
    } catch (e) {
      if (mine === seq) {
        result = null;
        error = String(e);
      }
    } finally {
      if (mine === seq) busy = false;
    }
  }

  /** Follow a value in the result (an ASN, a prefix, a name server). */
  function follow(v: string) {
    query = v;
    void lookUp();
  }

  function onKeydown(e: KeyboardEvent) {
    if (e.key === "Enter" && !busy) void lookUp();
  }

  const reg = $derived(result?.registration ?? null);
  const net = $derived(result?.network ?? null);
  const rt = $derived(result?.routing ?? null);
  const expiresIn = $derived(reg?.expires ? daysUntil(reg.expires) : null);
  const abuse = $derived<RdapContact[]>([...(reg?.abuse ?? []), ...(net?.abuse ?? [])]);
  const upstreams = $derived(rt?.bgp?.upstreams.length ? rt.bgp.upstreams : (rt?.neighbours?.upstreams ?? []));
  const kindLabel = $derived(
    result ? { domain: "Domain", ip: "IP address", prefix: "Prefix", asn: "AS number" }[result.kind] : "",
  );

  function clear() {
    query = "";
    result = null;
    error = "";
  }

  onDestroy(
    registerResults({
      id: "whois",
      label: "WHOIS / RDAP",
      busy: () => busy,
      clear,
      snapshot: () =>
        unlessBlank(
          {
            query,
            // The raw JSON and long WHOIS text are not kept.
            result: result ? { ...$state.snapshot(result), raw: "", whois: result.whois.slice(0, 20_000) } : null,
          },
          { query: "", result: null },
        ),
      restore: (d: Record<string, unknown>) => {
        if (typeof d.query === "string") query = d.query;
        if (d.result && typeof d.result === "object" && "query" in d.result) result = d.result as LookupResult;
      },
    }),
  );

  // Send To: fill the query; the user clicks Look up.
  receive("whois", (v) => {
    query = v.value;
    result = null;
    error = "";
  });
</script>

<div class="panel">
  <header>
    <h1>WHOIS / RDAP</h1>
    <p class="sub">
      Who holds a domain, IP, prefix or AS number, from the registry's RDAP service (WHOIS where a
      TLD has no RDAP). Optionally checks routing with RIPEstat: origin AS, RPKI, visibility and
      AS paths.
    </p>
  </header>

  <div class="row">
    <input
      class="mono q"
      bind:value={query}
      onkeydown={onKeydown}
      spellcheck="false"
      autocapitalize="off"
      autocomplete="off"
      placeholder="Domain, IP address, prefix or AS number"
      aria-label="Query"
    />
    <button class="run" onclick={lookUp} disabled={busy}>{busy ? "Looking up..." : "Look up"}</button>
  </div>
  <label class="check">
    <input type="checkbox" checked={routing} onchange={(e) => setRouting(e.currentTarget.checked)} />
    Routing check for IPs, prefixes and ASNs (RPKI, visibility, AS paths from stat.ripe.net)
  </label>

  {#if error}<div class="error mono">{error}</div>{/if}

  {#if result && !busy}
    <div class="topline">
      <span class="muted">{kindLabel} <span class="mono">{result.query}</span></span>
      <ExportMenu build={() => (result ? buildWhoisReport(result) : null)} name={`whois-${result.query.replace(/[^a-z0-9.-]+/gi, "_")}`} />
    </div>

    {#if result.errors.length}
      <ul class="warnings">
        {#each result.errors as e (e)}<li>{e}</li>{/each}
      </ul>
    {/if}

    {#if reg}
      <section class="card">
        <h2>{result.kind === "asn" ? "AS registration" : "Domain registration"}</h2>
        <table>
          <tbody>
            {#if reg.name || reg.handle}<tr><th>Name</th><td class="mono">{reg.name || reg.handle}</td></tr>{/if}
            {#if reg.range}<tr><th>Range</th><td class="mono">{reg.range}</td></tr>{/if}
            {#if reg.owner}<tr><th>Holder</th><td>{reg.owner}</td></tr>{/if}
            {#if reg.country}<tr><th>Country</th><td>{reg.country}</td></tr>{/if}
            {#if reg.registrar}
              <tr><th>Registrar</th><td>{reg.registrar}{#if reg.registrarIanaId}<span class="muted"> (IANA ID {reg.registrarIanaId})</span>{/if}</td></tr>
            {/if}
            {#if reg.registered}<tr><th>Registered</th><td class="mono">{day(reg.registered)}</td></tr>{/if}
            {#if reg.expires}
              <tr>
                <th>Expires</th>
                <td class="mono">
                  {day(reg.expires)}
                  {#if expiresIn !== null && expiresIn < 0}<span class="badge bad">expired</span>
                  {:else if expiresIn !== null && expiresIn <= 30}<span class="badge warn">in {expiresIn} days</span>{/if}
                </td>
              </tr>
            {/if}
            {#if reg.lastChanged}<tr><th>Last changed</th><td class="mono">{day(reg.lastChanged)}</td></tr>{/if}
            {#if reg.status.length}<tr><th>Status</th><td>{reg.status.join(", ")}</td></tr>{/if}
            {#if reg.nameservers.length}
              <tr>
                <th>Name servers</th>
                <td class="mono">
                  {reg.nameservers.join(", ")}
                </td>
              </tr>
            {/if}
            {#if reg.dnssec !== null}
              <tr><th>DNSSEC</th><td>{reg.dnssec ? "Signed delegation" : "Not signed"}</td></tr>
            {/if}
          </tbody>
        </table>
        {#if reg.remarks.length}<pre class="remarks">{reg.remarks.join("\n")}</pre>{/if}
      </section>
    {/if}

    {#if net}
      <section class="card">
        <h2>Network registration</h2>
        <table>
          <tbody>
            {#if net.name}<tr><th>Name</th><td class="mono">{net.name}</td></tr>{/if}
            {#if net.owner}<tr><th>Owner</th><td>{net.owner}</td></tr>{/if}
            {#if net.range}<tr><th>Range</th><td class="mono">{net.range}</td></tr>{/if}
            {#if net.cidrs.length}
              <tr>
                <th>CIDR</th>
                <td class="mono">{#each net.cidrs as c (c)}<button class="link" onclick={() => follow(c)}>{c}</button>{" "}{/each}</td>
              </tr>
            {/if}
            {#if net.country}<tr><th>Country</th><td>{net.country}</td></tr>{/if}
            {#if net.netType}<tr><th>Type</th><td>{net.netType}</td></tr>{/if}
            {#if net.handle}<tr><th>Handle</th><td class="mono">{net.handle}</td></tr>{/if}
            {#if net.registered}<tr><th>Registered</th><td class="mono">{day(net.registered)}</td></tr>{/if}
            {#if net.lastChanged}<tr><th>Last changed</th><td class="mono">{day(net.lastChanged)}</td></tr>{/if}
          </tbody>
        </table>
      </section>
    {/if}

    {#if abuse.length || reg?.contacts.length}
      <section class="card">
        <h2>Contacts</h2>
        <table class="grid">
          <thead><tr><th>Role</th><th>Name</th><th>Email</th><th>Phone</th></tr></thead>
          <tbody>
            {#each [...abuse, ...(reg?.contacts ?? [])] as c, i (i)}
              <tr class:abuse={c.roles.includes("abuse")}>
                <td>{c.roles.join(", ")}</td>
                <td>{c.name}{#if c.handle}<span class="muted mono"> {c.handle}</span>{/if}</td>
                <td class="mono">{c.emails.join(", ")}</td>
                <td class="mono">{c.phones.join(", ")}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </section>
    {/if}

    {#if result.whois}
      <section class="card">
        <h2>WHOIS <span class="muted mono">{result.whoisServer}</span></h2>
        <p class="muted small">This TLD has no RDAP service, so the registry's WHOIS text is shown as sent.</p>
        <pre class="raw">{result.whois}</pre>
      </section>
    {/if}

    {#if rt}
      <section class="card">
        <h2>Routing <span class="muted small">RIPEstat</span></h2>
        {#if rt.note}<p class="note">{rt.note}</p>{/if}
        <table>
          <tbody>
            {#if rt.prefix}<tr><th>Announced prefix</th><td class="mono">{rt.prefix}</td></tr>{/if}
            {#if rt.origins.length}
              <tr>
                <th>{result.kind === "asn" ? "AS" : "Origin AS"}</th>
                <td class="mono">
                  {#each rt.origins as a (a)}<button class="link" onclick={() => follow(`AS${a}`)} disabled={result.kind === "asn"}>AS{a}</button>{" "}{/each}
                  {#if rt.origins.length > 1}<span class="badge warn">more than one origin</span>{/if}
                </td>
              </tr>
            {/if}
            {#if rt.asName}<tr><th>AS name</th><td>{rt.asName}</td></tr>{/if}
            {#if rt.announced !== null}
              <tr><th>Announced</th><td>{rt.announced ? "Yes" : "No routes seen"}</td></tr>
            {/if}
            {#each rt.rpki as p (p.origin)}
              {@const l = rpkiLabel(p.status)}
              <tr>
                <th>RPKI{rt.rpki.length > 1 ? ` AS${p.origin}` : ""}</th>
                <td>
                  <span class="badge {l.tone}">{l.text}</span>
                  {#each p.roas as roa, i (i)}
                    <div class="muted small mono">ROA {roa.prefix} max /{roa.maxLength ?? "?"} AS{roa.origin}</div>
                  {/each}
                </td>
              </tr>
            {/each}
            {#if rt.visibility && rt.visibility.totalPeers > 0}
              {@const v = rt.visibility}
              <tr>
                <th>Visibility</th>
                <td>
                  Seen by {v.peersSeeing} of {v.totalPeers} RIS peers
                  <span class="bar"><span class="fill" style="width: {Math.round((100 * v.peersSeeing) / v.totalPeers)}%"></span></span>
                </td>
              </tr>
            {/if}
            {#if rt.visibility?.firstSeen}
              <tr>
                <th>First seen</th>
                <td class="mono">{day(rt.visibility.firstSeen)}{#if rt.visibility.firstOrigin} from AS{rt.visibility.firstOrigin}{/if}</td>
              </tr>
            {/if}
            {#if rt.visibility && rt.visibility.moreSpecifics > 0}
              <tr><th>More specifics</th><td>{rt.visibility.moreSpecifics} announced inside this prefix</td></tr>
            {/if}
            {#if rt.neighbours}
              <tr><th>Neighbours</th><td>{rt.neighbours.upstreamCount} upstream, {rt.neighbours.downstreamCount} downstream</td></tr>
            {/if}
            {#if rt.bgp}
              <tr><th>Collected from</th><td>{rt.bgp.peers} peers at {rt.bgp.collectors} RIS collectors</td></tr>
            {/if}
          </tbody>
        </table>

        {#if upstreams.length}
          <h3>{rt.bgp ? "Adjacent ASNs in paths" : "Upstream neighbours"}</h3>
          <div class="chips">
            {#each upstreams as u (u.asn)}
              <button class="chip mono" onclick={() => follow(`AS${u.asn}`)} title={rt.bgp ? `${u.count} peers' paths` : `power ${u.count}`}>AS{u.asn} <span class="muted">{u.count}</span></button>
            {/each}
          </div>
        {/if}
        {#if rt.bgp?.paths.length}
          <h3>Shortest AS paths <span class="muted small">peer to origin, prepends collapsed</span></h3>
          <pre class="raw">{rt.bgp.paths.join("\n")}</pre>
        {/if}
        {#if rt.errors.length}
          <ul class="warnings">{#each rt.errors as e (e)}<li>{e}</li>{/each}</ul>
        {/if}
      </section>
    {/if}

    {#if result.raw}
      <details class="card">
        <summary>Raw RDAP answer</summary>
        <pre class="raw">{result.raw}</pre>
      </details>
    {/if}

    <p class="muted small sources">
      Asked: {result.sources.join(", ")}.{#if result.sourceUrl} <span class="mono">{result.sourceUrl}</span>{/if}
    </p>
  {/if}
</div>

<style>
  .panel {
    padding: 1.5rem 2rem;
    max-width: 900px;
  }

  header h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }

  .sub {
    margin: 0 0 1.1rem;
    color: var(--muted);
    font-size: 0.85rem;
  }

  .row {
    display: flex;
    gap: 0.6rem;
  }

  .q {
    flex: 1;
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.6rem;
    color: var(--fg);
    font-size: 0.9rem;
  }

  .q:focus {
    outline: none;
    border-color: var(--accent);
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

  .run:disabled {
    opacity: 0.6;
    cursor: default;
  }

  .check {
    display: flex;
    align-items: center;
    gap: 0.4rem;
    margin: 0.6rem 0 1rem;
    font-size: 0.8rem;
    color: var(--muted);
  }

  .mono {
    font-family: var(--mono);
  }

  .muted {
    color: var(--muted);
  }

  .small {
    font-size: 0.75rem;
    font-weight: normal;
  }

  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.5rem 0.7rem;
    font-size: 0.82rem;
    margin-bottom: 0.8rem;
    overflow-wrap: anywhere;
  }

  .warnings {
    margin: 0.4rem 0 0.8rem;
    padding-left: 1.1rem;
    color: var(--error-fg);
    font-size: 0.8rem;
  }

  .topline {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 0.6rem;
    font-size: 0.85rem;
  }

  .card {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.8rem 1rem;
    margin-bottom: 0.9rem;
  }

  h2 {
    margin: 0 0 0.6rem;
    font-size: 0.95rem;
  }

  h3 {
    margin: 0.9rem 0 0.4rem;
    font-size: 0.82rem;
  }

  table {
    border-collapse: collapse;
    width: 100%;
    font-size: 0.83rem;
  }

  th {
    text-align: left;
    color: var(--muted);
    font-weight: normal;
    padding: 0.25rem 1rem 0.25rem 0;
    white-space: nowrap;
    vertical-align: top;
    width: 9rem;
  }

  td {
    padding: 0.25rem 0;
    overflow-wrap: anywhere;
  }

  .grid th,
  .grid td {
    padding: 0.3rem 0.6rem 0.3rem 0;
    border-bottom: 1px solid var(--border);
    width: auto;
  }

  tr.abuse td:first-child {
    color: var(--accent);
    font-weight: 600;
  }

  .badge {
    display: inline-block;
    font-size: 0.72rem;
    border-radius: 4px;
    padding: 0.05rem 0.4rem;
    margin-left: 0.3rem;
    font-family: inherit;
  }

  .badge.ok {
    background: var(--diff-add-bg);
    color: var(--diff-add-fg);
    margin-left: 0;
  }

  .badge.warn {
    background: var(--active-bg);
    color: var(--accent);
  }

  .badge.bad {
    background: var(--error-bg);
    color: var(--error-fg);
  }

  td > .badge:first-child {
    margin-left: 0;
  }

  .bar {
    display: inline-block;
    vertical-align: middle;
    width: 8rem;
    height: 6px;
    margin-left: 0.5rem;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 3px;
    overflow: hidden;
  }

  .fill {
    display: block;
    height: 100%;
    background: var(--accent);
  }

  .link {
    background: none;
    border: none;
    padding: 0;
    color: var(--accent);
    font: inherit;
    cursor: pointer;
    text-decoration: underline;
    text-underline-offset: 2px;
  }

  .link:disabled {
    color: inherit;
    text-decoration: none;
    cursor: default;
  }

  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: 0.35rem;
  }

  .chip {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 0.15rem 0.55rem;
    font-size: 0.75rem;
    color: var(--fg);
    cursor: pointer;
  }

  .chip:hover {
    border-color: var(--accent);
  }

  .note {
    background: var(--active-bg);
    border-radius: 6px;
    padding: 0.4rem 0.6rem;
    font-size: 0.8rem;
    margin: 0 0 0.6rem;
  }

  .raw,
  .remarks {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.5rem 0.6rem;
    font-family: var(--mono);
    font-size: 0.75rem;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    max-height: 22rem;
    overflow: auto;
    margin: 0.4rem 0 0;
  }

  summary {
    cursor: pointer;
    font-size: 0.85rem;
    font-weight: 600;
  }

  .sources {
    overflow-wrap: anywhere;
  }
</style>
