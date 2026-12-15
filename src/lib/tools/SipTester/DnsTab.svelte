<script lang="ts">
  import { dns, dnsForm, runDns, useTarget, ui } from "./state.svelte";
  import type { Flag, SrvRow, SrvSet } from "./types";

  function pick(set: SrvSet, row: SrvRow) {
    useTarget(row.target, row.port, set.transport, dns.result?.domain ?? "");
    ui.tab = "ping";
  }

  function pickFallback() {
    if (!dns.result) return;
    useTarget(dns.result.domain, 5060, "udp", dns.result.domain);
    ui.tab = "ping";
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === "Enter" && !dns.busy) runDns();
  }

  const TRANSPORT: Record<string, string> = { udp: "UDP", tcp: "TCP", tls: "TLS" };
</script>

{#snippet flags(list: Flag[])}
  {#each list as f, i (i)}<span class="flag {f.level}">{f.message}</span>{/each}
{/snippet}

<div class="row">
  <div class="field grow">
    <label for="sip-domain">SIP domain</label>
    <input
      id="sip-domain"
      class="mono"
      bind:value={dnsForm.domain}
      onkeydown={onKey}
      placeholder="domain from the SIP URI (user@domain)"
      spellcheck="false"
      autocomplete="off"
    />
  </div>
  <div class="field">
    <label for="sip-dns-server">DNS server</label>
    <input
      id="sip-dns-server"
      class="mono"
      bind:value={dnsForm.server}
      onkeydown={onKey}
      placeholder="system resolver"
      spellcheck="false"
    />
  </div>
  <button class="action" onclick={runDns} disabled={dns.busy || !dnsForm.domain.trim()}>
    {dns.busy ? "Resolving..." : "Resolve"}
  </button>
</div>
<p class="hint">
  Follows RFC 3263: NAPTR (SIP+D2U, SIP+D2T, SIPS+D2T), then SRV (the NAPTR replacement, plus _sip._udp, _sip._tcp
  and _sips._tcp), then A and AAAA of each target. Caching is off, so TTLs are as served.
</p>

{#if dns.error}<div class="error mono">{dns.error}</div>{/if}

{#if dns.result}
  {@const r = dns.result}
  {#if r.flags.length}
    <div class="box">{@render flags(r.flags)}</div>
  {/if}

  <h2>NAPTR <span class="dim small-t">{r.naptrMs} ms via {r.server}</span></h2>
  {#if r.naptrError}<div class="flag error">{r.naptrError}</div>{/if}
  {#if r.naptr.length}
    <div class="table-scroll">
      <table>
        <thead>
          <tr><th class="num">Order</th><th class="num">Pref</th><th>Flags</th><th>Service</th><th>Replacement</th><th class="num">TTL</th></tr>
        </thead>
        <tbody>
          {#each r.naptr as n, i (i)}
            <tr>
              <td class="num mono">{n.order}</td>
              <td class="num mono">{n.preference}</td>
              <td class="mono">{n.flags}</td>
              <td class="mono">{n.service}</td>
              <td class="mono">{n.replacement}{n.regexp ? ` (regexp ${n.regexp})` : ""}</td>
              <td class="num mono">{n.ttl}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {:else}
    <p class="hint">No NAPTR records.</p>
  {/if}

  <h2>SRV and targets</h2>
  <div class="table-scroll">
    <table>
      <thead>
        <tr>
          <th>Name</th><th class="num">Pri</th><th class="num">Weight</th><th class="num">Port</th><th>Target</th>
          <th>Addresses (TTL)</th><th class="num">TTL</th><th class="num">ms</th><th>Flags</th><th></th>
        </tr>
      </thead>
      <tbody>
        {#each r.srv as s (s.name)}
          {#if s.records.length === 0}
            <tr>
              <td class="mono">{s.name}<div class="dim">{TRANSPORT[s.transport]}{s.naptrService ? ` via NAPTR ${s.naptrService}` : ""}</div></td>
              <td colspan="6" class="dim">no records</td>
              <td class="num mono">{s.lookupMs}</td>
              <td>{@render flags(s.flags)}</td>
              <td></td>
            </tr>
          {:else}
            {#each s.records as row, i (i)}
              <tr>
                <td class="mono">
                  {#if i === 0}{s.name}<div class="dim">{TRANSPORT[s.transport]}{s.naptrService ? ` via NAPTR ${s.naptrService}` : ""}</div>{/if}
                </td>
                <td class="num mono">{row.priority}</td>
                <td class="num mono">{row.weight}</td>
                <td class="num mono">{row.port}</td>
                <td class="mono">{row.target}</td>
                <td class="mono">
                  {#each row.addresses as a (a.ip)}<div>{a.ip} <span class="dim">({a.ttl})</span></div>{/each}
                </td>
                <td class="num mono">{row.ttl}</td>
                <td class="num mono">{i === 0 ? s.lookupMs + row.lookupMs : row.lookupMs}</td>
                <td>
                  {#if i === 0}{@render flags(s.flags)}{/if}
                  {@render flags(row.flags)}
                </td>
                <td>
                  {#if row.target !== "."}
                    <button class="small" onclick={() => pick(s, row)}>Use this target</button>
                  {/if}
                </td>
              </tr>
            {/each}
          {/if}
        {/each}
      </tbody>
    </table>
  </div>

  {#if !r.srv.some((s) => s.records.length > 0)}
    <h2>Fallback: A/AAAA of {r.domain} <span class="dim small-t">{r.fallbackMs} ms</span></h2>
    {#if r.fallback.length}
      <div class="box mono">
        {#each r.fallback as a (a.ip)}<div>{a.ip} <span class="dim">(TTL {a.ttl})</span></div>{/each}
        <button class="small" onclick={pickFallback}>Use this target</button>
      </div>
    {:else}
      <p class="hint">No addresses.</p>
    {/if}
  {/if}
{/if}

<style>
  .small-t {
    font-size: 0.76rem;
    font-weight: normal;
  }
</style>
