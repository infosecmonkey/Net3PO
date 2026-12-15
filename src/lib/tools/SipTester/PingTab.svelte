<script lang="ts">
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import { ping, pingForm, runPing, stopPing, target, fmtMs, statusClass } from "./state.svelte";
  import TargetRow from "./TargetRow.svelte";
  import TlsCard from "./TlsCard.svelte";

  const live = $derived.by(() => {
    const ok = ping.tries.filter((t) => t.status !== null && t.rttMs !== null).map((t) => t.rttMs as number);
    const sent = ping.tries.length;
    return { sent, answered: ok.length, loss: sent ? (100 * (sent - ok.length)) / sent : 0 };
  });
  const stats = $derived(ping.report?.stats);
</script>

<TargetRow disabled={ping.busy} />
<div class="row">
  <div class="field">
    <label for="sip-count">Count</label>
    <input id="sip-count" class="mono num-in" type="number" min="1" max="100" bind:value={pingForm.count} use:selectOnFocus disabled={ping.busy} />
  </div>
  <div class="field">
    <label for="sip-interval">Interval (s)</label>
    <input id="sip-interval" class="mono num-in" type="number" min="1" max="60" bind:value={pingForm.interval} use:selectOnFocus disabled={ping.busy} />
  </div>
  <div class="field">
    <label for="sip-timeout">Timeout per try (s)</label>
    <input id="sip-timeout" class="mono num-in" type="number" min="1" max="32" bind:value={pingForm.timeout} use:selectOnFocus disabled={ping.busy} />
  </div>
  {#if ping.busy}
    <button class="action stop" onclick={stopPing}>Stop</button>
  {:else}
    <button class="action" onclick={runPing} disabled={!target.host.trim()}>Ping</button>
  {/if}
</div>
<p class="hint">
  One OPTIONS per interval (1 s minimum, 100 tries at most). Over UDP a try is retransmitted per RFC 3261: 0.5 s,
  then doubling up to 4 s, until the timeout.
</p>

{#if ping.error}<div class="error mono">{ping.error}</div>{/if}

{#if ping.report?.tls}
  <h2>TLS certificate</h2>
  <TlsCard tls={ping.report.tls} />
{/if}

{#if ping.tries.length}
  <div class="table-scroll">
    <table>
      <thead>
        <tr><th class="num">#</th><th>Status</th><th class="num">RTT ms</th><th class="num">Sends</th><th>Note</th></tr>
      </thead>
      <tbody>
        {#each ping.tries as t (t.seq)}
          <tr>
            <td class="num mono">{t.seq}</td>
            <td>
              {#if t.status !== null}
                <span class="st {statusClass(t.status)}">{t.status}</span> <span class="mono">{t.reason}</span>
              {:else}
                <span class="st s0">none</span>
              {/if}
            </td>
            <td class="num mono">{fmtMs(t.rttMs)}</td>
            <td class="num mono">{t.sends}</td>
            <td class="dim">
              {#if t.provisional.length}provisional {t.provisional.join(", ")}{/if}
              {#if t.error}<span class="bad">{t.error}</span>{/if}
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <div class="box mono summary">
    {#if stats}
      <span>{stats.sent} sent, {stats.answered} answered, {stats.lossPct.toFixed(0)}% loss</span>
      <span>min {fmtMs(stats.minMs)} / avg {fmtMs(stats.avgMs)} / max {fmtMs(stats.maxMs)} ms</span>
      <span>jitter {fmtMs(stats.jitterMs)} ms</span>
      {#if ping.report?.cancelled}<span class="dim">stopped early</span>{/if}
    {:else}
      <span>{live.sent} sent, {live.answered} answered, {live.loss.toFixed(0)}% loss</span>
    {/if}
  </div>
{/if}

{#if ping.report && (ping.report.server || ping.report.userAgent || ping.report.allow.length || ping.report.supported.length)}
  {@const r = ping.report}
  <h2>Server</h2>
  <div class="box">
    <dl class="kv">
      <dt>Address</dt>
      <dd class="mono">{r.address} <span class="dim">from {r.local}</span></dd>
      {#if r.server}<dt>Server</dt><dd class="mono">{r.server}</dd>{/if}
      {#if r.userAgent}<dt>User-Agent</dt><dd class="mono">{r.userAgent}</dd>{/if}
      {#if r.allow.length}<dt>Allow</dt><dd class="mono">{r.allow.join(", ")}</dd>{/if}
      {#if r.supported.length}<dt>Supported</dt><dd class="mono">{r.supported.join(", ")}</dd>{/if}
      {#if r.accept.length}<dt>Accept</dt><dd class="mono">{r.accept.join(", ")}</dd>{/if}
    </dl>
  </div>
{/if}

{#if ping.report?.rawRequest}
  <details>
    <summary>Raw request (first try)</summary>
    <pre class="raw">{ping.report.rawRequest}</pre>
  </details>
{/if}
{#if ping.report?.rawResponse}
  <details>
    <summary>Raw response (last)</summary>
    <pre class="raw">{ping.report.rawResponse}</pre>
  </details>
{/if}

<style>
  .summary {
    display: flex;
    flex-wrap: wrap;
    gap: 1.2rem;
    font-size: 0.82rem;
  }
</style>
