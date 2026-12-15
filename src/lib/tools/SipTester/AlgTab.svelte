<script lang="ts">
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import { alg, algForm, runAlg, target, fmtMs, statusClass, ui } from "./state.svelte";
  import TargetRow from "./TargetRow.svelte";
  import TlsCard from "./TlsCard.svelte";

  const NAT: Record<string, string> = {
    detected: "NAT detected",
    notDetected: "No NAT seen",
    unknown: "Unknown (no received/rport)",
  };
  const FIELD: Record<string, string> = {
    via: "Via",
    contact: "Contact",
    "sdp-c": "SDP c=",
    "sdp-m": "SDP m=",
    "sdp-o": "SDP o=",
    "sdp-other": "SDP",
    "content-length": "Content-Length",
    "record-route": "Record-Route",
    "max-forwards": "Max-Forwards",
    "start-line": "Request line",
    other: "other header",
  };
</script>

<TargetRow disabled={alg.busy} />
<div class="row">
  <div class="field">
    <label for="sip-alg-timeout">Timeout (s)</label>
    <input id="sip-alg-timeout" class="mono num-in" type="number" min="1" max="32" bind:value={algForm.timeout} use:selectOnFocus disabled={alg.busy} />
  </div>
  <label class="opt"><input type="checkbox" bind:checked={algForm.sdp} disabled={alg.busy} /> Include an SDP body with the local address</label>
  <button class="action" onclick={runAlg} disabled={alg.busy || !target.host.trim()}>{alg.busy ? "Checking..." : "Check"}</button>
</div>
<p class="hint">
  Sends one OPTIONS with a known Via (local address and port, rport) and compares the Via the server echoes. A changed
  host or port, other than the received and rport parameters the server adds, means something in the path rewrote it.
  received and rport show the public address the server saw. Limits: many ALGs restore the Via on the way back, and
  this cannot see Contact or SDP rewrites. For a full answer, run the Reflector tab on a host outside the firewall (or
  on the far side of the device under test) and point this check at it.
</p>

{#if alg.error}<div class="error mono">{alg.error}</div>{/if}

{#if alg.report}
  {@const r = alg.report}
  {#if r.tls}
    <h2>TLS certificate</h2>
    <TlsCard tls={r.tls} />
  {/if}
  {#if r.error}<div class="error mono">{r.error}</div>{/if}

  {#if r.status !== null}
    <div class="box">
      <dl class="kv">
        <dt>Response</dt>
        <dd><span class="st {statusClass(r.status)}">{r.status}</span> <span class="mono">{r.reason}</span> <span class="dim mono">{fmtMs(r.rttMs)} ms</span></dd>
        <dt>Path</dt>
        <dd class="mono">{r.local} to {r.address}</dd>
        <dt>Target</dt>
        <dd>{r.reflector ? "Net3PO reflector: full message diff below" : "regular SIP server: Via check only"}</dd>
      </dl>
    </div>
  {/if}

  {#if r.via}
    {@const v = r.via}
    <h2>Via check</h2>
    <div class="box">
      <dl class="kv">
        <dt>Sent</dt><dd class="mono">{v.sent}</dd>
        <dt>Echoed</dt><dd class="mono">{v.echoed || "missing"}</dd>
        <dt>ALG</dt>
        <dd class={v.algSuspected ? "bad" : "good"}>
          {v.algSuspected ? "Via was rewritten in transit" : "Via came back as sent"}
          {#if v.hostChanged}<span class="bad">; host changed</span>{/if}
          {#if v.portChanged}<span class="bad">; port changed</span>{/if}
          {#if v.transportChanged}<span class="bad">; transport changed</span>{/if}
          {#if v.paramsChanged.length}<span class="bad">; {v.paramsChanged.join(", ")}</span>{/if}
        </dd>
        <dt>NAT</dt>
        <dd class={v.nat === "detected" ? "warnc" : ""}>{NAT[v.nat]}{v.publicAddress ? `: server saw ${v.publicAddress}` : ""}</dd>
        <dt>received</dt><dd class="mono">{v.received ?? "not set"}</dd>
        <dt>rport</dt><dd class="mono">{v.rport ?? "not set"}</dd>
      </dl>
      {#each v.notes as n, i (i)}<span class="flag info">{n}</span>{/each}
    </div>
  {/if}

  {#if r.echo}
    {@const e = r.echo}
    <h2>Reflector diff</h2>
    <div class="box">
      <strong class={e.algDetected ? "bad" : "good"}>
        {e.algDetected ? "Rewritten in transit: " + e.rewritten.filter((f) => f !== "max-forwards").map((f) => FIELD[f] ?? f).join(", ") : "Arrived unchanged"}
      </strong>
      {#each e.notes as n, i (i)}<span class="flag info">{n}</span>{/each}
    </div>
    <div class="diff mono">
      {#each e.lines as l, i (i)}
        <div class="dl {l.tag}" class:key={l.tag !== "same" && ["via", "contact", "sdp-c", "sdp-m", "sdp-o"].includes(l.field)}>
          <span class="sign">{l.tag === "sent" ? "-" : l.tag === "echoed" ? "+" : " "}</span>{l.text}
        </div>
      {/each}
    </div>
    <p class="hint">- sent by this machine, + as the reflector received it.</p>
  {:else if r.status !== null}
    <p class="hint">
      For Contact and SDP rewrites, start the <button class="linkish" onclick={() => (ui.tab = "reflector")}>Reflector</button>
      on the far side and check against it.
    </p>
  {/if}

  {#if r.rawRequest}
    <details>
      <summary>Raw request</summary>
      <pre class="raw">{r.rawRequest}</pre>
    </details>
  {/if}
  {#if r.rawResponse}
    <details>
      <summary>Raw response</summary>
      <pre class="raw">{r.rawResponse}</pre>
    </details>
  {/if}
{/if}

<style>
  .warnc {
    color: #b45309;
  }

  .diff {
    border: 1px solid var(--border);
    border-radius: 6px;
    font-size: 0.78rem;
    padding: 0.4rem 0;
    margin-bottom: 0.4rem;
    overflow-x: auto;
  }

  .dl {
    padding: 0 0.7rem;
    white-space: pre-wrap;
    word-break: break-all;
  }

  .dl.sent {
    background: rgba(192, 57, 43, 0.12);
  }

  .dl.echoed {
    background: rgba(21, 147, 90, 0.12);
  }

  .dl.key {
    font-weight: 600;
  }

  .sign {
    display: inline-block;
    width: 1.2rem;
    color: var(--muted);
  }

  .linkish {
    background: none;
    border: none;
    padding: 0;
    color: var(--accent);
    cursor: pointer;
    font-size: inherit;
    text-decoration: underline;
  }
</style>
