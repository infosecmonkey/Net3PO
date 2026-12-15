<script lang="ts">
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import { reg, regForm, runRegister, target, fmtMs, statusClass } from "./state.svelte";
  import TargetRow from "./TargetRow.svelte";
  import TlsCard from "./TlsCard.svelte";

  const ready = $derived(target.host.trim() !== "" && regForm.user.trim() !== "" && regForm.domain.trim() !== "");
</script>

<TargetRow disabled={reg.busy} label="Registrar" />
<div class="row">
  <div class="field">
    <label for="sip-user">AOR user</label>
    <input id="sip-user" class="mono" bind:value={regForm.user} placeholder="extension or user part" spellcheck="false" autocomplete="off" disabled={reg.busy} />
  </div>
  <div class="field">
    <label for="sip-domain-reg">Domain / realm</label>
    <input id="sip-domain-reg" class="mono" bind:value={regForm.domain} placeholder="SIP domain" spellcheck="false" autocomplete="off" disabled={reg.busy} />
  </div>
  <div class="field">
    <label for="sip-auth-user">Auth username</label>
    <input id="sip-auth-user" class="mono" bind:value={regForm.authUser} placeholder="same as AOR user" spellcheck="false" autocomplete="off" disabled={reg.busy} />
  </div>
  <div class="field">
    <label for="sip-pass">Password</label>
    <input id="sip-pass" type="password" bind:value={regForm.password} placeholder="not saved" autocomplete="new-password" disabled={reg.busy} />
  </div>
</div>
<div class="row">
  <div class="field">
    <label for="sip-expires">Expires (s)</label>
    <input id="sip-expires" class="mono num-in" type="number" min="0" max="86400" bind:value={regForm.expires} use:selectOnFocus disabled={reg.busy} />
  </div>
  <div class="field">
    <label for="sip-reg-timeout">Timeout (s)</label>
    <input id="sip-reg-timeout" class="mono num-in" type="number" min="1" max="32" bind:value={regForm.timeout} use:selectOnFocus disabled={reg.busy} />
  </div>
  <label class="opt"><input type="checkbox" bind:checked={regForm.unregister} disabled={reg.busy} /> Unregister after success (Expires: 0)</label>
  <button class="action" onclick={runRegister} disabled={reg.busy || !ready}>{reg.busy ? "Registering..." : "Register"}</button>
</div>
<p class="hint">
  Sends REGISTER, answers a 401/407 challenge with digest (MD5, MD5-sess, SHA-256, qop auth), and explains the
  result. A successful test registers this machine for the user until it unregisters or Expires runs out, which
  can take calls away from the real phone meanwhile. The password stays in memory and is never logged or saved.
</p>

{#if reg.error}<div class="error mono">{reg.error}</div>{/if}

{#if reg.report}
  {@const r = reg.report}
  <div class="box verdict" class:ok={r.success} class:fail={!r.success}>
    <strong>{r.success ? "Registered" : "Not registered"}</strong>
    <span>{r.diagnosis}</span>
    {#if r.success && (r.grantedExpires || r.contacts.length)}
      <span class="dim mono">
        {r.grantedExpires ? `expires ${r.grantedExpires}` : ""}{r.contacts.length ? `; ${r.contacts.length} binding(s)` : ""}
      </span>
    {/if}
    {#if r.unregistered !== null}
      <span class={r.unregistered ? "good" : "bad"}>{r.unregistered ? "Unregistered again." : "Unregister did not succeed; the binding stays until it expires."}</span>
    {/if}
  </div>

  {#if r.tls}
    <h2>TLS certificate</h2>
    <TlsCard tls={r.tls} />
  {/if}

  {#if r.challenges.length}
    <h2>Challenge</h2>
    <div class="table-scroll">
      <table>
        <thead><tr><th>Header</th><th>Realm</th><th>Algorithm</th><th>qop</th><th>Nonce</th><th>Stale</th></tr></thead>
        <tbody>
          {#each r.challenges as c, i (i)}
            <tr>
              <td class="mono">{c.header}</td>
              <td class="mono">{c.realm}</td>
              <td class="mono">{c.algorithm || "MD5 (default)"}</td>
              <td class="mono">{c.qop.join(", ") || "none"}</td>
              <td class="mono nonce">{c.nonce}</td>
              <td>{c.stale ? "yes" : ""}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if r.digest}
    {@const d = r.digest}
    <h2>Digest computation</h2>
    <div class="box">
      <dl class="kv">
        <dt>Algorithm</dt><dd class="mono">{d.algorithm}{d.qop ? `, qop=${d.qop}, nc=${d.nc}, cnonce=${d.cnonce}` : ", no qop"}</dd>
        <dt>HA1 input</dt><dd class="mono">{d.ha1Input}</dd>
        <dt>HA1</dt><dd class="mono">{d.ha1}</dd>
        <dt>HA2 input</dt><dd class="mono">{d.ha2Input}</dd>
        <dt>HA2</dt><dd class="mono">{d.ha2}</dd>
        <dt>Response input</dt><dd class="mono">{d.responseInput}</dd>
        <dt>Response</dt><dd class="mono">{d.response}</dd>
      </dl>
      <p class="hint">
        Compare HA1/HA2 with the server's debug log. A different realm or username in HA1 input is the usual cause of a
        second 401.
      </p>
    </div>
  {/if}

  <h2>Exchange</h2>
  <div class="table-scroll">
    <table>
      <thead><tr><th>Step</th><th>Result</th><th class="num">RTT ms</th><th class="num">Sends</th></tr></thead>
      <tbody>
        {#each r.steps as s, i (i)}
          <tr>
            <td>{s.label}</td>
            <td>
              {#if s.status !== null}
                <span class="st {statusClass(s.status)}">{s.status}</span> <span class="mono">{s.reason}</span>
              {:else}
                <span class="bad">{s.error ?? "no response"}</span>
              {/if}
            </td>
            <td class="num mono">{fmtMs(s.rttMs)}</td>
            <td class="num mono">{s.sends}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  {#each r.steps as s, i (i)}
    <details>
      <summary>{s.label}: raw request and response</summary>
      <pre class="raw">{s.request}</pre>
      {#if s.response}<pre class="raw">{s.response}</pre>{/if}
    </details>
  {/each}
  <p class="hint mono">{r.address}{r.local ? ` from ${r.local}` : ""}</p>
{/if}

<style>
  .verdict {
    display: flex;
    flex-direction: column;
    gap: 0.3rem;
    font-size: 0.85rem;
  }

  .verdict.ok {
    border-color: #15935a;
  }

  .verdict.fail {
    border-color: var(--error-border);
  }

  .nonce {
    word-break: break-all;
    max-width: 22rem;
  }
</style>
