<script lang="ts">
  import type { TlsInfo } from "./types";

  let { tls }: { tls: TlsInfo } = $props();

  const expiry = $derived(tls.notAfterMs ? new Date(tls.notAfterMs).toISOString().slice(0, 10) : "-");
</script>

<div class="box">
  <dl class="kv">
    <dt>TLS</dt>
    <dd class="mono">{tls.protocol} {tls.cipherSuite}</dd>
    <dt>Subject</dt>
    <dd class="mono">{tls.subject || "-"}</dd>
    <dt>Issuer</dt>
    <dd class="mono">{tls.issuer || "-"}</dd>
    <dt>SANs</dt>
    <dd class="mono">{tls.sans.join(", ") || "none"}</dd>
    <dt>Expires</dt>
    <dd class="mono" class:bad={tls.daysLeft < 0} class:warnc={tls.daysLeft >= 0 && tls.daysLeft < 30}>
      {expiry} ({tls.daysLeft} days)
    </dd>
    <dt>Verify</dt>
    <dd>
      {#if tls.verified}
        <span class="good">trusted, name matches</span>
      {:else}
        <span class="bad">{tls.verifyError || "not trusted"}</span>
      {/if}
      <span class="dim"> against the {tls.store}</span>
      {#if tls.verificationSkipped}
        <div class="bad">Verification ignored by request: the session went ahead regardless of this result.</div>
      {/if}
    </dd>
  </dl>
</div>

<style>
  .warnc {
    color: #b45309;
  }
</style>
