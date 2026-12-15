<script lang="ts">
  import { onMount } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { selectOnFocus } from "$lib/actions/selectOnFocus";
  import { refl, reflForm, startReflector, stopReflector, fmtTime } from "./state.svelte";
  import type { LocalAddr } from "./types";

  let addrs = $state<LocalAddr[]>([]);

  onMount(async () => {
    try {
      addrs = await invoke<LocalAddr[]>("sip_local_addrs");
    } catch {
      // the list stays at the wildcard choices
    }
  });

  const permissionError = $derived(refl.error.toLowerCase().includes("permission denied"));
  const inUse = $derived(refl.error.toLowerCase().includes("already in use"));
</script>

<div class="row">
  <div class="field">
    <label for="refl-bind">Bind address</label>
    <select id="refl-bind" bind:value={reflForm.bind} disabled={refl.running}>
      <option value="0.0.0.0">All IPv4 (0.0.0.0)</option>
      <option value="::">All IPv6 (::)</option>
      <option value="127.0.0.1">Loopback (127.0.0.1)</option>
      {#each addrs as a (a.ip)}
        <option value={a.ip}>{a.ip} ({a.iface})</option>
      {/each}
    </select>
  </div>
  <div class="field">
    <label for="refl-ports">Ports</label>
    <input id="refl-ports" class="mono" bind:value={reflForm.ports} placeholder="port list" use:selectOnFocus disabled={refl.running} spellcheck="false" />
  </div>
  <label class="opt"><input type="checkbox" bind:checked={reflForm.udp} disabled={refl.running} /> UDP</label>
  <label class="opt"><input type="checkbox" bind:checked={reflForm.tcp} disabled={refl.running} /> TCP</label>
  {#if refl.running}
    <button class="action stop" onclick={stopReflector}>Stop</button>
  {:else}
    <button class="action" onclick={startReflector} disabled={!reflForm.udp && !reflForm.tcp}>Start</button>
  {/if}
</div>
<p class="hint">
  Answers OPTIONS and INVITE with 200 OK whose body (message/sipfrag) is the exact request as it arrived. Run it on a
  machine on the far side of the firewall or router under test, then use the ALG / NAT tab from this side against it:
  the diff shows every line an ALG rewrote (Via, Contact, SDP c= and m=). It never forwards, sets up no media,
  ignores other methods, answers at most 5 requests per second per source and drops messages over 16 KB. Anyone who
  can reach these ports can see the reflected request, so stop it when done.
</p>

{#if refl.error}
  <div class="error mono">{refl.error}</div>
  {#if permissionError || inUse}
    <button
      class="small fallback"
      onclick={() => {
        reflForm.ports = "5080";
        refl.error = "";
      }}>Use port 5080</button
    >
  {/if}
{/if}
{#if refl.status}
  <p class="status" class:live={refl.running}>
    {#if refl.running}<span class="pulse"></span>{/if}{refl.status}
    {#if refl.answered}<span class="dim"> {refl.answered} answered</span>{/if}
  </p>
{/if}

<div class="table-scroll log">
  <table>
    <thead>
      <tr><th>Time</th><th>Source</th><th>Port</th><th></th><th>Method</th><th>Action</th><th>Detail</th></tr>
    </thead>
    <tbody>
      {#each refl.hits as h (h.key)}
        <tr>
          <td class="mono dim">{fmtTime(h.timeMs)}</td>
          <td class="mono">{h.source}</td>
          <td class="mono">{h.localPort}</td>
          <td class="mono">{h.transport}</td>
          <td class="mono">{h.method}</td>
          <td class={h.action === "answered" ? "good" : h.action === "ignored" ? "dim" : "bad"}>{h.action}</td>
          <td class="dim">{h.detail}</td>
        </tr>
      {/each}
    </tbody>
  </table>
  {#if refl.hits.length === 0}
    <p class="empty">{refl.running ? "Waiting for requests..." : "Not running."}</p>
  {/if}
</div>

<style>
  .fallback {
    margin: -0.4rem 0 0.9rem;
  }

  .status {
    font-size: 0.82rem;
    color: var(--muted);
    display: flex;
    align-items: center;
    gap: 0.4rem;
    margin: 0 0 0.6rem;
  }

  .status.live {
    color: var(--fg);
  }

  .pulse {
    width: 0.5rem;
    height: 0.5rem;
    border-radius: 50%;
    background: #15935a;
    display: inline-block;
    animation: pulse 1.2s ease-in-out infinite;
  }

  @keyframes pulse {
    0%,
    100% {
      opacity: 1;
    }
    50% {
      opacity: 0.3;
    }
  }

  .log {
    max-height: 50vh;
  }

  .empty {
    padding: 1.2rem;
    text-align: center;
    color: var(--muted);
    font-size: 0.85rem;
    margin: 0;
  }
</style>
