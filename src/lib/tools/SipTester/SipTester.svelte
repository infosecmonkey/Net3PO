<script lang="ts">
  import { ui, ping, reg, alg, dns, refl, type Tab } from "./state.svelte";
  import DnsTab from "./DnsTab.svelte";
  import PingTab from "./PingTab.svelte";
  import RegisterTab from "./RegisterTab.svelte";
  import AlgTab from "./AlgTab.svelte";
  import ReflectorTab from "./ReflectorTab.svelte";

  const TABS: { id: Tab; label: string; busy: () => boolean }[] = [
    { id: "dns", label: "DNS chain", busy: () => dns.busy },
    { id: "ping", label: "OPTIONS ping", busy: () => ping.busy },
    { id: "register", label: "REGISTER", busy: () => reg.busy },
    { id: "alg", label: "ALG / NAT", busy: () => alg.busy },
    { id: "reflector", label: "Reflector", busy: () => refl.running },
  ];
</script>

<div class="panel sip">
  <header>
    <h1>SIP Tester</h1>
    <p class="sub">
      Check a SIP domain's DNS, ping a server with OPTIONS, test REGISTER and digest auth, and look for NAT and
      SIP ALG rewrites. Sends a single request at a time at low rates.
    </p>
  </header>

  <div class="tabs" role="tablist">
    {#each TABS as t (t.id)}
      <button role="tab" aria-selected={ui.tab === t.id} class:active={ui.tab === t.id} onclick={() => (ui.tab = t.id)}>
        {t.label}{#if t.busy()}<span class="dot" aria-label="running"></span>{/if}
      </button>
    {/each}
  </div>

  {#if ui.tab === "dns"}
    <DnsTab />
  {:else if ui.tab === "ping"}
    <PingTab />
  {:else if ui.tab === "register"}
    <RegisterTab />
  {:else if ui.tab === "alg"}
    <AlgTab />
  {:else}
    <ReflectorTab />
  {/if}
</div>

<style>
  .panel {
    padding: 1.5rem 2rem;
    max-width: 1150px;
  }

  header h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }

  .sub {
    margin: 0 0 1rem;
    color: var(--muted);
    font-size: 0.85rem;
  }

  .tabs {
    display: flex;
    gap: 0.25rem;
    border-bottom: 1px solid var(--border);
    margin-bottom: 1rem;
    flex-wrap: wrap;
  }

  .tabs button {
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    padding: 0.4rem 0.8rem;
    font-size: 0.85rem;
    cursor: pointer;
    display: flex;
    align-items: center;
    gap: 0.35rem;
  }

  .tabs button.active {
    color: var(--fg);
    border-bottom-color: var(--accent);
  }

  .dot {
    width: 0.45rem;
    height: 0.45rem;
    border-radius: 50%;
    background: #15935a;
    display: inline-block;
  }

  /* Shared by the tab components. */
  .sip :global(h2) {
    font-size: 0.95rem;
    margin: 1.1rem 0 0.5rem;
  }

  .sip :global(.row) {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: 0.6rem 0.9rem;
    margin-bottom: 0.8rem;
  }

  .sip :global(.field) {
    display: flex;
    flex-direction: column;
  }

  .sip :global(.field.grow) {
    flex: 1;
    min-width: 14rem;
  }

  .sip :global(.field > label),
  .sip :global(.field > span.lbl) {
    font-size: 0.8rem;
    color: var(--muted);
    margin-bottom: 0.35rem;
  }

  .sip :global(.opt) {
    display: flex;
    align-items: center;
    gap: 0.35rem;
    font-size: 0.85rem;
    margin: 0;
    color: var(--fg);
  }

  .sip :global(input:not([type="checkbox"]):not([type="radio"])),
  .sip :global(select) {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.6rem;
    color: var(--fg);
    font-size: 0.85rem;
  }

  .sip :global(.num-in) {
    width: 5.5rem;
  }

  .sip :global(.mono) {
    font-family: var(--mono);
  }

  .sip :global(.action) {
    background: var(--accent);
    border: 1px solid var(--accent);
    border-radius: 6px;
    padding: 0.5rem 1.2rem;
    color: var(--accent-fg);
    font-weight: 600;
    font-size: 0.85rem;
    cursor: pointer;
  }

  .sip :global(.action:disabled) {
    opacity: 0.5;
    cursor: default;
  }

  .sip :global(.action.stop) {
    background: var(--btn-bg);
    border-color: var(--error-border);
    color: var(--error-fg);
  }

  .sip :global(.small) {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    cursor: pointer;
    padding: 0.3rem 0.6rem;
    font-size: 0.78rem;
    white-space: nowrap;
  }

  .sip :global(.small:disabled) {
    opacity: 0.5;
    cursor: default;
  }

  .sip :global(.error) {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-size: 0.82rem;
    margin: 0.5rem 0 0.9rem;
    white-space: pre-wrap;
  }

  .sip :global(.hint) {
    font-size: 0.78rem;
    color: var(--muted);
    margin: 0.3rem 0 0.8rem;
    max-width: 820px;
  }

  .sip :global(.box) {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.7rem 0.9rem;
    margin-bottom: 0.9rem;
  }

  .sip :global(.table-scroll) {
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: auto;
    margin-bottom: 0.9rem;
  }

  .sip :global(table) {
    border-collapse: collapse;
    width: 100%;
    font-size: 0.8rem;
  }

  .sip :global(th) {
    text-align: left;
    color: var(--muted);
    font-weight: 500;
    padding: 0.4rem 0.6rem;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    background: var(--bg);
  }

  .sip :global(td) {
    padding: 0.3rem 0.6rem;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }

  .sip :global(tr:last-child td) {
    border-bottom: none;
  }

  .sip :global(.num) {
    text-align: right;
    white-space: nowrap;
  }

  .sip :global(.dim) {
    color: var(--muted);
  }

  .sip :global(dl.kv) {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: 0.25rem 0.9rem;
    font-size: 0.82rem;
    margin: 0;
  }

  .sip :global(dl.kv dt) {
    color: var(--muted);
  }

  .sip :global(dl.kv dd) {
    margin: 0;
    word-break: break-all;
  }

  .sip :global(.st) {
    font-size: 0.72rem;
    font-weight: 600;
    padding: 0.05rem 0.4rem;
    border-radius: 4px;
    color: #fff;
    white-space: nowrap;
  }

  .sip :global(.st.s0) {
    background: #6b7280;
  }
  .sip :global(.st.s1) {
    background: #6b7280;
  }
  .sip :global(.st.s2) {
    background: #15935a;
  }
  .sip :global(.st.s3) {
    background: #2563eb;
  }
  .sip :global(.st.s4) {
    background: #b45309;
  }
  .sip :global(.st.s5) {
    background: #c0392b;
  }

  .sip :global(.flag) {
    font-size: 0.78rem;
    display: block;
  }

  .sip :global(.flag.info) {
    color: var(--muted);
  }

  .sip :global(.flag.warn) {
    color: #b45309;
  }

  .sip :global(.flag.error),
  .sip :global(.bad) {
    color: var(--error-fg);
  }

  .sip :global(.good) {
    color: #15935a;
  }

  .sip :global(pre.raw) {
    background: var(--btn-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.6rem 0.8rem;
    font-family: var(--mono);
    font-size: 0.76rem;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 24rem;
    overflow: auto;
    margin: 0.3rem 0 0.8rem;
  }

  .sip :global(details > summary) {
    cursor: pointer;
    font-size: 0.82rem;
    color: var(--muted);
    margin: 0.4rem 0;
  }
</style>
