<script lang="ts">
  // Event ID Lookup: Windows event IDs by provider, with what to read in
  // each, plus logon types, NTSTATUS, Kerberos result codes and ticket
  // encryption types. Offline.
  import { invoke } from "@tauri-apps/api/core";
  import { receive } from "$lib/sendto/sendto.svelte";
  import "../Wireless/wireless.css";

  type CodeKind = "logonType" | "ntStatus" | "kerberos" | "encryption";
  interface Code { kind: CodeKind; kindLabel: string; code: string; name: string; meaning: string }
  interface EventInfo {
    provider: string; channel: string; group: string; id: number; title: string; meaning: string;
    lookAt: string[]; caution: string; decodes: CodeKind[];
  }
  interface Results { events: EventInfo[]; codes: Code[]; truncated: boolean; known: number }

  const KEY = "net3po.eventids.settings";
  const s0 = (() => {
    try {
      return { query: "", group: "", ...JSON.parse(localStorage.getItem(KEY) ?? "{}") };
    } catch {
      return { query: "", group: "" };
    }
  })();

  let query = $state<string>(s0.query);
  let group = $state<string>(s0.group);
  let groups = $state<string[]>([]);
  let allCodes = $state<Code[]>([]);
  let res = $state<Results | null>(null);
  let open = $state<string | null>(null);
  let showCodes = $state<CodeKind | null>(null);
  let copied = $state("");
  let seq = 0;

  invoke<string[]>("event_ids_groups").then((g) => (groups = g)).catch(() => {});
  invoke<Code[]>("event_ids_codes").then((c) => (allCodes = c)).catch(() => {});

  receive("event-ids", (v) => {
    query = v.value.trim().slice(0, 200);
    group = "";
  });

  $effect(() => {
    localStorage.setItem(KEY, JSON.stringify({ query, group }));
  });

  $effect(() => {
    const q = query;
    const g = group;
    const n = ++seq;
    const t = setTimeout(() => {
      invoke<Results>("event_ids_search", { query: q, group: g || null })
        .then((r) => {
          if (n === seq) {
            res = r;
            if (r.events.length === 1) open = key(r.events[0]);
          }
        })
        .catch(() => {});
    }, 120);
    return () => clearTimeout(t);
  });

  function key(e: EventInfo) {
    return `${e.provider}|${e.id}`;
  }

  /// A log name usable in a query, or "" when the channel is a description.
  function logName(e: EventInfo) {
    return /[,(]| or /.test(e.channel) ? "" : e.channel;
  }

  function psCommand(e: EventInfo) {
    const log = logName(e);
    const parts = [log ? `LogName='${log}'` : "", `ProviderName='${e.provider.replace(/^DCOM \((.*)\)$/, "$1")}'`, `Id=${e.id}`].filter(Boolean);
    return `Get-WinEvent -FilterHashtable @{${parts.join("; ")}} -MaxEvents 50 | Format-List TimeCreated, Id, Message`;
  }
  function wevtCommand(e: EventInfo) {
    const log = logName(e);
    return log ? `wevtutil qe "${log}" /q:"*[System[(EventID=${e.id})]]" /c:20 /rd:true /f:text` : "";
  }

  async function copy(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text);
      copied = what;
      setTimeout(() => (copied = ""), 1500);
    } catch {
      /* clipboard unavailable */
    }
  }

  function example(q: string) {
    query = q;
    group = "";
  }

  const codesFor = (k: CodeKind) => allCodes.filter((c) => c.kind === k);
  const KINDS: { kind: CodeKind; label: string }[] = [
    { kind: "logonType", label: "Logon types" },
    { kind: "ntStatus", label: "NTSTATUS" },
    { kind: "kerberos", label: "Kerberos codes" },
    { kind: "encryption", label: "Encryption types" },
  ];
</script>

<div class="wl eid">
  <h1>Event ID Lookup</h1>
  <p class="wl-sub">Windows event IDs by provider, with the fields worth reading, and the codes inside them: logon types, NTSTATUS, Kerberos result codes and encryption types.</p>

  <div class="wl-row">
    <label class="wl-field grow">
      <span>Event ID, code or words</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input class="mono" bind:value={query} placeholder="4625, 0xC000006A, 0x18, sysmon 1, kerberoasting" spellcheck="false" autofocus />
    </label>
    <label class="wl-field">
      <span>Group</span>
      <select bind:value={group}>
        <option value="">All</option>
        {#each groups as g (g)}<option value={g}>{g}</option>{/each}
      </select>
    </label>
  </div>
  <div class="wl-row small">
    <span class="muted">Try:</span>
    {#each ["4625", "0xC000006A", "0x18", "logon type 3", "sysmon 1", "dcsync", "rdp", "defender exclusion", "7031"] as ex (ex)}
      <button class="chip" onclick={() => example(ex)}>{ex}</button>
    {/each}
  </div>

  <div class="wl-row small">
    <span class="muted">Code tables:</span>
    <div class="wl-seg">
      {#each KINDS as k (k.kind)}
        <button class:on={showCodes === k.kind} onclick={() => (showCodes = showCodes === k.kind ? null : k.kind)}>{k.label}</button>
      {/each}
    </div>
  </div>
  {#if showCodes}
    <table class="codes">
      <thead><tr><th>Code</th><th>Name</th><th>Meaning</th></tr></thead>
      <tbody>
        {#each codesFor(showCodes) as c (c.code)}
          <tr><td class="mono">{c.code}</td><td class="mono small">{c.name}</td><td class="small">{c.meaning}</td></tr>
        {/each}
      </tbody>
    </table>
  {/if}

  {#if res}
    {#if res.codes.length}
      <h3>Codes</h3>
      <table class="codes">
        <thead><tr><th>Table</th><th>Code</th><th>Name</th><th>Meaning</th></tr></thead>
        <tbody>
          {#each res.codes as c (c.kind + c.code)}
            <tr><td class="small muted">{c.kindLabel}</td><td class="mono">{c.code}</td><td class="mono small">{c.name}</td><td class="small">{c.meaning}</td></tr>
          {/each}
        </tbody>
      </table>
    {/if}

    <h3>
      Events
      <span class="muted small">
        {#if query.trim() || group}{res.events.length}{res.truncated ? "+" : ""} of {res.known}{:else}{res.known} known{/if}
      </span>
    </h3>
    {#if res.events.length}
      <table>
        <thead><tr><th class="r">ID</th><th>Group</th><th>Event</th><th>Provider</th></tr></thead>
        <tbody>
          {#each res.events as e (key(e))}
            <tr class="row" class:sel={open === key(e)} onclick={() => (open = open === key(e) ? null : key(e))}>
              <td class="r mono">{e.id}</td>
              <td class="small">{e.group}</td>
              <td>{e.title}</td>
              <td class="small muted">{e.provider}</td>
            </tr>
            {#if open === key(e)}
              <tr class="detail">
                <td></td>
                <td colspan="3">
                  <div>{e.meaning}</div>
                  {#if e.lookAt.length}<div class="small">Read: {#each e.lookAt as f, i (f)}<span class="mono">{f}</span>{i < e.lookAt.length - 1 ? ", " : ""}{/each}</div>{/if}
                  <div class="small caution">{e.caution}</div>
                  <div class="small muted">Log: {e.channel || "varies"}</div>
                  {#each e.decodes as k (k)}
                    <details class="small">
                      <summary>{KINDS.find((x) => x.kind === k)?.label} in this event</summary>
                      <table class="codes">
                        <tbody>
                          {#each codesFor(k) as c (c.code)}<tr><td class="mono">{c.code}</td><td class="mono">{c.name}</td><td>{c.meaning}</td></tr>{/each}
                        </tbody>
                      </table>
                    </details>
                  {/each}
                  <div class="cmd">
                    <code>{psCommand(e)}</code>
                    <button class="btn" onclick={() => copy(psCommand(e), "ps" + key(e))}>{copied === "ps" + key(e) ? "Copied" : "Copy"}</button>
                  </div>
                  {#if wevtCommand(e)}
                    <div class="cmd">
                      <code>{wevtCommand(e)}</code>
                      <button class="btn" onclick={() => copy(wevtCommand(e), "wv" + key(e))}>{copied === "wv" + key(e) ? "Copied" : "Copy"}</button>
                    </div>
                  {/if}
                </td>
              </tr>
            {/if}
          {/each}
        </tbody>
      </table>
    {:else if !res.codes.length}
      <p class="muted small">No match. Try the ID alone, a provider (sysmon, defender, kerberos) or a word from the title.</p>
    {/if}
  {/if}
</div>

<style>
  .eid .grow { flex: 1 1 22rem; }
  .eid .grow input { width: 100%; }
  .eid h3 { margin: 1.1rem 0 0.4rem; font-size: 0.95rem; }
  .eid .chip { background: var(--input-bg); border: 1px solid var(--border); border-radius: 999px; padding: 0.05rem 0.55rem; font-family: var(--mono); font-size: 0.75rem; color: inherit; cursor: pointer; }
  .eid .chip:hover { border-color: var(--accent); }
  .eid tr.row { cursor: pointer; }
  .eid tr.sel td { background: var(--input-bg); }
  .eid tr.detail td { border-bottom: 1px solid var(--border); padding-bottom: 0.7rem; }
  .eid tr.detail td > div { margin-top: 0.25rem; }
  .eid .caution { color: var(--wl-dfs); }
  .eid table.codes { margin: 0.3rem 0 0.4rem; }
  .eid details { margin-top: 0.35rem; }
  .eid .cmd { display: flex; gap: 0.5rem; align-items: flex-start; margin-top: 0.4rem; }
  .eid .cmd code { flex: 1; font-family: var(--mono); font-size: 0.75rem; background: var(--input-bg); border: 1px solid var(--border); border-radius: 4px; padding: 0.3rem 0.45rem; white-space: pre-wrap; word-break: break-all; }
</style>
