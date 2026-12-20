<script lang="ts">
  // 802.11 reason and status codes, EAP types, TLS alerts and NPS reason
  // codes, searchable by number or words.
  import { invoke } from "@tauri-apps/api/core";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import type { Report } from "$lib/report/types";
  import "./wireless.css";

  type Kind = "reason" | "status" | "eapType" | "tlsAlert" | "nps";
  interface Entry { kind: Kind; code: number; meaning: string; hint: string }

  const KINDS: { id: Kind | null; label: string }[] = [
    { id: null, label: "All" },
    { id: "reason", label: "802.11 reason" },
    { id: "status", label: "802.11 status" },
    { id: "eapType", label: "EAP type" },
    { id: "tlsAlert", label: "TLS alert" },
    { id: "nps", label: "NPS reason" },
  ];
  const KIND_LABEL: Record<Kind, string> = {
    reason: "Reason",
    status: "Status",
    eapType: "EAP type",
    tlsAlert: "TLS alert",
    nps: "NPS",
  };
  const WHERE: Record<Kind, string> = {
    reason: "Sent in Deauthentication and Disassociation frames.",
    status: "Sent in Authentication and (Re)Association Response frames. 0 is success.",
    eapType: "The method in an EAP Request or Response. A Nak (3) means the client wants a different method.",
    tlsAlert: "Inside EAP-TLS, PEAP and TTLS. The side that sends the alert is the side that rejected the other.",
    nps: "Microsoft NPS event 6273 (access denied) Reason Code.",
  };

  let query = $state("");
  let kind = $state<Kind | null>(null);
  let rows = $state<Entry[]>([]);

  $effect(() => {
    const q = query, k = kind;
    const t = setTimeout(() => {
      invoke<Entry[]>("wifi_codes", { query: q, kind: k }).then((r) => (rows = r));
    }, 80);
    return () => clearTimeout(t);
  });

  function report(): Report | null {
    if (!rows.length) return null;
    return {
      title: `802.11 codes${query.trim() ? `: ${query.trim()}` : ""}`,
      subtitle: `${rows.length} entr${rows.length === 1 ? "y" : "ies"}`,
      tool: "802.11 Code Lookup",
      sections: [
        {
          title: "Codes",
          blocks: [{ type: "table", headers: ["Type", "Code", "Meaning", "Hint"], rows: rows.map((e) => [KIND_LABEL[e.kind], String(e.code), e.meaning, e.hint]) }],
        },
      ],
    };
  }
</script>

<div class="wl">
  <header>
    <h1>802.11 Code Lookup</h1>
    <p class="wl-sub">Decode deauthentication reasons, association status codes, EAP method types, TLS alerts from EAP-TLS and PEAP, and NPS reason codes, with a hint at the usual cause.</p>
  </header>

  <div class="wl-row">
    <input class="search mono" bind:value={query} placeholder="15, reason 15, status 0x4d, pmkid, certificate" spellcheck="false" />
    <div class="wl-seg">
      {#each KINDS as k (k.label)}<button class:on={kind === k.id} onclick={() => (kind = k.id)}>{k.label}</button>{/each}
    </div>
    <div style="margin-left:auto"><ExportMenu build={report} name="wifi-codes" /></div>
  </div>

  {#if kind}<p class="small muted" style="margin:-0.3rem 0 0.7rem">{WHERE[kind]}</p>{/if}

  {#if rows.length === 0}
    <p class="small muted">No match.</p>
  {:else}
    <table>
      <thead><tr><th>Type</th><th class="r">Code</th><th>Meaning</th><th>Usual cause</th></tr></thead>
      <tbody>
        {#each rows as e (e.kind + e.code)}
          <tr>
            <td><span class="wl-badge" title={WHERE[e.kind]}>{KIND_LABEL[e.kind]}</span></td>
            <td class="mono r">{e.code}</td>
            <td>{e.meaning}</td>
            <td class="small muted">{e.hint}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  {/if}
  <p class="small muted">Reason and status codes from IEEE 802.11-2020 (tables 9-49 and 9-50). Vendor controllers add their own codes on top; check the controller log for those.</p>
</div>

<style>
  .search {
    width: 22rem;
  }
</style>
