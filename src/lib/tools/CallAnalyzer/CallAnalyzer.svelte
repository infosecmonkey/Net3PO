<script lang="ts">
  // Call Analyzer: SIP calls from a capture, with a ladder diagram, problem
  // flags, SDP offer/answer comparison and RTP stream health. Offline.
  import { Channel, invoke } from "@tauri-apps/api/core";
  import { open, save } from "@tauri-apps/plugin-dialog";
  import { onDestroy, onMount } from "svelte";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { openTool, takePendingCapture } from "$lib/nav.svelte";
  import Ladder from "./Ladder.svelte";
  import {
    buildCallReport,
    bytes,
    codecText,
    dur,
    MOS_HELP,
    STATUS_LABEL,
    utc,
    type CallDetail,
    type Media,
    type OpenResult,
    type StreamOut,
  } from "./model";

  type Tab = "ladder" | "flags" | "sdp" | "rtp";

  let id = Math.floor(Math.random() * 0x7fffffff);
  let loaded = $state<OpenResult | null>(null);
  let loading = $state(false);
  let progress = $state({ bytes: 0, total: 0 });
  let error = $state("");

  let search = $state("");
  let showOther = $state(false);
  let current = $state<number | null>(null);
  let detail = $state<CallDetail | null>(null);
  let tab = $state<Tab>("ladder");
  let msgSel = $state<number | null>(null);
  let msgText = $state<string | null>(null);
  let pairSel = $state(0);
  let audioMsg = $state("");

  const calls = $derived.by(() => {
    const list = loaded?.calls ?? [];
    const q = search.trim().toLowerCase();
    return list.filter((c) => {
      if (!showOther && c.kind !== "call") return false;
      if (!q) return true;
      return `${c.callId} ${c.from} ${c.to} ${c.statusText} ${c.kind}`.toLowerCase().includes(q);
    });
  });
  const otherCount = $derived((loaded?.calls ?? []).filter((c) => c.kind !== "call").length);

  async function choose() {
    const p = await open({
      multiple: false,
      filters: [
        { name: "Captures", extensions: ["pcap", "pcapng", "cap", "dmp"] },
        { name: "All files", extensions: ["*"] },
      ],
    });
    if (typeof p !== "string") return;
    await load(p);
  }

  async function load(path: string) {
    if (loaded) void invoke("call_close", { id });
    id = Math.floor(Math.random() * 0x7fffffff);
    loading = true;
    error = "";
    loaded = null;
    detail = null;
    current = null;
    progress = { bytes: 0, total: 0 };
    const ch = new Channel<{ type: "progress"; bytes: number; total: number }>();
    ch.onmessage = (e) => (progress = { bytes: e.bytes, total: e.total });
    try {
      loaded = await invoke<OpenResult>("call_open", { id, path, onEvent: ch });
      const first = loaded.calls.find((c) => c.kind === "call") ?? loaded.calls[0];
      if (!loaded.calls.some((c) => c.kind === "call") && loaded.calls.length) showOther = true;
      if (first) await pick(first.index);
    } catch (e) {
      error = String(e);
    } finally {
      loading = false;
    }
  }

  async function pick(index: number) {
    current = index;
    msgSel = null;
    msgText = null;
    pairSel = 0;
    audioMsg = "";
    try {
      detail = await invoke<CallDetail>("call_detail", { id, call: index });
    } catch (e) {
      error = String(e);
    }
  }

  async function pickMsg(i: number) {
    msgSel = i;
    msgText = null;
    if (current === null) return;
    try {
      msgText = (await invoke<string | null>("call_message", { id, call: current, msg: i })) ?? "(text not kept: over the 128 MB limit)";
    } catch (e) {
      error = String(e);
    }
  }

  async function saveAudio(s: StreamOut) {
    const host = (x: string) => x.replace(/[^0-9A-Za-z]+/g, "-");
    const out = await save({
      defaultPath: `call-${host(s.src)}-to-${host(s.dst)}.wav`,
      filters: [{ name: "WAV audio", extensions: ["wav"] }],
    });
    if (!out) return;
    audioMsg = "Saving...";
    try {
      const n = await invoke<number>("call_save_audio", { id, stream: s.id, out });
      audioMsg = `Saved ${bytes(n)} to ${out}.`;
    } catch (e) {
      audioMsg = "";
      error = String(e);
    }
  }

  const sev = (s: string) => (s === "fail" ? "fail" : s === "warn" ? "warnf" : "infof");
  const mosClass = (m: number) => (m >= 4 ? "good" : m >= 3.6 ? "fair" : "poor");

  function mediaPairs(o: Media[], a: Media[] | undefined) {
    const n = Math.max(o.length, a?.length ?? 0);
    return Array.from({ length: n }, (_, i) => [o[i] ?? null, a?.[i] ?? null] as const);
  }

  onMount(() => {
    const p = takePendingCapture();
    if (p) void load(p);
  });

  onDestroy(() => {
    if (loaded) void invoke("call_close", { id });
  });
</script>

{#snippet mediaCell(m: Media | null, other: Media | null)}
  {#if !m}
    <span class="muted">none</span>
  {:else}
    <div class="mono">{m.kind} {m.addr ?? "?"}:{m.port} <span class="muted">{m.proto}</span></div>
    <div>
      {#each m.codecs as c (c.pt)}
        {@const shared = other?.codecs.some((x) => x.name.toLowerCase() === c.name.toLowerCase())}
        <span class="codec" class:miss={other && !shared} title={other && !shared ? "Not on the other side" : ""}>{codecText(c)}</span>
      {/each}
    </div>
    <div class="small">
      ptime <span class:diff={other && other.ptime !== m.ptime && other.ptime !== null && m.ptime !== null}>{m.ptime ?? "not set"}</span>
      · <span class:diff={m.direction !== "sendrecv"}>{m.direction}</span>
      · DTMF <span class:diff={(m.dtmfPt === null) !== (other?.dtmfPt === null)}>{m.dtmfPt !== null ? `telephone-event PT ${m.dtmfPt}` : "none"}</span>
      {#if m.encrypted}· SRTP{/if}
    </div>
  {/if}
{/snippet}

<div class="panel">
  <header>
    <h1>Call Analyzer</h1>
    <p class="sub">
      SIP calls from a PCAP or PCAPNG capture: ladder diagram, problem flags, SDP offer and answer, RTP loss and jitter with an
      estimated MOS. Offline; it reads files and never captures.
    </p>
  </header>

  <div class="row">
    <button class="primary" onclick={choose} disabled={loading}>Open capture...</button>
    {#if loading}
      <button class="second" onclick={() => invoke("call_cancel", { id })}>Stop</button>
      <span class="muted">Reading {bytes(progress.bytes)}{progress.total ? ` of ${bytes(progress.total)}` : ""}...</span>
    {/if}
    {#if loaded}
      <span class="spacer"></span>
      <ExportMenu build={() => (loaded ? buildCallReport(loaded, detail) : null)} name={`calls-${loaded.name}`} />
    {/if}
  </div>
  {#if loading && progress.total}<div class="bar"><div class="fill" style="width: {Math.min(100, (100 * progress.bytes) / progress.total)}%"></div></div>{/if}
  {#if error}<div class="error">{error}</div>{/if}

  {#if loaded}
    {@const t = loaded.totals}
    <div class="cards">
      <div><span class="v">{loaded.calls.filter((c) => c.kind === "call").length}</span><span class="k">calls</span></div>
      <div><span class="v">{t.sipMessages.toLocaleString()}</span><span class="k">SIP messages</span></div>
      <div><span class="v">{t.rtpStreams}</span><span class="k">RTP streams</span></div>
      <div class:warnv={t.sipMalformed > 0}><span class="v">{t.sipMalformed}</span><span class="k">malformed SIP</span></div>
      <div class:warnv={t.tlsPackets > 0} title="SIP over TLS (port 5061) is encrypted; these packets cannot be decoded">
        <span class="v">{t.tlsPackets}</span><span class="k">SIP over TLS, not decodable</span>
      </div>
      {#if t.sipTcpGaps}<div class="warnv"><span class="v">{t.sipTcpGaps}</span><span class="k">TCP gaps in SIP</span></div>{/if}
    </div>
    <div class="muted small">{loaded.name} · {loaded.format} · {t.packets.toLocaleString()} packets</div>
    {#each loaded.warnings as w (w)}<div class="warn">{w}</div>{/each}
    {#if loaded.cancelled}<div class="warn">Reading was stopped; only the part read was analyzed.</div>{/if}

    {#if !loaded.calls.length}
      <p class="muted">No SIP found. SIP over TLS (5061) and SRTP keys cannot be read; for other traffic use the <button class="link" onclick={() => openTool("pcap-inspector")}>PCAP Inspector</button>.</p>
    {:else}
      <div class="row">
        <input class="mono grow" bind:value={search} placeholder="filter by number, Call-ID or status" spellcheck="false" />
        {#if otherCount}
          <label class="chk"><input type="checkbox" bind:checked={showOther} /> Show REGISTER, OPTIONS and other dialogs ({otherCount})</label>
        {/if}
      </div>
      <div class="table-wrap calls">
        <table class="pk">
          <thead>
            <tr><th>Start (UTC)</th><th>From</th><th>To</th><th>Status</th><th class="n">Duration</th><th class="n">Msgs</th><th class="n">Streams</th><th class="n" title={MOS_HELP}>Est. MOS</th><th>Flags</th></tr>
          </thead>
          <tbody>
            {#each calls as c (c.index)}
              <tr class:sel={current === c.index} onclick={() => pick(c.index)}>
                <td class="mono">{utc(c.startNs)}</td>
                <td class="mono">{c.from}</td>
                <td class="mono">{c.to}</td>
                <td><span class="st st-{c.status}" title={c.statusText}>{c.kind === "call" ? STATUS_LABEL[c.status] : c.kind}</span>{#if c.code && c.status !== "answered"}<span class="muted small"> {c.code}</span>{/if}</td>
                <td class="n">{dur(c.durationMs)}</td>
                <td class="n">{c.messages}</td>
                <td class="n">{c.streams}</td>
                <td class="n">{#if c.minMos !== null}<span class={mosClass(c.minMos)}>{c.minMos.toFixed(2)}</span>{/if}</td>
                <td>
                  {#if c.fails}<span class="cnt fail">{c.fails} fail</span>{/if}
                  {#if c.warns}<span class="cnt warnf">{c.warns} warn</span>{/if}
                  {#if c.retransmissions}<span class="muted small">{c.retransmissions} retrans</span>{/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <p class="muted small">{calls.length} shown{t.callsCapped ? " (Call-ID limit reached)" : ""}.</p>
    {/if}

    {#if detail}
      {@const d = detail}
      {@const s = d.summary}
      <section class="detail">
        <h2>{s.from || "?"} to {s.to || "?"} <span class="st st-{s.status}">{s.statusText}</span></h2>
        <div class="muted small mono">Call-ID {s.callId}</div>
        <div class="facts small">
          {#if d.caller}<span>Caller <span class="mono">{d.caller}</span></span>{/if}
          {#if d.callee}<span>Callee <span class="mono">{d.callee}</span></span>{/if}
          {#if d.ringMs !== null}<span>Ringing after {dur(d.ringMs)}</span>{/if}
          {#if d.answerMs !== null}<span>Answered after {dur(d.answerMs)}</span>{/if}
          {#if s.durationMs !== null}<span>Duration {dur(s.durationMs)}</span>{/if}
          {#if d.endedBy}<span>Ended by {d.endedBy}</span>{/if}
        </div>

        <div class="tabs" role="tablist">
          {#each [["ladder", "Ladder"], ["flags", `Flags (${d.flags.length})`], ["sdp", `SDP (${d.sdp.length})`], ["rtp", `RTP (${d.streams.length})`]] as [k, label] (k)}
            <button role="tab" aria-selected={tab === k} class:active={tab === k} onclick={() => (tab = k as Tab)}>{label}</button>
          {/each}
        </div>

        {#if tab === "ladder"}
          {#if d.droppedMessages}<div class="warn">{d.droppedMessages} more messages in this call were not kept (limit 1,000 per call).</div>{/if}
          <Ladder endpoints={d.endpoints} messages={d.messages} selected={msgSel} onselect={pickMsg} />
          <p class="muted small">Requests in the text colour, 1xx muted, 2xx green, 3xx accent, 4xx to 6xx red; dashed arrows are retransmissions. Click an arrow for the full message.</p>
          {#if msgSel !== null}
            {@const m = d.messages[msgSel]}
            <div class="muted small">
              Message {msgSel + 1}: {m.src} to {m.dst} over {m.transport}, packet {m.packet}, {utc(m.tsNs)} UTC
            </div>
            <pre class="mono sipmsg">{msgText ?? "Loading..."}</pre>
          {/if}
        {:else if tab === "flags"}
          {#if !d.flags.length}<p class="muted">No problems found.</p>{/if}
          <ul class="flags">
            {#each d.flags as f, i (i)}
              <li class={sev(f.severity)}><span class="sv">{f.severity === "fail" ? "Problem" : f.severity === "warn" ? "Warning" : "Info"}</span> {f.text}</li>
            {/each}
          </ul>
        {:else if tab === "sdp"}
          {#if !d.sdp.length}
            <p class="muted">No SDP offer in this call.</p>
          {:else}
            {#if d.sdp.length > 1}
              <div class="row">
                <select bind:value={pairSel} aria-label="Offer and answer">
                  {#each d.sdp as p, i (i)}<option value={i}>{p.label}</option>{/each}
                </select>
              </div>
            {/if}
            {@const p = d.sdp[Math.min(pairSel, d.sdp.length - 1)]}
            <table class="grid sdp">
              <thead>
                <tr><th></th><th>Offer from <span class="mono">{p.offerFrom}</span> (message {p.offerMsg + 1})</th><th>Answer {#if p.answerFrom}from <span class="mono">{p.answerFrom}</span> (message {(p.answerMsg ?? 0) + 1}){:else}not seen{/if}</th></tr>
              </thead>
              <tbody>
                {#each mediaPairs(p.offer.media, p.answer?.media) as [o, a], i (i)}
                  <tr>
                    <td class="muted">m-line {i + 1}</td>
                    <td>{@render mediaCell(o, a)}</td>
                    <td>{@render mediaCell(a, o)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
            {#if p.mismatches.length}
              <ul class="flags">
                {#each p.mismatches as m, i (i)}<li class={sev(m.severity)}>{m.text}</li>{/each}
              </ul>
            {:else if p.answer}
              <p class="muted small">Offer and answer agree.</p>
            {/if}
          {/if}
        {:else}
          {#if !d.streams.length}
            <p class="muted">No RTP tied to this call. The capture point may not see the media path, or the media goes to addresses the SDP does not name.</p>
          {:else}
            {@render streamTable(d.streams, true)}
            {#if audioMsg}<div class="okbox">{audioMsg}</div>{/if}
            <p class="muted small">
              Jitter per RFC 3550 at the codec clock rate. Lost can be negative when packets are duplicated upstream. Streams marked
              "port" matched the SDP port only (address rewritten, likely NAT). WAV export is for G.711; for other codecs use the
              <button class="link" onclick={() => openTool("pcap-inspector")}>PCAP Inspector</button> or Wireshark.
            </p>
          {/if}
        {/if}
      </section>
    {/if}

    {#if loaded.unmatched.length}
      <details class="other">
        <summary>{loaded.unmatched.length} RTP streams not tied to any call</summary>
        {@render streamTable(loaded.unmatched, false)}
      </details>
    {/if}
  {/if}
</div>

{#snippet streamTable(list: StreamOut[], withAudio: boolean)}
  <div class="table-wrap">
    <table class="grid">
      <thead>
        <tr>
          <th>From</th><th>To</th><th>SSRC</th><th>Codec</th><th class="n">Packets</th><th class="n">Lost</th><th class="n">Out of order</th><th class="n">Dup</th>
          <th class="n">Max jitter</th><th class="n">Mean jitter</th><th class="n">Max delta</th><th class="n" title={MOS_HELP}>Est. MOS</th><th>RTCP</th>
          {#if withAudio}<th></th>{/if}
        </tr>
      </thead>
      <tbody>
        {#each list as x (x.id)}
          <tr>
            <td class="mono">{x.src}{#if x.direction}<div class="muted small">{x.direction}{x.matchedBy === "port" ? ", by port" : ""}</div>{/if}</td>
            <td class="mono">{x.dst}</td>
            <td class="mono">{x.ssrc}</td>
            <td>{x.codec}<span class="muted small"> PT {x.pt}{x.otherPt.length ? `, +${x.otherPt.map(([p, n]) => `PT ${p} x${n}`).join(", ")}` : ""}</span></td>
            <td class="n">{x.packets.toLocaleString()} <span class="muted small">of {x.expected.toLocaleString()}</span></td>
            <td class="n" class:bad={x.lossPct >= 1}>{x.lost} <span class="small">({x.lossPct.toFixed(1)}%)</span></td>
            <td class="n">{x.outOfOrder}</td>
            <td class="n">{x.duplicates}</td>
            <td class="n" class:bad={x.maxJitterMs >= 30}>{x.maxJitterMs.toFixed(1)} ms</td>
            <td class="n">{x.meanJitterMs.toFixed(1)} ms</td>
            <td class="n">{x.maxDeltaMs.toFixed(0)} ms</td>
            <td class="n" title={`${MOS_HELP}\n\nR ${x.mos.r.toFixed(1)}, Ie ${x.mos.ie}, Bpl ${x.mos.bpl}, delay proxy ${x.mos.delayMs.toFixed(0)} ms${x.mos.assumed ? ", codec not in the table: G.711 values used" : ""}`}>
              <span class={mosClass(x.mos.mos)}>{x.mos.mos.toFixed(2)}</span>{#if x.mos.assumed}*{/if}
            </td>
            <td class="small">
              {#if x.rtcp}
                loss {x.rtcp.fractionLostPct.toFixed(1)}% (max {x.rtcp.maxFractionLostPct.toFixed(1)}%), cum. {x.rtcp.cumulativeLost}, jitter {x.rtcp.jitterMs.toFixed(1)} ms
                <div class="muted">{x.rtcp.reports} reports from {x.rtcp.reporter}</div>
              {/if}
            </td>
            {#if withAudio}
              <td>{#if x.g711}<button class="mini" onclick={() => saveAudio(x)}>Save WAV...</button>{/if}</td>
            {/if}
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/snippet}

<style>
  .panel {
    padding: 1.5rem 2rem;
    max-width: 1300px;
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

  .row {
    display: flex;
    align-items: center;
    gap: 0.6rem;
    flex-wrap: wrap;
    margin-bottom: 0.6rem;
  }

  .spacer {
    flex: 1;
  }

  input,
  select {
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.35rem 0.5rem;
    color: var(--fg);
    font-size: 0.82rem;
  }

  input[type="checkbox"] {
    padding: 0;
  }

  input:focus,
  select:focus {
    outline: none;
    border-color: var(--accent);
  }

  .grow {
    flex: 1 1 16rem;
  }

  .mono {
    font-family: var(--mono);
  }

  .primary {
    background: var(--accent);
    color: var(--accent-fg);
    border: 1px solid var(--accent);
    border-radius: 6px;
    padding: 0.45rem 1rem;
    font-weight: 600;
    cursor: pointer;
  }

  .primary:disabled {
    opacity: 0.5;
  }

  .second {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.45rem 0.9rem;
    color: var(--fg);
    cursor: pointer;
    font-size: 0.84rem;
  }

  .mini {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    color: var(--fg);
    font-size: 0.74rem;
    padding: 0.15rem 0.55rem;
    cursor: pointer;
    white-space: nowrap;
  }

  .link {
    background: none;
    border: none;
    color: var(--accent);
    font-size: inherit;
    cursor: pointer;
    padding: 0;
  }

  .chk {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
    font-size: 0.78rem;
  }

  .muted {
    color: var(--muted);
    font-size: 0.8rem;
  }

  .small {
    font-size: 0.74rem;
  }

  .bar {
    height: 5px;
    background: var(--hover);
    border-radius: 3px;
    overflow: hidden;
    margin-bottom: 0.6rem;
  }

  .fill {
    height: 100%;
    background: var(--accent);
  }

  .error {
    color: var(--error-fg);
    font-size: 0.84rem;
    margin: 0.5rem 0;
    white-space: pre-wrap;
  }

  .warn {
    border-left: 3px solid #b7791f;
    padding: 0.25rem 0.6rem;
    font-size: 0.78rem;
    margin: 0.35rem 0;
  }

  .okbox {
    border: 1px solid #16a34a;
    border-radius: 6px;
    padding: 0.5rem 0.7rem;
    font-size: 0.8rem;
    margin: 0.5rem 0;
    overflow-wrap: anywhere;
  }

  .cards {
    display: flex;
    flex-wrap: wrap;
    gap: 1.4rem;
    margin: 0.6rem 0 0.3rem;
  }

  .cards > div {
    display: flex;
    flex-direction: column;
  }

  .v {
    font-size: 1.2rem;
    font-weight: 700;
  }

  .k {
    font-size: 0.7rem;
    color: var(--muted);
  }

  .warnv .v {
    color: #b7791f;
  }

  .table-wrap {
    max-height: 26rem;
    overflow: auto;
    border: 1px solid var(--border);
    border-radius: 6px;
    margin-top: 0.4rem;
  }

  .calls {
    max-height: 20rem;
  }

  table {
    border-collapse: collapse;
    width: 100%;
    font-size: 0.78rem;
  }

  th,
  td {
    text-align: left;
    padding: 0.25rem 0.6rem 0.25rem 0.4rem;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    vertical-align: top;
  }

  th {
    position: sticky;
    top: 0;
    background: var(--bg);
    color: var(--muted);
    font-weight: 500;
  }

  .pk tr {
    cursor: pointer;
  }

  .pk tr:hover td {
    background: var(--hover);
  }

  .pk tr.sel td {
    background: var(--active-bg);
  }

  .n {
    text-align: right;
  }

  td.bad {
    color: var(--error-fg);
  }

  .st {
    font-size: 0.74rem;
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 0 0.35rem;
    font-weight: 500;
  }

  .st-answered,
  .st-ok {
    color: var(--diff-add-fg);
    border-color: var(--diff-add-fg);
  }

  .st-failed {
    color: var(--error-fg);
    border-color: var(--error-fg);
  }

  .st-busy,
  .st-cancelled,
  .st-no-answer,
  .st-ringing {
    color: #b7791f;
    border-color: #b7791f;
  }

  .cnt {
    font-size: 0.72rem;
    margin-right: 0.4rem;
  }

  .fail,
  .poor {
    color: var(--error-fg);
  }

  .warnf,
  .fair {
    color: #b7791f;
  }

  .good {
    color: var(--diff-add-fg);
  }

  .detail {
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.8rem 1rem;
    margin: 1rem 0;
  }

  .detail h2 {
    font-size: 1rem;
    margin: 0 0 0.2rem;
    display: flex;
    gap: 0.6rem;
    align-items: center;
    flex-wrap: wrap;
  }

  .facts {
    display: flex;
    flex-wrap: wrap;
    gap: 0.3rem 1.2rem;
    margin: 0.4rem 0;
  }

  .tabs {
    display: flex;
    gap: 0.25rem;
    border-bottom: 1px solid var(--border);
    margin: 0.7rem 0 0.7rem;
  }

  .tabs button {
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--muted);
    padding: 0.4rem 0.8rem;
    font-size: 0.85rem;
    cursor: pointer;
  }

  .tabs button.active {
    color: var(--fg);
    border-bottom-color: var(--accent);
  }

  .sipmsg {
    margin: 0.3rem 0 0;
    font-size: 0.76rem;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 0.6rem;
    max-height: 26rem;
    overflow: auto;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .flags {
    list-style: none;
    padding: 0;
    margin: 0.4rem 0;
    font-size: 0.82rem;
  }

  .flags li {
    border-left: 3px solid var(--border);
    padding: 0.25rem 0.6rem;
    margin: 0.3rem 0;
  }

  .flags li.fail {
    border-left-color: var(--error-fg);
    color: var(--fg);
  }

  .flags li.warnf {
    border-left-color: #b7791f;
    color: var(--fg);
  }

  .flags li.infof {
    border-left-color: var(--accent);
  }

  .sv {
    font-weight: 600;
    margin-right: 0.3rem;
  }

  .sdp td {
    white-space: normal;
    width: 45%;
  }

  .sdp td:first-child {
    width: 5rem;
    white-space: nowrap;
  }

  .codec {
    display: inline-block;
    font-family: var(--mono);
    font-size: 0.74rem;
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 0 0.3rem;
    margin: 0.15rem 0.25rem 0.15rem 0;
  }

  .codec.miss,
  .diff {
    color: #b7791f;
    border-color: #b7791f;
  }

  .other {
    margin-top: 1rem;
    font-size: 0.82rem;
  }

  .other summary {
    cursor: pointer;
    color: var(--muted);
  }
</style>
