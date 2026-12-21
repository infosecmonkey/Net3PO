<script lang="ts">
  // IPsec Debug Analyzer. Paste `diagnose debug application ike -1` output
  // from one FortiGate, or from both ends of the tunnel, and get the failure
  // with the lines it rests on. Offline.
  import { invoke } from "@tauri-apps/api/core";
  import { open } from "@tauri-apps/plugin-dialog";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { receive, sendTo } from "$lib/sendto/sendto.svelte";
  import { buildReport, collectCommands, OUTCOME_LABEL, stripKeys, tunnelFacts, type Analysis, type DiffRow, type Finding, type SideResult } from "./model";
  import "../Wireless/wireless.css";

  const KEY = "net3po.ipsecdebug.settings";
  const s0 = (() => {
    try {
      return { both: false, labelA: "Head end", labelB: "Remote site", peer: "", ...JSON.parse(localStorage.getItem(KEY) ?? "{}") };
    } catch {
      return { both: false, labelA: "Head end", labelB: "Remote site", peer: "" };
    }
  })();

  let textA = $state("");
  let textB = $state("");
  let both = $state<boolean>(s0.both);
  let labelA = $state<string>(s0.labelA);
  let labelB = $state<string>(s0.labelB);
  let peer = $state<string>(s0.peer);
  let showCollect = $state(false);
  let result = $state<Analysis | null>(null);
  let error = $state("");
  let busy = $state(false);
  let copied = $state("");
  let openTunnel = $state<string | null>(null);
  let notableOnly = $state(true);
  let highlight = $state<string | null>(null);

  $effect(() => {
    localStorage.setItem(KEY, JSON.stringify({ both, labelA, labelB, peer }));
  });

  receive("ipsec-debug", (v) => {
    textA = v.value;
  });

  async function analyze() {
    error = "";
    busy = true;
    try {
      result = await invoke<Analysis>("ipsec_debug_analyze", { a: textA, b: both && textB.trim() ? textB : null });
      const first = [...result.a.tunnels.map((t) => `a:${t.name}`)];
      openTunnel = result.a.tunnels.length === 1 && !result.b ? first[0] : null;
    } catch (e) {
      error = String(e);
    } finally {
      busy = false;
    }
  }

  async function openFile(side: "a" | "b") {
    const p = await open({ multiple: false, filters: [{ name: "Text", extensions: ["txt", "log"] }, { name: "All files", extensions: ["*"] }] });
    if (typeof p !== "string") return;
    try {
      const t = await invoke<string>("ipsec_debug_read_file", { path: p });
      if (side === "a") textA = t;
      else textB = t;
    } catch (e) {
      error = String(e);
    }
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

  const sideLabel = (s: "a" | "b" | null) => (s === "a" ? labelA : s === "b" ? labelB : "Both sides");
  const sideOf = (s: "a" | "b") => (s === "a" ? result?.a : result?.b) ?? null;

  const findings = $derived<Finding[]>(result ? [...result.cross, ...result.a.findings, ...(result.b?.findings ?? [])].sort((x, y) => rank(x) - rank(y)) : []);
  function rank(f: Finding) {
    return { error: 0, warning: 1, info: 2 }[f.severity];
  }
  const diffRows = $derived<{ rows: DiffRow[]; left: string; right: string }[]>(
    result
      ? [
          ...(result.diff.length ? [{ rows: result.diff, left: labelA, right: labelB }] : []),
          ...(result.a.diff.length ? [{ rows: result.a.diff, left: `${labelA} (configured)`, right: "Peer offered" }] : []),
          ...(result.b?.diff.length ? [{ rows: result.b.diff, left: `${labelB} (configured)`, right: "Peer offered" }] : []),
        ]
      : [],
  );

  function jump(f: Finding, line: number) {
    if (!f.side || !f.tunnel) return;
    openTunnel = `${f.side}:${f.tunnel}`;
    notableOnly = false;
    highlight = `${f.side}:${line}`;
    setTimeout(() => document.getElementById(`ln-${f.side}-${line}`)?.scrollIntoView({ block: "center", behavior: "smooth" }), 40);
  }

  /** Empty both debugs and the results; names, peer and the two-sides setting stay. */
  function clearAll() {
    textA = "";
    textB = "";
    result = null;
    error = "";
    openTunnel = null;
    highlight = null;
    notableOnly = true;
  }

  function redact() {
    const t = both && textB.trim() ? `${textA}\n\n# ---- ${labelB} ----\n\n${textB}` : textA;
    sendTo("obfuscator", { kind: "text", value: stripKeys(t) });
  }
</script>

<div class="wl ipd">
  <h1>IPsec Debug Analyzer</h1>
  <p class="wl-sub">
    Paste FortiGate <span class="mono">diagnose debug application ike -1</span> output. Add the other end's debug if you manage both
    FortiGates: packets lost in one direction and the side that rejected the exchange show up. Offline.
  </p>

  <div class="wl-row">
    <label class="chk"><input type="checkbox" bind:checked={both} /> I have the debug from both ends</label>
    <button class="btn" onclick={() => (showCollect = !showCollect)}>{showCollect ? "Hide" : "How to collect"}</button>
  </div>

  {#if showCollect}
    <div class="collect">
      <label class="wl-field"><span>Peer address</span><input class="mono" bind:value={peer} placeholder="203.0.113.20" spellcheck="false" /></label>
      <div class="cmd">
        <code>{collectCommands(peer)}</code>
        <button class="btn" onclick={() => copy(collectCommands(peer), "collect")}>{copied === "collect" ? "Copied" : "Copy"}</button>
      </div>
      <p class="small muted">
        Run on each FortiGate in its own SSH session, with the other side's address as the peer. On FortiOS 6.4 and earlier the filter
        is <span class="mono">diagnose vpn ike log-filter dst-addr4 &lt;ip&gt;</span>. Avoid the <span class="mono">name</span> filter on a
        dial-up hub: it hides the per-peer instance (<span class="mono">name_0</span>). Save the session output to a file, or copy it from
        the terminal.
      </p>
    </div>
  {/if}

  <div class="inputs" class:two={both}>
    <div class="side">
      {#if both}<input class="lbl" bind:value={labelA} aria-label="Side A name" />{/if}
      <textarea class="mono" bind:value={textA} spellcheck="false" placeholder={"ike 0:to-branch:3: initiator: main mode is sending 1st message...\n(paste the debug output)"}></textarea>
      <div class="wl-row"><button class="btn" onclick={() => openFile("a")}>Open file...</button></div>
    </div>
    {#if both}
      <div class="side">
        <input class="lbl" bind:value={labelB} aria-label="Side B name" />
        <textarea class="mono" bind:value={textB} spellcheck="false" placeholder="the other FortiGate's debug, captured during the same attempt"></textarea>
        <div class="wl-row"><button class="btn" onclick={() => openFile("b")}>Open file...</button></div>
      </div>
    {/if}
  </div>

  <div class="wl-row">
    <button class="btn go" onclick={analyze} disabled={busy || !textA.trim()}>{busy ? "Analyzing..." : "Analyze"}</button>
    <button class="btn" onclick={clearAll} disabled={busy || (!textA && !textB && !result && !error)}>Clear all</button>
    {#if result}
      <button class="btn" onclick={redact}>Redact for a ticket...</button>
      <span class="grow"></span>
      <ExportMenu build={() => (result ? buildReport(result, labelA, labelB) : null)} name="ipsec-debug" />
    {/if}
  </div>
  {#if error}<div class="wl-error">{error}</div>{/if}

  {#if result}
    <div class="headline" class:bad={findings.some((f) => f.severity === "error")}>{result.headline}</div>
    {#if result.b}
      <p class="small muted">
        {result.sharedExchanges} IKE exchange{result.sharedExchanges === 1 ? "" : "s"} found in both debugs{result.pairs.length ? `; tunnels paired: ${result.pairs.map(([x, y]) => (x === y ? x : `${x} = ${y}`)).join(", ")}` : ""}.
      </p>
    {/if}

    {#if findings.length}
      <h3>Findings</h3>
      {#each findings as f, i (i)}
        <div class="finding {f.severity}">
          <div class="fh">
            <span class="pill {f.severity}">{f.severity.toUpperCase()}</span>
            <strong>{f.title}</strong>
            <span class="muted small">{[result.b ? sideLabel(f.side) : "", f.tunnel].filter(Boolean).join(" · ")}{f.count > 1 ? ` · ${f.count}x` : ""}</span>
          </div>
          <div class="small">{f.detail}</div>
          <div class="small fix"><strong>Fix:</strong> {f.fix}</div>
          {#if f.cli}
            <div class="cmd">
              <code>{f.cli}</code>
              <button class="btn" onclick={() => copy(f.cli ?? "", `cli${i}`)}>{copied === `cli${i}` ? "Copied" : "Copy"}</button>
            </div>
            <div class="small muted">Starting point only: check it against your config before applying.</div>
          {/if}
          {#if f.lines.length && f.side && f.tunnel}
            <div class="small lines">Lines: {#each f.lines as ln (ln)}<button class="lnk" onclick={() => jump(f, ln)}>{ln}</button>{/each}</div>
          {/if}
        </div>
      {/each}
    {/if}

    {#each diffRows as d, i (i)}
      <h3>Proposals: {d.left} vs {d.right}</h3>
      <table>
        <thead><tr><th>Tunnel</th><th>Phase</th><th>Setting</th><th>{d.left}</th><th>{d.right}</th><th></th></tr></thead>
        <tbody>
          {#each d.rows as r, j (j)}
            <tr class:mism={!r.matches}>
              <td>{r.tunnel}</td><td>{r.phase}</td><td>{r.category}</td>
              <td class="mono small">{r.left.join(", ")}</td><td class="mono small">{r.right.join(", ")}</td>
              <td>{r.matches ? "" : "mismatch"}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/each}

    {#each ["a", "b"] as const as s (s)}
      {@const side = sideOf(s) as SideResult | null}
      {#if side}
        <h3>{result.b ? sideLabel(s) : "Tunnels"} <span class="muted small">{side.ikeLines} IKE lines{side.otherLines ? `, ${side.otherLines} other` : ""}{side.truncated ? ", stopped early" : ""}</span></h3>
        {#if !side.tunnels.length}<p class="small muted">{side.headline}</p>{/if}
        {#each side.tunnels as t (t.name)}
          {@const key = `${s}:${t.name}`}
          <div class="tunnel">
            <button class="th" onclick={() => (openTunnel = openTunnel === key ? null : key)}>
              <span class="pill {t.outcome}">{OUTCOME_LABEL[t.outcome]}</span>
              <strong class="mono">{t.name}</strong>
              <span class="muted small">{tunnelFacts(t)}</span>
            </button>
            {#if openTunnel === key}
              <div class="tb">
                {#if t.selectors.length}
                  <div class="small"><strong>Selectors:</strong>{#each t.selectors as e (e.line)}<div class="mono">{e.line}: {e.text}</div>{/each}</div>
                {/if}
                <label class="chk small"><input type="checkbox" bind:checked={notableOnly} /> Notable lines only</label>
                <div class="timeline mono">
                  {#each t.events.filter((e) => !notableOnly || e.kind) as e (e.line)}
                    <div id={`ln-${s}-${e.line}`} class="ev {e.kind}" class:hl={highlight === `${s}:${e.line}`}><span class="n">{e.line}</span>{e.text}</div>
                  {/each}
                  {#if t.eventsTruncated}<div class="muted">... more lines not shown</div>{/if}
                </div>
              </div>
            {/if}
          </div>
        {/each}
      {/if}
    {/each}
  {/if}
</div>

<style>
  .ipd .grow { flex: 1 1 auto; }
  .ipd .chk { display: inline-flex; gap: 0.4rem; align-items: center; }
  .ipd .inputs { display: grid; gap: 0.8rem; margin-bottom: 0.6rem; }
  .ipd .inputs.two { grid-template-columns: 1fr 1fr; }
  .ipd .side { display: flex; flex-direction: column; gap: 0.35rem; min-width: 0; }
  .ipd .side textarea { min-height: 11rem; width: 100%; font-size: 0.78rem; }
  .ipd .lbl { font-weight: 600; width: 14rem; }
  .ipd .collect { border: 1px solid var(--border); border-radius: 6px; padding: 0.6rem 0.8rem; margin-bottom: 0.8rem; }
  .ipd .cmd { display: flex; gap: 0.5rem; align-items: flex-start; margin: 0.4rem 0; }
  .ipd .cmd code { flex: 1; font-family: var(--mono); font-size: 0.75rem; background: var(--input-bg); border: 1px solid var(--border); border-radius: 4px; padding: 0.35rem 0.5rem; white-space: pre-wrap; }
  .ipd h3 { margin: 1.2rem 0 0.5rem; font-size: 0.95rem; }
  .ipd .headline { margin-top: 0.8rem; padding: 0.6rem 0.8rem; border-radius: 6px; border: 1px solid var(--wl-ok); font-weight: 600; }
  .ipd .headline.bad { border-color: var(--wl-bad); }
  .ipd .finding { border: 1px solid var(--border); border-left-width: 4px; border-radius: 6px; padding: 0.55rem 0.75rem; margin-bottom: 0.55rem; }
  .ipd .finding.error { border-left-color: var(--wl-bad); }
  .ipd .finding.warning { border-left-color: var(--wl-dfs); }
  .ipd .finding.info { border-left-color: var(--accent); }
  .ipd .fh { display: flex; gap: 0.5rem; align-items: baseline; flex-wrap: wrap; margin-bottom: 0.25rem; }
  .ipd .fix { margin-top: 0.25rem; }
  .ipd .lines { margin-top: 0.3rem; }
  .ipd .lnk { background: none; border: none; color: var(--accent); cursor: pointer; font-family: var(--mono); padding: 0 0.25rem; }
  .ipd .pill { display: inline-block; min-width: 3.4rem; text-align: center; border-radius: 3px; padding: 0 0.35rem; font-size: 0.68rem; font-weight: 600; border: 1px solid var(--border); color: var(--muted); }
  .ipd .pill.error, .ipd .pill.failed { color: #fff; background: var(--wl-bad); border-color: var(--wl-bad); }
  .ipd .pill.warning, .ipd .pill.phase1Only { color: var(--wl-dfs); border-color: var(--wl-dfs); }
  .ipd .pill.up { color: var(--wl-ok); border-color: var(--wl-ok); }
  .ipd .pill.info { color: var(--accent); border-color: var(--accent); }
  .ipd tr.mism td { color: var(--wl-bad); }
  .ipd .tunnel { border: 1px solid var(--border); border-radius: 6px; margin-bottom: 0.5rem; }
  .ipd .th { display: flex; gap: 0.6rem; align-items: baseline; width: 100%; background: none; border: none; color: inherit; text-align: left; padding: 0.5rem 0.7rem; cursor: pointer; flex-wrap: wrap; }
  .ipd .tb { padding: 0 0.7rem 0.6rem; }
  .ipd .timeline { max-height: 26rem; overflow: auto; font-size: 0.72rem; border: 1px solid var(--border); border-radius: 4px; margin-top: 0.4rem; }
  .ipd .ev { white-space: pre-wrap; word-break: break-all; padding: 0.05rem 0.4rem; }
  .ipd .ev .n { display: inline-block; min-width: 3.5rem; color: var(--muted); }
  .ipd .ev.packet { color: var(--accent); }
  .ipd .ev.error { color: var(--wl-bad); font-weight: 600; }
  .ipd .ev.warning { color: var(--wl-dfs); }
  .ipd .ev.up { color: var(--wl-ok); }
  .ipd .ev.hl { background: var(--input-bg); outline: 1px solid var(--accent); }
</style>
