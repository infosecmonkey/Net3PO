<script lang="ts">
  // Certificate Expiry Watch: check a list of TLS endpoints (STARTTLS by
  // scheme or port), grade each certificate against warn and fail days, keep
  // named watch lists, and re-check on a timer while the app is open.
  import { onDestroy } from "svelte";
  import { Channel, invoke } from "@tauri-apps/api/core";
  import { ask, save } from "@tauri-apps/plugin-dialog";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { generatedNow } from "$lib/report/export";
  import type { Report } from "$lib/report/types";
  import { loadCollection, saveCollection } from "$lib/store";
  import { receive, sendTo } from "$lib/sendto/sendto.svelte";
  import "../Wireless/wireless.css";

  type Status = "fail" | "warn" | "pass";
  type StartTls = "none" | "smtp" | "imap" | "pop3" | "ftp";
  interface Target { input: string; host: string; port: number; starttls: StartTls; label: string }
  interface Outcome {
    target: Target; status: Status; summary: string; error: string | null; address: string; subject: string; issuer: string;
    notAfterMs: number | null; daysLeft: number | null; chainExpiry: [string, number] | null; trusted: boolean | null; nameMatch: boolean | null;
    protocol: string; notes: string[]; checkedMs: number;
  }
  interface BadLine { line: number; text: string; error: string }
  type WatchEvent =
    | { kind: "started"; total: number; bad: BadLine[] }
    | { kind: "result"; index: number; outcome: Outcome }
    | { kind: "done"; cancelled: boolean };
  interface Saved { name: string; text: string; warnDays: number; failDays: number }

  const KEY = "net3po.certwatch.settings";
  const ORDER: Record<Status, number> = { fail: 0, warn: 1, pass: 2 };

  function loadSettings() {
    try {
      return { text: "", warnDays: 30, failDays: 7, everyH: 0, current: "", ...JSON.parse(localStorage.getItem(KEY) ?? "{}") };
    } catch {
      return { text: "", warnDays: 30, failDays: 7, everyH: 0, current: "" };
    }
  }
  const s0 = loadSettings();

  let text = $state<string>(s0.text);
  let warnDays = $state<number>(s0.warnDays);
  let failDays = $state<number>(s0.failDays);
  let everyH = $state<number>(s0.everyH);
  let current = $state<string>(s0.current);
  let listName = $state<string>(s0.current);
  let lists = $state<Saved[]>([]);
  let running = $state(false);
  let total = $state(0);
  let results = $state<(Outcome | null)[]>([]);
  let bad = $state<BadLine[]>([]);
  let error = $state("");
  let note = $state("");
  let lastRun = $state<number | null>(null);
  let open = $state<number | null>(null);
  let filter = $state<"all" | "problems">("all");
  let timer: ReturnType<typeof setInterval> | undefined;

  loadCollection<Saved>("cert_watch_lists")
    .then((l) => (lists = l.items.filter((x) => typeof x?.name === "string" && typeof x?.text === "string")))
    .catch(() => {});

  receive("cert-watch", (v) => {
    const t = v.value.trim();
    text = text.trim() ? `${text.trim()}\n${t}` : t;
  });

  $effect(() => {
    localStorage.setItem(KEY, JSON.stringify({ text, warnDays, failDays, everyH, current }));
  });

  $effect(() => {
    clearInterval(timer);
    timer = undefined;
    if (everyH > 0) timer = setInterval(() => void run(), everyH * 3600 * 1000);
  });
  onDestroy(() => clearInterval(timer));

  const done = $derived(results.filter((r) => r !== null) as Outcome[]);
  const sorted = $derived(
    [...done]
      .map((o) => ({ o, i: results.indexOf(o) }))
      .filter(({ o }) => filter === "all" || o.status !== "pass")
      .sort((a, b) => ORDER[a.o.status] - ORDER[b.o.status] || (a.o.daysLeft ?? -1e9) - (b.o.daysLeft ?? -1e9)),
  );
  const counts = $derived({
    fail: done.filter((o) => o.status === "fail").length,
    warn: done.filter((o) => o.status === "warn").length,
    pass: done.filter((o) => o.status === "pass").length,
  });

  async function run() {
    if (running) return;
    running = true;
    error = "";
    results = [];
    bad = [];
    total = 0;
    open = null;
    const ch = new Channel<WatchEvent>();
    ch.onmessage = (e) => {
      if (e.kind === "started") {
        total = e.total;
        bad = e.bad;
        results = Array(e.total).fill(null);
      } else if (e.kind === "result") {
        const r = [...results];
        r[e.index] = e.outcome;
        results = r;
      }
    };
    try {
      await invoke("cert_watch_run", { text, thresholds: { warnDays: Number(warnDays), failDays: Number(failDays) }, onEvent: ch });
      lastRun = Date.now();
    } catch (e) {
      error = String(e);
    } finally {
      running = false;
    }
  }

  function stop() {
    invoke("cert_watch_cancel").catch(() => {});
  }

  function pick(name: string) {
    current = name;
    listName = name;
    const l = lists.find((x) => x.name === name);
    if (l) {
      text = l.text;
      warnDays = l.warnDays;
      failDays = l.failDays;
      results = [];
      bad = [];
    }
  }

  async function saveList() {
    const name = listName.trim();
    if (!name) return;
    if (name !== current && lists.some((x) => x.name === name) && !(await ask(`Replace the watch list "${name}"?`, { title: "Save watch list", kind: "warning" }))) return;
    const item: Saved = { name, text, warnDays: Number(warnDays), failDays: Number(failDays) };
    const next = lists.filter((x) => x.name !== name);
    next.push(item);
    next.sort((a, b) => a.name.localeCompare(b.name));
    lists = next;
    current = name;
    await saveCollection("cert_watch_lists", lists);
    note = `Saved "${name}"`;
    setTimeout(() => (note = ""), 2000);
  }

  async function deleteList() {
    if (!current) return;
    if (!(await ask(`Delete the watch list "${current}"?`, { title: "Delete watch list", kind: "warning" }))) return;
    lists = lists.filter((x) => x.name !== current);
    current = "";
    listName = "";
    await saveCollection("cert_watch_lists", lists);
  }

  async function saveCsv() {
    const csv = await invoke<string>("cert_watch_csv", { outcomes: done });
    const path = await save({ defaultPath: `${current || "cert-watch"}.csv`.replace(/[^\w.-]+/g, "-"), filters: [{ name: "CSV", extensions: ["csv"] }] });
    if (!path) return;
    try {
      await invoke("cert_watch_save_text", { path, contents: csv });
      note = `Saved ${path}`;
    } catch (e) {
      note = String(e);
    }
  }

  function endpoint(t: Target) {
    const host = t.host.includes(":") ? `[${t.host}]` : t.host;
    return `${host}:${t.port}`;
  }
  function date(ms: number | null) {
    return ms == null ? "" : new Date(ms).toISOString().slice(0, 10);
  }

  function report(): Report | null {
    if (!done.length) return null;
    return {
      title: "Certificate expiry",
      subtitle: `${current ? `${current}: ` : ""}${counts.fail} fail, ${counts.warn} warn, ${counts.pass} pass`,
      generated: generatedNow(),
      tool: "Certificate Expiry Watch",
      sections: [
        {
          title: "Problems",
          blocks: [
            counts.fail + counts.warn
              ? { type: "findings", items: sorted.filter(({ o }) => o.status !== "pass").map(({ o }) => ({ severity: o.status, category: endpoint(o.target), title: o.summary, detail: o.error ?? undefined })) }
              : { type: "paragraph", text: `Every certificate has more than ${warnDays} days left, a trusted chain and a matching name.` },
          ],
        },
        {
          title: "Endpoints",
          blocks: [
            {
              type: "table",
              headers: ["Status", "Endpoint", "Label", "Days left", "Expires", "Subject", "Issuer", "Summary"],
              rows: sorted.map(({ o }) => [o.status.toUpperCase(), endpoint(o.target) + (o.target.starttls !== "none" ? ` (STARTTLS ${o.target.starttls})` : ""), o.target.label, o.daysLeft?.toString() ?? "", date(o.notAfterMs), o.subject, o.issuer, o.error ?? o.summary]),
            },
          ],
        },
      ],
    };
  }
</script>

<div class="wl cw">
  <h1>Certificate Expiry Watch</h1>
  <p class="wl-sub">Check a list of TLS endpoints and see which certificates expire soon, have an untrusted chain or a name that does not match.</p>

  <div class="wl-row">
    <label class="wl-field">
      <span>Watch list</span>
      <select value={current} onchange={(e) => pick((e.target as HTMLSelectElement).value)}>
        <option value="">(unsaved)</option>
        {#each lists as l (l.name)}<option value={l.name}>{l.name}</option>{/each}
      </select>
    </label>
    <label class="wl-field"><span>Name</span><input bind:value={listName} placeholder="public web" /></label>
    <button class="btn" onclick={saveList} disabled={!text.trim() || !listName.trim()}>Save list</button>
    {#if current}<button class="btn" onclick={deleteList}>Delete</button>{/if}
    {#if note}<span class="small muted">{note}</span>{/if}
    <div class="grow"></div>
    <ExportMenu build={report} name={current || "cert-watch"} />
  </div>

  <label class="wl-field">
    <span>Endpoints, one per line: host, host:port, https://host, smtp://host (STARTTLS), ldaps://host. Text after " #" is a label.</span>
    <textarea class="list" bind:value={text} placeholder={"www.example.com\nvpn.example.com:10443  # SSL VPN\nsmtp://mail.example.com:587"} spellcheck="false"></textarea>
  </label>

  <div class="wl-row">
    <label class="wl-field"><span>Warn under (days)</span><input class="wl-num" type="number" min="0" max="3650" bind:value={warnDays} /></label>
    <label class="wl-field"><span>Fail under (days)</span><input class="wl-num" type="number" min="0" max="3650" bind:value={failDays} /></label>
    <label class="wl-field">
      <span>Re-check while open</span>
      <select bind:value={everyH}>
        <option value={0}>Off</option>
        {#each [1, 6, 12, 24] as h (h)}<option value={h}>Every {h} h</option>{/each}
      </select>
    </label>
    {#if running}
      <button class="btn" onclick={stop}>Stop</button>
      <span class="small muted">{done.length} of {total}</span>
    {:else}
      <button class="btn go" onclick={run} disabled={!text.trim()}>Check now</button>
      {#if lastRun}<span class="small muted">Last checked {new Date(lastRun).toLocaleTimeString()}</span>{/if}
    {/if}
  </div>

  {#if error}<div class="wl-error">{error}</div>{/if}
  {#if bad.length}
    <ul class="wl-notes">{#each bad as b (b.line)}<li class="warn">Line {b.line}, "{b.text}": {b.error}</li>{/each}</ul>
  {/if}

  {#if total}
    <div class="wl-tiles">
      <div class="wl-tile"><div class="k">Fail</div><div class="v" class:bad={counts.fail > 0}>{counts.fail}</div><div class="u">under {failDays} days, untrusted, wrong name or no answer</div></div>
      <div class="wl-tile"><div class="k">Warn</div><div class="v" class:warn={counts.warn > 0}>{counts.warn}</div><div class="u">under {warnDays} days</div></div>
      <div class="wl-tile"><div class="k">Pass</div><div class="v ok">{counts.pass}</div></div>
    </div>
    <div class="wl-row">
      <div class="wl-seg">
        <button class:on={filter === "all"} onclick={() => (filter = "all")}>All</button>
        <button class:on={filter === "problems"} onclick={() => (filter = "problems")}>Problems</button>
      </div>
      <button class="btn" onclick={saveCsv} disabled={!done.length}>Save CSV...</button>
    </div>
    <table>
      <thead><tr><th></th><th>Endpoint</th><th class="r">Days</th><th>Expires</th><th>Subject</th><th>Issuer</th><th>Result</th></tr></thead>
      <tbody>
        {#each sorted as { o, i } (i)}
          <tr class="row" onclick={() => (open = open === i ? null : i)}>
            <td><span class={`pill ${o.status}`}>{o.status.toUpperCase()}</span></td>
            <td class="mono">{endpoint(o.target)}{#if o.target.starttls !== "none"} <span class="wl-badge">STARTTLS {o.target.starttls}</span>{/if}{#if o.target.label}<div class="muted small">{o.target.label}</div>{/if}</td>
            <td class="r mono" class:bad={o.status === "fail" && o.daysLeft != null && o.daysLeft < failDays} class:warn={o.status === "warn"}>{o.daysLeft ?? ""}</td>
            <td class="mono">{date(o.notAfterMs)}</td>
            <td>{o.subject}</td>
            <td class="small">{o.issuer}</td>
            <td class="small">{o.error ?? o.summary}</td>
          </tr>
          {#if open === i}
            <tr class="detail">
              <td></td>
              <td colspan="6" class="small">
                {#if o.address}<div>Connected to <span class="mono">{o.address}</span>{o.protocol ? `, ${o.protocol}` : ""}. Chain {o.trusted ? "trusted" : "not trusted"}; name {o.nameMatch ? "matches" : "does not match"}.</div>{/if}
                {#each o.notes as n (n)}<div class="muted">{n}</div>{/each}
                <button class="wl-link" onclick={() => sendTo("tls-inspector", { kind: "domain", value: o.target.host })}>Open in TLS Inspector</button>
              </td>
            </tr>
          {/if}
        {/each}
        {#each results as r, i (i)}
          {#if r === null && running}<tr class="dim"><td></td><td class="muted small" colspan="6">checking...</td></tr>{/if}
        {/each}
      </tbody>
    </table>
  {/if}
</div>

<style>
  .cw .grow { flex: 1 1 auto; }
  .cw textarea.list { min-height: 8rem; margin-bottom: 0.8rem; }
  .cw tr.row { cursor: pointer; }
  .cw tr.detail td { border-bottom: 1px solid var(--border); padding-top: 0; }
  .pill { display: inline-block; min-width: 3.2rem; text-align: center; border-radius: 3px; padding: 0 0.35rem; font-size: 0.7rem; font-weight: 600; border: 1px solid var(--border); color: var(--muted); }
  .pill.pass { color: var(--wl-ok); border-color: var(--wl-ok); }
  .pill.warn { color: var(--wl-dfs); border-color: var(--wl-dfs); }
  .pill.fail { color: #fff; background: var(--wl-bad); border-color: var(--wl-bad); }
</style>
