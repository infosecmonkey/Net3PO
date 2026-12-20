<script lang="ts">
  // Cron and Timer Builder: build or paste a cron or systemd OnCalendar
  // schedule, read it in plain English with the next runs in any zone, explain
  // a whole crontab, and write crontab, systemd, Kubernetes and schtasks output.
  import { invoke } from "@tauri-apps/api/core";
  import { save } from "@tauri-apps/plugin-dialog";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { generatedNow } from "$lib/report/export";
  import type { Report, Section } from "$lib/report/types";
  import { receive } from "$lib/sendto/sendto.svelte";
  import "../Wireless/wireless.css";

  type Syntax = "auto" | "cron" | "systemd";
  interface Run { local: string; iso: string; unix: number; note: string | null }
  interface Analysis {
    syntax: string; error: string | null; description: string; cron: string | null; cronNote: string | null;
    onCalendar: string[]; reboot: boolean; zone: string | null; next: Run[]; warnings: string[]; fields: string[];
  }
  interface Line { number: number; kind: "job" | "env" | "error"; text: string; schedule: string; user: string; command: string; description: string; next: Run | null; warnings: string[] }
  interface Explained { lines: Line[]; jobs: number; notes: string[] }
  interface Outputs {
    error: string | null; crontab: string | null; crontabNote: string | null; service: string; timer: string; unitName: string; install: string;
    kubernetes: string | null; kubernetesNote: string | null; schtasks: string | null; schtasksNote: string | null;
  }

  const KEY = "net3po.cron.settings";
  const localZone = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  const zones: string[] = (() => {
    try {
      const list = (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.("timeZone") ?? [];
      return Array.from(new Set(["UTC", ...list]));
    } catch {
      return ["UTC"];
    }
  })();

  const PRESETS: { label: string; expr: string }[] = [
    { label: "Every 5 min", expr: "*/5 * * * *" },
    { label: "Hourly", expr: "0 * * * *" },
    { label: "Daily 02:00", expr: "0 2 * * *" },
    { label: "Weekdays 08:00", expr: "0 8 * * 1-5" },
    { label: "Sunday 03:00", expr: "0 3 * * 0" },
    { label: "1st of month", expr: "0 0 1 * *" },
    { label: "Last day of month", expr: "*-*~01 23:00:00" },
    { label: "Every 30 s", expr: "*:*:00/30" },
    { label: "At boot", expr: "@reboot" },
  ];
  const FIELDS = [
    { label: "Minute", hint: "0-59" },
    { label: "Hour", hint: "0-23" },
    { label: "Day of month", hint: "1-31" },
    { label: "Month", hint: "1-12 or JAN-DEC" },
    { label: "Day of week", hint: "0-7 or SUN-SAT" },
  ];
  type Tab = "crontab" | "systemd" | "kubernetes" | "schtasks";

  interface Settings { expr: string; syntax: Syntax; zone: string; name: string; command: string; user: string; persistent: boolean; delay: string; userTimer: boolean; image: string; system: boolean }
  function load(): Settings {
    const d: Settings = { expr: "", syntax: "auto", zone: "local", name: "", command: "", user: "", persistent: true, delay: "", userTimer: false, image: "", system: false };
    try {
      return { ...d, ...JSON.parse(localStorage.getItem(KEY) ?? "{}") };
    } catch {
      return d;
    }
  }
  const saved = load();

  let mode = $state<"schedule" | "explain">("schedule");
  let expr = $state(saved.expr);
  let syntax = $state<Syntax>(saved.syntax);
  let zone = $state(saved.zone);
  let count = $state(10);
  let name = $state(saved.name);
  let command = $state(saved.command);
  let user = $state(saved.user);
  let persistent = $state(saved.persistent);
  let delay = $state(saved.delay);
  let userTimer = $state(saved.userTimer);
  let image = $state(saved.image);
  let system = $state(saved.system);
  let crontab = $state("");
  let tab = $state<Tab>("crontab");

  let analysis = $state<Analysis | null>(null);
  let outputs = $state<Outputs | null>(null);
  let explained = $state<Explained | null>(null);
  let explainError = $state("");
  let note = $state("");
  let fields = $state<string[]>(["", "", "", "", ""]);

  receive("cron-builder", (v) => {
    const t = v.value.trim();
    if (t.includes("\n")) {
      mode = "explain";
      crontab = t;
    } else {
      mode = "schedule";
      expr = t;
    }
  });

  $effect(() => {
    const s: Settings = { expr, syntax, zone, name, command, user, persistent, delay, userTimer, image, system };
    localStorage.setItem(KEY, JSON.stringify(s));
  });

  const zoneArg = $derived(zone === "local" ? "" : zone);

  $effect(() => {
    const e = expr;
    const args = { expr: e, syntax, zone: zoneArg, count };
    if (!e.trim()) {
      analysis = null;
      return;
    }
    invoke<Analysis>("cron_analyze", args).then((a) => {
      if (e !== expr) return;
      analysis = a;
      fields = a.fields.length === 5 ? [...a.fields] : ["", "", "", "", ""];
    });
  });

  $effect(() => {
    const req = { expr, syntax, name, command, user, description: "", zone: zoneArg, persistent, randomizedDelay: delay, userTimer, image };
    if (!expr.trim()) {
      outputs = null;
      return;
    }
    invoke<Outputs>("cron_render", { req }).then((o) => (outputs = o));
  });

  $effect(() => {
    const t = crontab;
    if (mode !== "explain" || !t.trim()) {
      explained = null;
      explainError = "";
      return;
    }
    invoke<Explained>("cron_explain", { text: t, system, zone: zoneArg })
      .then((x) => {
        explained = x;
        explainError = "";
      })
      .catch((e) => (explainError = String(e)));
  });

  function setField(i: number, v: string) {
    const f = [...fields];
    f[i] = v.trim() || "*";
    fields = f;
    expr = f.join(" ");
    syntax = "cron";
  }

  function usePreset(p: string) {
    expr = p;
    syntax = "auto";
  }

  async function copy(text: string) {
    await navigator.clipboard.writeText(text);
    note = "Copied";
    setTimeout(() => (note = ""), 1500);
  }

  async function saveFile(contents: string, file: string, ext: string, label: string) {
    const path = await save({ defaultPath: file, filters: [{ name: label, extensions: [ext] }] });
    if (!path) return;
    try {
      await invoke("cron_save_text", { path, contents });
      note = `Saved ${path}`;
    } catch (e) {
      note = String(e);
    }
  }

  function edit(i: number, e: Event) {
    setField(i, (e.target as HTMLInputElement).value);
  }

  function report(): Report | null {
    if (mode === "explain" && explained) {
      const rows = explained.lines.map((l) => [String(l.number), l.kind === "env" ? `${l.schedule}=` : l.schedule, l.user, l.command, l.description, l.next?.local ?? "", l.warnings.join(" ")]);
      return {
        title: "Crontab explained",
        generated: generatedNow(),
        tool: "Cron and Timer Builder",
        sections: [
          { title: "Lines", blocks: [{ type: "table", headers: ["Line", "Schedule", "User", "Command", "Meaning", "Next run", "Warnings"], rows }] },
          ...(explained.notes.length ? [{ title: "Notes", blocks: [{ type: "paragraph" as const, text: explained.notes.join("\n") }] }] : []),
        ],
      };
    }
    if (!analysis || analysis.error) return null;
    const sections: Section[] = [
      {
        title: "Schedule",
        blocks: [
          {
            type: "keyValues",
            items: [
              { key: "Expression", value: expr },
              { key: "Read as", value: analysis.syntax },
              { key: "Meaning", value: analysis.description },
              { key: "cron", value: analysis.cron ?? analysis.cronNote ?? "-" },
              { key: "OnCalendar", value: analysis.onCalendar.join("\n") || "-" },
              { key: "Zone", value: analysis.zone ?? (zone === "local" ? `${localZone} (local)` : zone) },
            ],
          },
          ...(analysis.warnings.length ? [{ type: "paragraph" as const, text: analysis.warnings.join("\n") }] : []),
          { type: "table", headers: ["Next run", "ISO 8601", "Note"], rows: analysis.next.map((r) => [r.local, r.iso, r.note ?? ""]) },
        ],
      },
    ];
    if (outputs) {
      const code = (title: string, text: string | null) => (text ? [{ title, blocks: [{ type: "code" as const, text }] }] : []);
      sections.push(...code("crontab", outputs.crontab), ...code(`${outputs.unitName}.timer`, outputs.timer), ...code(`${outputs.unitName}.service`, outputs.service), ...code("Kubernetes CronJob", outputs.kubernetes), ...code("schtasks", outputs.schtasks));
    }
    return { title: "Schedule", subtitle: expr, generated: generatedNow(), tool: "Cron and Timer Builder", sections };
  }
</script>

<div class="wl cb">
  <h1>Cron and Timer Builder</h1>
  <p class="wl-sub">Build or paste a cron or systemd OnCalendar schedule, read it in plain English with the next runs, explain a crontab, and write crontab, systemd, Kubernetes or schtasks output.</p>

  <div class="wl-row">
    <div class="wl-seg">
      <button class:on={mode === "schedule"} onclick={() => (mode = "schedule")}>Schedule</button>
      <button class:on={mode === "explain"} onclick={() => (mode = "explain")}>Explain crontab</button>
    </div>
    <label class="wl-field">
      <span>Time zone for next runs</span>
      <select bind:value={zone}>
        <option value="local">Local ({localZone})</option>
        {#each zones as z (z)}<option value={z}>{z}</option>{/each}
      </select>
    </label>
    <div class="grow"></div>
    <ExportMenu build={report} name={mode === "explain" ? "crontab-explained" : "schedule"} />
  </div>

  {#if mode === "schedule"}
    <div class="wl-row">
      <label class="wl-field grow">
        <span>Expression: cron (<span class="mono">30 2 * * 1-5</span>, <span class="mono">@daily</span>) or systemd (<span class="mono">Mon..Fri 02:30</span>, <span class="mono">weekly</span>)</span>
        <input class="mono big" bind:value={expr} placeholder="*/15 9-17 * * 1-5" spellcheck="false" />
      </label>
      <div class="wl-seg">
        {#each [["auto", "Auto"], ["cron", "Cron"], ["systemd", "systemd"]] as [v, l] (v)}
          <button class:on={syntax === v} onclick={() => (syntax = v as Syntax)}>{l}</button>
        {/each}
      </div>
    </div>
    <div class="presets">
      {#each PRESETS as p (p.label)}<button class="wl-badge pb" onclick={() => usePreset(p.expr)}>{p.label}</button>{/each}
    </div>

    <div class="fields">
      {#each FIELDS as f, i (f.label)}
        <label class="wl-field">
          <span>{f.label}</span>
          <input class="mono" value={fields[i]} onchange={(e) => edit(i, e)} placeholder="*" spellcheck="false" />
          <span class="small muted">{f.hint}</span>
        </label>
      {/each}
    </div>

    {#if analysis?.error}
      <div class="wl-error">{analysis.error}</div>
    {:else if analysis}
      <div class="wl-box">
        <div class="desc">{analysis.description}</div>
        <div class="equiv small">
          <span class="muted">Read as {analysis.syntax}.</span>
          {#if analysis.cron}<span>cron <code>{analysis.cron}</code> <button class="wl-link" onclick={() => copy(analysis!.cron!)}>Copy</button></span>{/if}
          {#each analysis.onCalendar as c (c)}<span>OnCalendar=<code>{c}</code> <button class="wl-link" onclick={() => copy(c)}>Copy</button></span>{/each}
        </div>
        {#if analysis.cronNote}<div class="small muted">No cron form: {analysis.cronNote}</div>{/if}
        {#if analysis.zone}<div class="small muted">The expression names its own zone ({analysis.zone}); next runs use it.</div>{/if}
        {#if analysis.warnings.length}
          <ul class="wl-notes">{#each analysis.warnings as w (w)}<li class="warn">{w}</li>{/each}</ul>
        {/if}
      </div>

      {#if analysis.next.length}
        <h2>Next runs <select class="cnt" bind:value={count}>{#each [5, 10, 25, 50] as n (n)}<option value={n}>{n}</option>{/each}</select></h2>
        <table>
          <thead><tr><th>Local time</th><th>ISO 8601</th><th></th></tr></thead>
          <tbody>
            {#each analysis.next as r (r.unix)}
              <tr><td class="mono">{r.local}</td><td class="mono muted">{r.iso}</td><td class="warn small">{r.note ?? ""}</td></tr>
            {/each}
          </tbody>
        </table>
      {/if}

      <h2>Job</h2>
      <div class="wl-row">
        <label class="wl-field"><span>Name</span><input bind:value={name} placeholder="nightly-backup" /></label>
        <label class="wl-field grow"><span>Command</span><input class="mono" bind:value={command} placeholder="/usr/local/bin/backup.sh" spellcheck="false" /></label>
        <label class="wl-field"><span>Run as user</span><input bind:value={user} placeholder="(owner)" /></label>
      </div>

      {#if outputs}
        <div class="wl-row">
          <div class="wl-seg">
            {#each [["crontab", "crontab"], ["systemd", "systemd timer"], ["kubernetes", "Kubernetes"], ["schtasks", "Windows schtasks"]] as [v, l] (v)}
              <button class:on={tab === v} onclick={() => (tab = v as Tab)}>{l}</button>
            {/each}
          </div>
          {#if note}<span class="small muted">{note}</span>{/if}
        </div>

        {#if tab === "crontab"}
          {#if outputs.crontab}
            <pre class="out">{outputs.crontab}</pre>
            <div class="wl-row tight">
              <button class="btn" onclick={() => copy(outputs!.crontab!)}>Copy</button>
              <span class="small muted">Add with <code>crontab -e</code>{user ? ", or as a file in /etc/cron.d" : ""}.</span>
            </div>
          {/if}
          {#if outputs.crontabNote}<p class="small muted">{outputs.crontabNote}</p>{/if}
        {:else if tab === "systemd"}
          <div class="wl-row">
            <label class="wl-check"><input type="checkbox" bind:checked={persistent} /> Persistent (catch up on runs missed while off)</label>
            <label class="wl-check"><input type="checkbox" bind:checked={userTimer} /> User timer (systemctl --user)</label>
            <label class="wl-field"><span>RandomizedDelaySec</span><input class="wl-num" bind:value={delay} placeholder="5min" /></label>
          </div>
          <div class="pair">
            <div>
              <div class="small muted">{outputs.unitName}.timer</div>
              <pre class="out">{outputs.timer}</pre>
              <button class="btn" onclick={() => copy(outputs!.timer)}>Copy</button>
              <button class="btn" onclick={() => saveFile(outputs!.timer, `${outputs!.unitName}.timer`, "timer", "systemd timer")}>Save...</button>
            </div>
            <div>
              <div class="small muted">{outputs.unitName}.service</div>
              <pre class="out">{outputs.service}</pre>
              <button class="btn" onclick={() => copy(outputs!.service)}>Copy</button>
              <button class="btn" onclick={() => saveFile(outputs!.service, `${outputs!.unitName}.service`, "service", "systemd service")}>Save...</button>
            </div>
          </div>
          <pre class="out muted">{outputs.install}</pre>
        {:else if tab === "kubernetes"}
          <div class="wl-row"><label class="wl-field"><span>Image</span><input class="mono" bind:value={image} placeholder="busybox:1.36" /></label></div>
          {#if outputs.kubernetes}
            <pre class="out">{outputs.kubernetes}</pre>
            <button class="btn" onclick={() => copy(outputs!.kubernetes!)}>Copy</button>
            <button class="btn" onclick={() => saveFile(outputs!.kubernetes!, `${outputs!.unitName}-cronjob.yaml`, "yaml", "YAML")}>Save...</button>
          {/if}
          {#if outputs.kubernetesNote}<p class="small muted">{outputs.kubernetesNote}</p>{/if}
        {:else}
          {#if outputs.schtasks}
            <pre class="out">{outputs.schtasks}</pre>
            <button class="btn" onclick={() => copy(outputs!.schtasks!)}>Copy</button>
            <span class="small muted">Run in an elevated prompt to create tasks for other users or SYSTEM.</span>
          {/if}
          {#if outputs.schtasksNote}<p class="small muted">{outputs.schtasksNote}</p>{/if}
        {/if}
      {/if}
    {/if}
  {:else}
    <div class="wl-row">
      <label class="wl-check"><input type="checkbox" bind:checked={system} /> System crontab (user column, as in /etc/crontab and /etc/cron.d)</label>
    </div>
    <textarea class="tab" bind:value={crontab} placeholder="Paste the output of crontab -l, /etc/crontab or a file from /etc/cron.d" spellcheck="false"></textarea>
    {#if explainError}<div class="wl-error">{explainError}</div>{/if}
    {#if explained}
      <p class="small muted">{explained.jobs} job{explained.jobs === 1 ? "" : "s"}.</p>
      {#if explained.notes.length}<ul class="wl-notes">{#each explained.notes as n (n)}<li>{n}</li>{/each}</ul>{/if}
      <table>
        <thead><tr><th class="r">Line</th><th>Schedule</th>{#if system}<th>User</th>{/if}<th>Command</th><th>Meaning</th><th>Next run</th></tr></thead>
        <tbody>
          {#each explained.lines as l (l.number)}
            <tr class:dim={l.kind === "env"}>
              <td class="r mono">{l.number}</td>
              <td class="mono">{l.kind === "env" ? `${l.schedule}=` : l.schedule}</td>
              {#if system}<td>{l.user}</td>{/if}
              <td class="mono cmd">{l.command}</td>
              <td class:bad={l.kind === "error"}>
                {l.description}
                {#each l.warnings as w (w)}<div class="warn small">{w}</div>{/each}
              </td>
              <td class="mono small">{l.next?.local ?? ""}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/if}
  {/if}
</div>

<style>
  .cb .grow { flex: 1 1 22rem; }
  .cb input.big { font-size: 1.05rem; padding: 0.45rem 0.6rem; }
  .cb .presets { display: flex; flex-wrap: wrap; gap: 0.35rem; margin: -0.3rem 0 0.9rem; }
  .cb .pb { cursor: pointer; background: none; padding: 0.1rem 0.45rem; font-size: 0.75rem; }
  .cb .pb:hover { color: var(--accent); border-color: var(--accent); }
  .cb .fields { display: grid; grid-template-columns: repeat(5, minmax(6rem, 1fr)); gap: 0.6rem; margin-bottom: 1rem; }
  .cb .fields input { width: 100%; }
  .cb .desc { font-size: 1.05rem; font-weight: 600; margin-bottom: 0.4rem; }
  .cb .equiv { display: flex; flex-wrap: wrap; gap: 0.4rem 1.2rem; align-items: baseline; margin-bottom: 0.3rem; }
  .cb code { font-family: var(--mono); }
  .cb .cnt { margin-left: 0.5rem; font-size: 0.75rem; padding: 0.1rem 0.3rem; }
  .cb pre.out { font-family: var(--mono); font-size: 0.8rem; background: var(--input-bg); border: 1px solid var(--border); border-radius: 6px; padding: 0.6rem 0.8rem; white-space: pre-wrap; margin: 0.3rem 0 0.5rem; }
  .cb .pair { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }
  .cb .tight { margin-bottom: 0.4rem; }
  .cb textarea.tab { min-height: 11rem; margin-bottom: 0.8rem; }
  .cb td.cmd { word-break: break-all; }
</style>
