<script lang="ts">
  // Permissions Calculator: Unix modes (octal, ls -l, chmod clauses), umask,
  // POSIX ACLs from getfacl, and Windows icacls output in plain English.
  import { invoke } from "@tauri-apps/api/core";
  import ExportMenu from "$lib/components/ExportMenu.svelte";
  import { generatedNow } from "$lib/report/export";
  import type { Report, Section } from "$lib/report/types";
  import { receive } from "$lib/sendto/sendto.svelte";
  import "../Wireless/wireless.css";

  interface Class { who: string; read: boolean; write: boolean; exec: boolean; octal: number }
  interface Cmd { label: string; text: string }
  interface ModeInfo {
    mode: number; octal: string; symbolic: string; ls: string; chmodSymbolic: string; classes: Class[];
    setuid: boolean; setgid: boolean; sticky: boolean; meaning: string[]; warnings: string[]; commands: Cmd[];
  }
  interface UmaskInfo { umask: string; symbolic: string; file: ModeInfo; dir: ModeInfo; notes: string[] }
  interface Entry { default: boolean; tag: string; qualifier: string; perms: string; effective: string; masked: boolean; meaning: string }
  interface Acl { file: string; owner: string; group: string; flags: string; entries: Entry[]; lsMode: string; warnings: string[]; commands: Cmd[] }
  interface Ace { path: string; principal: string; principalName: string; deny: boolean; inherited: boolean; raw: string; rights: string; appliesTo: string; warnings: string[] }
  interface Icacls { aces: Ace[]; paths: number; warnings: string[]; commands: Cmd[] }
  type Tab = "mode" | "umask" | "acl" | "icacls";

  let tab = $state<Tab>("mode");
  let input = $state("");
  let isDir = $state(false);
  let path = $state("");
  let base = $state("644");
  let umaskIn = $state("");
  let aclText = $state("");
  let aclDir = $state(true);
  let icaclsText = $state("");

  let mode = $state<ModeInfo | null>(null);
  let modeErr = $state("");
  let um = $state<UmaskInfo | null>(null);
  let umErr = $state("");
  let acl = $state<Acl | null>(null);
  let aclErr = $state("");
  let ic = $state<Icacls | null>(null);
  let icErr = $state("");
  let copied = $state("");

  receive("permissions", (v) => {
    const t = v.value.trim();
    if (/^\S+ .*:\(/.test(t)) {
      tab = "icacls";
      icaclsText = t;
    } else if (/^(default:)?(user|group|other|mask):/m.test(t) || t.startsWith("# file:")) {
      tab = "acl";
      aclText = t;
    } else {
      tab = "mode";
      input = t.split(/\s+/)[0];
    }
  });

  const baseNum = $derived(/^[0-7]{1,4}$/.test(base.trim()) ? parseInt(base.trim(), 8) : 0o644);

  $effect(() => {
    const args = { input, base: baseNum, isDir, path };
    if (!input.trim()) {
      mode = null;
      modeErr = "";
      return;
    }
    invoke<ModeInfo>("perm_mode", args)
      .then((m) => {
        mode = m;
        modeErr = "";
      })
      .catch((e) => {
        mode = null;
        modeErr = String(e);
      });
  });

  $effect(() => {
    const u = umaskIn;
    if (!u.trim()) {
      um = null;
      umErr = "";
      return;
    }
    invoke<UmaskInfo>("perm_umask", { input: u })
      .then((x) => {
        um = x;
        umErr = "";
      })
      .catch((e) => {
        um = null;
        umErr = String(e);
      });
  });

  $effect(() => {
    const t = aclText;
    const d = aclDir;
    if (!t.trim()) {
      acl = null;
      aclErr = "";
      return;
    }
    invoke<Acl>("perm_acl", { text: t, isDir: d })
      .then((x) => {
        acl = x;
        aclErr = "";
      })
      .catch((e) => {
        acl = null;
        aclErr = String(e);
      });
  });

  $effect(() => {
    const t = icaclsText;
    if (!t.trim()) {
      ic = null;
      icErr = "";
      return;
    }
    invoke<Icacls>("perm_icacls", { text: t })
      .then((x) => {
        ic = x;
        icErr = "";
      })
      .catch((e) => {
        ic = null;
        icErr = String(e);
      });
  });

  // The grid edits the current mode bit by bit.
  const current = $derived(mode?.mode ?? 0);
  function toggle(bit: number) {
    input = (current ^ bit).toString(8).padStart(4, "0");
  }
  const GRID: { who: string; bits: [number, number, number] }[] = [
    { who: "Owner", bits: [0o400, 0o200, 0o100] },
    { who: "Group", bits: [0o040, 0o020, 0o010] },
    { who: "Others", bits: [0o004, 0o002, 0o001] },
  ];
  const SPECIAL: { label: string; bit: number; hint: string }[] = [
    { label: "setuid", bit: 0o4000, hint: "run as the owner" },
    { label: "setgid", bit: 0o2000, hint: "run as the group; on a directory, new entries get its group" },
    { label: "sticky", bit: 0o1000, hint: "on a directory, only owners can delete their entries" },
  ];

  async function copy(t: string) {
    await navigator.clipboard.writeText(t);
    copied = t;
    setTimeout(() => (copied = ""), 1500);
  }

  function modeSection(title: string, m: ModeInfo): Section {
    return {
      title,
      blocks: [
        { type: "keyValues", items: [{ key: "Octal", value: m.octal }, { key: "ls -l", value: m.ls }, { key: "chmod", value: m.chmodSymbolic }] },
        { type: "paragraph", text: m.meaning.join("\n") },
        ...(m.warnings.length ? [{ type: "findings" as const, items: m.warnings.map((w) => ({ severity: "warn" as const, title: w })) }] : []),
        ...(m.commands.length ? [{ type: "code" as const, text: m.commands.map((c) => `# ${c.label}\n${c.text}`).join("\n") }] : []),
      ],
    };
  }

  function report(): Report | null {
    const r = (title: string, sections: Section[]): Report => ({ title, generated: generatedNow(), tool: "Permissions Calculator", sections });
    if (tab === "mode" && mode) return r(`Mode ${mode.octal}`, [modeSection("Mode", mode)]);
    if (tab === "umask" && um) return r(`umask ${um.umask}`, [modeSection("New files", um.file), modeSection("New directories", um.dir), { title: "Notes", blocks: [{ type: "paragraph", text: um.notes.join("\n") }] }]);
    if (tab === "acl" && acl)
      return r(`ACL ${acl.file || ""}`.trim(), [
        {
          title: "Entries",
          blocks: [
            { type: "keyValues", items: [{ key: "File", value: acl.file || "-" }, { key: "Owner", value: acl.owner || "-" }, { key: "Group", value: acl.group || "-" }, { key: "ls -l", value: acl.lsMode }] },
            { type: "table", headers: ["Scope", "Entry", "Set", "Effective", "Meaning"], rows: acl.entries.map((e) => [e.default ? "default" : "access", `${e.tag}:${e.qualifier}`, e.perms, e.effective, e.meaning]) },
            ...(acl.warnings.length ? [{ type: "findings" as const, items: acl.warnings.map((w) => ({ severity: "warn" as const, title: w })) }] : []),
            { type: "code", text: acl.commands.map((c) => `# ${c.label}\n${c.text}`).join("\n") },
          ],
        },
      ]);
    if (tab === "icacls" && ic)
      return r("icacls explained", [
        {
          title: "Entries",
          blocks: [
            { type: "table", headers: ["Path", "Principal", "Allow/Deny", "Rights", "Applies to", "Inherited", "Notes"], rows: ic.aces.map((a) => [a.path, a.principalName || a.principal, a.deny ? "Deny" : "Allow", a.rights, a.appliesTo, a.inherited ? "yes" : "no", a.warnings.join(" ")]) },
            ...(ic.warnings.length ? [{ type: "paragraph" as const, text: ic.warnings.join("\n") }] : []),
            { type: "code", text: ic.commands.map((c) => `:: ${c.label}\n${c.text}`).join("\n") },
          ],
        },
      ]);
    return null;
  }
</script>

{#snippet commands(list: Cmd[])}
  <h2>Commands</h2>
  <table class="cmds">
    <tbody>
      {#each list as c (c.label)}
        <tr><td class="muted small">{c.label}</td><td class="mono">{c.text}</td><td><button class="wl-link" onclick={() => copy(c.text)}>{copied === c.text ? "Copied" : "Copy"}</button></td></tr>
      {/each}
    </tbody>
  </table>
{/snippet}

{#snippet modeView(m: ModeInfo)}
  <div class="wl-tiles">
    <div class="wl-tile"><div class="k">Octal</div><div class="v">{m.octal}</div></div>
    <div class="wl-tile"><div class="k">ls -l</div><div class="v">{m.ls}</div></div>
    <div class="wl-tile wide"><div class="k">chmod symbolic</div><div class="v small-v">{m.chmodSymbolic}</div></div>
  </div>
  <ul class="wl-notes">{#each m.meaning as x (x)}<li>{x}</li>{/each}</ul>
  {#if m.warnings.length}<ul class="wl-notes">{#each m.warnings as w (w)}<li class="warn">{w}</li>{/each}</ul>{/if}
{/snippet}

<div class="wl pc">
  <h1>Permissions Calculator</h1>
  <p class="wl-sub">Unix modes in octal, ls -l and chmod form, umask defaults, POSIX ACLs from getfacl, and Windows icacls output in plain English.</p>

  <div class="wl-row">
    <div class="wl-seg">
      {#each [["mode", "chmod"], ["umask", "umask"], ["acl", "POSIX ACL"], ["icacls", "Windows icacls"]] as [v, l] (v)}
        <button class:on={tab === v} onclick={() => (tab = v as Tab)}>{l}</button>
      {/each}
    </div>
    <div class="grow"></div>
    <ExportMenu build={report} name={`permissions-${tab}`} />
  </div>

  {#if tab === "mode"}
    <div class="wl-row">
      <label class="wl-field grow"><span>Mode: octal (755, 2775), ls -l (drwxr-sr-x) or chmod clauses (u+x,g-w,o=)</span><input class="mono big" bind:value={input} placeholder="755" spellcheck="false" /></label>
      <label class="wl-field"><span>Start from (for clauses)</span><input class="wl-num" bind:value={base} placeholder="644" /></label>
      <label class="wl-check"><input type="checkbox" bind:checked={isDir} /> Directory</label>
    </div>
    {#if modeErr}<div class="wl-error">{modeErr}</div>{/if}
    <div class="grid">
      <div></div><div class="h">Read</div><div class="h">Write</div><div class="h">{isDir ? "Enter" : "Execute"}</div>
      {#each GRID as g (g.who)}
        <div class="who">{g.who}</div>
        {#each g.bits as b (b)}<div><input type="checkbox" checked={(current & b) !== 0} onchange={() => toggle(b)} /></div>{/each}
      {/each}
    </div>
    <div class="wl-row">
      {#each SPECIAL as s (s.label)}
        <label class="wl-check" title={s.hint}><input type="checkbox" checked={(current & s.bit) !== 0} onchange={() => toggle(s.bit)} /> {s.label}</label>
      {/each}
    </div>
    {#if mode}
      {@render modeView(mode)}
      <div class="wl-row"><label class="wl-field grow"><span>Path for the commands</span><input class="mono" bind:value={path} placeholder="/srv/share" spellcheck="false" /></label></div>
      {@render commands(mode.commands)}
    {/if}
  {:else if tab === "umask"}
    <div class="wl-row">
      <label class="wl-field"><span>umask (022, 0077) or umask -S form (u=rwx,g=rx,o=)</span><input class="mono big" bind:value={umaskIn} placeholder="022" spellcheck="false" /></label>
    </div>
    {#if umErr}<div class="wl-error">{umErr}</div>{/if}
    {#if um}
      <p class="small">umask <span class="mono">{um.umask}</span>, umask -S <span class="mono">{um.symbolic}</span></p>
      <h2>New files</h2>
      {@render modeView(um.file)}
      <h2>New directories</h2>
      {@render modeView(um.dir)}
      <ul class="wl-notes">{#each um.notes as n (n)}<li>{n}</li>{/each}</ul>
    {/if}
  {:else if tab === "acl"}
    <div class="wl-row"><label class="wl-check"><input type="checkbox" bind:checked={aclDir} /> It is a directory</label></div>
    <textarea class="paste" bind:value={aclText} placeholder="Paste the output of getfacl <path>" spellcheck="false"></textarea>
    {#if aclErr}<div class="wl-error">{aclErr}</div>{/if}
    {#if acl}
      <p class="small">{acl.file ? `${acl.file}: ` : ""}owner {acl.owner || "?"}, group {acl.group || "?"}, ls -l shows <span class="mono">{acl.lsMode}</span>{acl.flags && acl.flags !== "---" ? `, flags ${acl.flags}` : ""}</p>
      <table>
        <thead><tr><th>Scope</th><th>Entry</th><th>Set</th><th>Effective</th><th>Meaning</th></tr></thead>
        <tbody>
          {#each acl.entries as e, i (i)}
            <tr><td class="muted">{e.default ? "default" : "access"}</td><td class="mono">{e.tag}:{e.qualifier}</td><td class="mono">{e.perms}</td><td class="mono" class:warn={e.masked}>{e.effective}</td><td>{e.meaning}</td></tr>
          {/each}
        </tbody>
      </table>
      {#if acl.warnings.length}<ul class="wl-notes">{#each acl.warnings as w (w)}<li class="warn">{w}</li>{/each}</ul>{/if}
      {@render commands(acl.commands)}
    {/if}
  {:else}
    <textarea class="paste" bind:value={icaclsText} placeholder="Paste the output of icacls <path>" spellcheck="false"></textarea>
    {#if icErr}<div class="wl-error">{icErr}</div>{/if}
    {#if ic}
      {#if ic.warnings.length}<ul class="wl-notes">{#each ic.warnings as w (w)}<li>{w}</li>{/each}</ul>{/if}
      <table>
        <thead><tr>{#if ic.paths > 1}<th>Path</th>{/if}<th>Principal</th><th></th><th>Rights</th><th>Applies to</th><th>Inherited</th></tr></thead>
        <tbody>
          {#each ic.aces as a, i (i)}
            <tr>
              {#if ic.paths > 1}<td class="mono small">{a.path}</td>{/if}
              <td>{a.principalName || a.principal}{#if a.principalName}<div class="muted small mono">{a.principal}</div>{/if}</td>
              <td class:bad={a.deny}>{a.deny ? "Deny" : "Allow"}</td>
              <td>{a.rights}<div class="muted small mono">{a.raw}</div></td>
              <td>{a.appliesTo}</td>
              <td>{a.inherited ? "yes" : "no"}</td>
            </tr>
            {#each a.warnings as w (w)}<tr><td colspan={ic.paths > 1 ? 6 : 5} class="warn small sub">{w}</td></tr>{/each}
          {/each}
        </tbody>
      </table>
      {@render commands(ic.commands)}
    {/if}
  {/if}
</div>

<style>
  .pc .grow { flex: 1 1 20rem; }
  .pc input.big { font-size: 1.05rem; padding: 0.45rem 0.6rem; }
  .pc .grid { display: grid; grid-template-columns: 6rem repeat(3, 5rem); gap: 0.3rem 0.5rem; align-items: center; margin-bottom: 0.6rem; font-size: 0.82rem; }
  .pc .grid .h { color: var(--muted); font-size: 0.75rem; }
  .pc .wl-tile.wide { grid-column: span 2; }
  .pc .small-v { font-size: 0.95rem; }
  .pc textarea.paste { min-height: 9rem; margin-bottom: 0.8rem; }
  .pc table.cmds td { vertical-align: middle; }
  .pc table.cmds td.mono { word-break: break-all; }
  .pc td.sub { padding-left: 1.5rem; border-bottom: none; }
</style>
