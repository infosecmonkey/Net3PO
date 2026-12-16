<script lang="ts">
  import { open } from "@tauri-apps/plugin-dialog";
  import { detectClients, saveSettings, settings, type Protocol } from "$lib/settings.svelte";
  import { recommended } from "./recommended";
  import { checkForUpdates, updates } from "$lib/updater.svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { ask } from "@tauri-apps/plugin-dialog";
  import { onMount } from "svelte";
  import type { MacDbInfo } from "$lib/tools/types";
  import { clearAllResults, results, setKeepResults } from "$lib/results.svelte";

  // Keep results between sessions.
  let keepBusy = $state(false);
  let keepMsg = $state("");

  async function toggleKeep(on: boolean) {
    if (!on) {
      const ok = await ask("Turn off Keep results between sessions? The saved results are deleted now.", {
        title: "Results",
        kind: "warning",
      });
      if (!ok) return;
    }
    keepBusy = true;
    keepMsg = "";
    await setKeepResults(on);
    keepMsg = on ? "On. Results are saved as you work." : "Off. Saved results deleted.";
    keepBusy = false;
  }

  async function clearResultsNow() {
    const ok = await ask("Clear the inputs and results of every tool listed, and delete the saved results?", {
      title: "Clear all results",
      kind: "warning",
    });
    if (!ok) return;
    keepBusy = true;
    const skipped = await clearAllResults();
    keepMsg = skipped.length ? `Cleared. Still running, not cleared: ${skipped.join(", ")}.` : "Cleared.";
    keepBusy = false;
  }

  // MAC vendor database.
  let macDb = $state<MacDbInfo | null>(null);
  let macBusy = $state<"" | "check" | "download" | "reset">("");
  let macMsg = $state("");
  let macErr = $state("");
  let macNewer = $state<boolean | null>(null);

  onMount(() => {
    invoke<MacDbInfo>("mac_db_info")
      .then((d) => (macDb = d))
      .catch((e) => (macErr = String(e)));
  });

  async function macCheck() {
    macBusy = "check";
    macErr = "";
    macMsg = "";
    try {
      const r = await invoke<{ remoteDate: string | null; newer: boolean | null }>("mac_db_check");
      macNewer = r.newer;
      macMsg =
        r.newer === true
          ? `The IEEE registry was updated on ${r.remoteDate}. Download it to use the new assignments.`
          : r.newer === false
            ? `Up to date: the IEEE registry was last updated on ${r.remoteDate}.`
            : `The IEEE registry was last updated on ${r.remoteDate ?? "an unknown date"}. The date of the data in use is unknown, so download it to be sure.`;
    } catch (e) {
      macErr = `Could not reach the IEEE: ${e}`;
    } finally {
      macBusy = "";
    }
  }

  async function macDownload() {
    macBusy = "download";
    macErr = "";
    macMsg = "";
    try {
      macDb = await invoke<MacDbInfo>("mac_db_download");
      macNewer = false;
      macMsg = `Downloaded ${macDb.total.toLocaleString()} assignments${macDb.ieeeDate ? ` (IEEE data of ${macDb.ieeeDate})` : ""}. Lookups use them now.`;
    } catch (e) {
      macErr = String(e);
    } finally {
      macBusy = "";
    }
  }

  async function macReset() {
    const ok = await ask("Remove the downloaded MAC vendor database and use the one built into the app?", {
      title: "MAC vendor database",
      kind: "warning",
    });
    if (!ok) return;
    macBusy = "reset";
    macErr = "";
    try {
      macDb = await invoke<MacDbInfo>("mac_db_reset");
      macNewer = null;
      macMsg = "Using the built-in database.";
    } catch (e) {
      macErr = String(e);
    } finally {
      macBusy = "";
    }
  }

  const SOURCE_LABEL: Record<string, string> = {
    downloaded: "Downloaded from the IEEE",
    live: "Built in",
    file: "Built in (from a file)",
    seed: "Built in (small sample set)",
  };

  let detecting = $state(false);
  let saved = $state("");

  const LABELS: Record<Protocol, { title: string; tool: string; placeholders: string }> = {
    rdp: {
      title: "RDP client",
      tool: "RDP",
      placeholders: "{file} is a temporary .rdp file with the host, port, user and screen mode.",
    },
    vnc: {
      title: "VNC client",
      tool: "VNC",
      placeholders: "Most VNC viewers take {host}::{port}.",
    },
  };

  async function redetect() {
    detecting = true;
    await detectClients();
    detecting = false;
  }

  async function persist() {
    await saveSettings();
    if (!settings.error) {
      saved = "Saved";
      setTimeout(() => (saved = ""), 1500);
    }
  }

  async function browse(p: Protocol) {
    const path = await open({ multiple: false, directory: false, title: `Choose the ${LABELS[p].title}` });
    if (typeof path === "string") {
      settings.value.remote[p].path = path;
      await persist();
    }
  }

  let copied = $state("");

  async function copy(command: string) {
    try {
      await navigator.clipboard.writeText(command);
      copied = command;
      setTimeout(() => (copied = ""), 1500);
    } catch {
      copied = "";
    }
  }

  function resetArgs(p: Protocol) {
    const d = settings.detected;
    settings.value.remote[p].args = (p === "rdp" ? d?.rdpTemplate : d?.vncTemplate) ?? (p === "rdp" ? "{file}" : "{host}::{port}");
    void persist();
  }
</script>

<div class="panel">
  <header>
    <h1>Settings</h1>
    <p class="sub">Saved on this computer in the app data folder.</p>
  </header>

  {#if settings.error}<div class="error mono">{settings.error}</div>{/if}

  <section>
    <div class="head">
      <h2>Remote clients</h2>
      <span class="spacer"></span>
      {#if saved}<span class="ok">{saved}</span>{/if}
      <button class="small" onclick={redetect} disabled={detecting}>{detecting ? "Looking..." : "Detect again"}</button>
    </div>
    <p class="hint">
      The RDP and VNC tools open the client installed on this computer, and show in the sidebar under
      Remote only when a client is available here. Passwords are never passed to the client; it asks for
      them itself.
    </p>

    {#each ["rdp", "vnc"] as const as p (p)}
      {@const s = settings.value.remote[p]}
      {@const found = settings.detected?.[p] ?? []}
      {@const recs = recommended(settings.detected?.os, p)}
      <div class="card">
        <h3>{LABELS[p].title}</h3>
        <div class="modes" role="radiogroup" aria-label={LABELS[p].title}>
          <label><input type="radio" name="mode-{p}" value="auto" bind:group={s.mode} onchange={persist} /> Use an installed client</label>
          <label><input type="radio" name="mode-{p}" value="custom" bind:group={s.mode} onchange={persist} /> Custom program</label>
          <label><input type="radio" name="mode-{p}" value="off" bind:group={s.mode} onchange={persist} /> Off (hide the {LABELS[p].tool} tool)</label>
        </div>

        {#if s.mode === "auto"}
          {#if !settings.detected}
            <p class="hint">Looking for clients...</p>
          {:else if found.length === 0}
            <p class="warn-text">
              None found. Install one of the recommended clients below, then click Detect again, or choose a
              custom program.
            </p>
          {:else}
            <div class="choices">
              {#each found as c, i (c.id)}
                <label class="choice">
                  <input
                    type="radio"
                    name="client-{p}"
                    checked={s.id === c.id || (!found.some((x) => x.id === s.id) && i === 0)}
                    onchange={() => {
                      s.id = c.id;
                      void persist();
                    }}
                  />
                  <span>
                    <strong>{c.name}</strong>
                    <span class="path mono">{c.path}</span>
                    {#if c.note}<span class="note">{c.note}</span>{/if}
                  </span>
                </label>
              {/each}
            </div>
          {/if}
        {:else if s.mode === "custom"}
          <label class="field">
            Program
            <span class="inline">
              <input class="mono" bind:value={s.path} onchange={persist} placeholder={p === "rdp" ? "/usr/bin/xfreerdp3" : "/usr/bin/vncviewer"} spellcheck="false" />
              <button class="small" onclick={() => browse(p)}>Browse</button>
            </span>
          </label>
          <label class="field">
            Arguments
            <span class="inline">
              <input class="mono" bind:value={s.args} onchange={persist} spellcheck="false" />
              <button class="small" onclick={() => resetArgs(p)}>Default</button>
            </span>
          </label>
          <p class="hint">
            Placeholders: <code>{"{host}"}</code>, <code>{"{port}"}</code>, <code>{"{user}"}</code>,
            <code>{"{target}"}</code> (host:port){p === "rdp" ? ", " : ""}{#if p === "rdp"}<code>{"{file}"}</code>{/if}.
            {LABELS[p].placeholders} Each space-separated part is one argument; an argument that is only an
            empty {"{user}"} is left out. There is no password placeholder.
          </p>
        {:else}
          <p class="hint">The {LABELS[p].tool} tool is hidden.</p>
        {/if}

        <details class="recs" open={s.mode === "auto" && settings.detected !== null && found.length === 0}>
          <summary>Recommended {LABELS[p].tool} clients for this OS</summary>
          <ul>
            {#each recs as r (r.name)}
              <li>
                <strong>{r.name}</strong>
                <span class="note-text">{r.note}</span>
                {#each r.install as i (i.label)}
                  <span class="cmd">
                    <span class="label">{i.label}</span>
                    <code class="mono">{i.command}</code>
                    <button class="small" onclick={() => copy(i.command)}>{copied === i.command ? "Copied" : "Copy"}</button>
                  </span>
                {/each}
              </li>
            {/each}
          </ul>
          <p class="hint">
            Net3PO does not install or download these. A client installed somewhere Net3PO does not look
            (for example a Flatpak) can be set as a custom program.
          </p>
        </details>
      </div>
    {/each}
  </section>

  <section>
    <div class="head">
      <h2>Updates</h2>
    </div>
    <div class="card">
      <label class="choice">
        <input type="checkbox" bind:checked={settings.value.updates.checkOnStart} onchange={persist} />
        Check for updates when Net3PO starts
      </label>
      <p class="hint">
        Off by default. When on, Net3PO asks GitHub for the latest release each time it starts, and shows a message only
        when there is a newer version. Nothing about you or this computer is sent. Updates are never installed without
        your click, and each one is checked against Net3PO's signing key first.
      </p>
      <button class="small" onclick={() => void checkForUpdates(true)} disabled={updates.status === "checking"}>
        {updates.status === "checking" ? "Checking..." : "Check for updates now"}
      </button>
    </div>
  </section>

  <section>
    <div class="head">
      <h2>Results</h2>
    </div>
    <div class="card">
      <label class="toggle">
        <input
          type="checkbox"
          checked={settings.value.keepResults}
          disabled={keepBusy || !settings.loaded}
          onchange={(e) => {
            const on = e.currentTarget.checked;
            e.currentTarget.checked = settings.value.keepResults;
            void toggleKeep(on);
          }}
        />
        <strong>Keep results between sessions</strong>
      </label>
      <p class="hint">
        Off: tool results are gone when you quit. On: inputs and results of Ping Sweep, Port Scanner, Connectivity
        Monitor, Traffic Generator, Dig, DNS Analyzer, Regex Builder, Grep Builder, Format Validator, LDAPS Tester and
        Obfuscator are saved in the app data folder as you work and restored at the next launch. Long lists are capped.
        Passwords, communities and keys are never saved; the Obfuscator saves its mapping without secret values and not
        the pasted text. When on, quitting asks whether to clear the saved results.
      </p>
      <div class="row-btns">
        <button class="small" onclick={clearResultsNow} disabled={keepBusy}>Clear all results now</button>
      </div>
      {#if keepMsg}<p class="ok-text">{keepMsg}</p>{/if}
      {#if results.error}<p class="warn-text">{results.error}</p>{/if}
    </div>
  </section>

  <section>
    <div class="head">
      <h2>MAC vendor database</h2>
    </div>
    <div class="card">
      {#if macDb}
        <p class="dbstate">
          <strong>{SOURCE_LABEL[macDb.source] ?? macDb.source}</strong>: {macDb.total.toLocaleString()} assignments (MA-L
          {macDb.maL.toLocaleString()}, MA-M {macDb.maM.toLocaleString()}, MA-S {macDb.maS.toLocaleString()}){macDb.ieeeDate
            ? `, IEEE data of ${macDb.ieeeDate}`
            : ""}{macDb.downloaded ? `, downloaded ${macDb.downloaded.slice(0, 10)}` : ""}.
        </p>
      {/if}
      <p class="hint">
        Used by MAC Vendor Lookup and the Switch Port Mapper. Check asks the IEEE only for the date of its registry files;
        Download fetches the three registry files (about 6 MB) and keeps them in the app data folder. Nothing is fetched
        unless you click.
      </p>
      <div class="row-btns">
        <button class="small" onclick={macCheck} disabled={macBusy !== ""}>{macBusy === "check" ? "Checking..." : "Check for update"}</button>
        <button class="small" class:primary-ish={macNewer === true} onclick={macDownload} disabled={macBusy !== ""}>
          {macBusy === "download" ? "Downloading..." : "Download latest"}
        </button>
        {#if macDb?.source === "downloaded"}
          <button class="small" onclick={macReset} disabled={macBusy !== ""}>Use built-in data</button>
        {/if}
      </div>
      {#if macMsg}<p class="ok-text">{macMsg}</p>{/if}
      {#if macErr}<p class="warn-text">{macErr}</p>{/if}
    </div>
  </section>
</div>

<style>
  .panel {
    padding: 1.5rem 2rem 2rem;
    box-sizing: border-box;
    width: 100%;
    max-width: 52rem;
  }

  header h1 {
    margin: 0 0 0.25rem;
    font-size: 1.3rem;
  }

  .sub {
    margin: 0 0 1.25rem;
    color: var(--muted);
    font-size: 0.85rem;
  }

  .head {
    display: flex;
    align-items: center;
    gap: 0.6rem;
  }

  h2 {
    font-size: 1rem;
    margin: 0;
  }

  h3 {
    font-size: 0.9rem;
    margin: 0 0 0.5rem;
  }

  .spacer {
    flex: 1;
  }

  .ok {
    color: #16a34a;
    font-size: 0.78rem;
  }

  .hint {
    color: var(--muted);
    font-size: 0.8rem;
    margin: 0.4rem 0 0.8rem;
  }

  .warn-text {
    font-size: 0.82rem;
    border-left: 3px solid #c69026;
    padding-left: 0.6rem;
  }

  .card {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 0.8rem 1rem;
    margin-bottom: 0.9rem;
    background: var(--sidebar-bg);
  }

  .modes {
    display: flex;
    flex-wrap: wrap;
    gap: 0.4rem 1.2rem;
    font-size: 0.84rem;
    margin-bottom: 0.6rem;
  }

  .modes label,
  .choice {
    display: flex;
    align-items: flex-start;
    gap: 0.4rem;
    cursor: pointer;
  }

  .choices {
    display: flex;
    flex-direction: column;
    gap: 0.45rem;
    font-size: 0.84rem;
  }

  .choice span {
    display: flex;
    flex-direction: column;
  }

  .path {
    color: var(--muted);
    font-size: 0.74rem;
    overflow-wrap: anywhere;
  }

  .note {
    color: #c69026;
    font-size: 0.74rem;
  }

  .field {
    display: flex;
    flex-direction: column;
    gap: 0.25rem;
    font-size: 0.78rem;
    color: var(--muted);
    margin-bottom: 0.5rem;
  }

  .inline {
    display: flex;
    gap: 0.35rem;
  }

  input:not([type]),
  input.mono {
    flex: 1;
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.82rem;
    padding: 0.35rem 0.5rem;
  }

  input:focus {
    outline: none;
    border-color: var(--accent);
  }

  .mono,
  code {
    font-family: var(--mono);
  }

  button.small {
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
    font-size: 0.76rem;
    padding: 0.28rem 0.6rem;
    cursor: pointer;
    white-space: nowrap;
  }

  button.small:hover:not(:disabled) {
    background: var(--hover);
  }

  button:disabled {
    opacity: 0.5;
  }

  .recs {
    margin-top: 0.7rem;
    font-size: 0.82rem;
  }

  .recs summary {
    cursor: pointer;
    color: var(--muted);
    font-size: 0.8rem;
  }

  .recs ul {
    list-style: none;
    padding: 0;
    margin: 0.5rem 0 0;
    display: flex;
    flex-direction: column;
    gap: 0.55rem;
  }

  .recs li {
    display: flex;
    flex-direction: column;
    gap: 0.2rem;
  }

  .note-text {
    color: var(--muted);
    font-size: 0.78rem;
  }

  .cmd {
    display: flex;
    align-items: center;
    gap: 0.45rem;
    flex-wrap: wrap;
  }

  .cmd .label {
    color: var(--muted);
    font-size: 0.74rem;
    min-width: 8.5rem;
  }

  .cmd code {
    font-size: 0.76rem;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 0.1rem 0.35rem;
  }

  .error {
    background: var(--error-bg);
    border: 1px solid var(--error-border);
    color: var(--error-fg);
    border-radius: 6px;
    padding: 0.5rem 0.7rem;
    font-size: 0.8rem;
    margin-bottom: 0.8rem;
    white-space: pre-wrap;
  }

  .dbstate {
    margin: 0 0 0.4rem;
    font-size: 0.84rem;
  }

  .row-btns {
    display: flex;
    gap: 0.5rem;
    flex-wrap: wrap;
    margin-top: 0.5rem;
  }

  .ok-text {
    color: #15803d;
    font-size: 0.8rem;
    margin: 0.5rem 0 0;
  }

  .toggle {
    display: flex;
    align-items: center;
    gap: 0.45rem;
    font-size: 0.86rem;
    cursor: pointer;
  }

  button.primary-ish {
    border-color: var(--accent);
  }
</style>
