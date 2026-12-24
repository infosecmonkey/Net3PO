<script lang="ts">
  // Time zone picker shared by the tabs: this computer and UTC first, then
  // every IANA zone grouped by region.
  import { localZone, zoneGroups } from "./zones";

  let { value, onchange, label = "Time zone", placeholder = "" }: {
    value: string;
    onchange: (zone: string) => void;
    label?: string;
    placeholder?: string;
  } = $props();
</script>

<select class="mono zsel" {value} onchange={(e) => {
    const v = e.currentTarget.value;
    // A picker with a placeholder adds to a list: show the placeholder again.
    if (placeholder) e.currentTarget.value = "";
    onchange(v);
  }} aria-label={label}>
  {#if placeholder}<option value="" disabled>{placeholder}</option>{/if}
  <optgroup label="Common">
    <option value={localZone}>{localZone} (this computer)</option>
    {#if localZone !== "UTC"}<option value="UTC">UTC</option>{/if}
  </optgroup>
  {#each zoneGroups as g (g.region)}
    <optgroup label={g.region}>
      {#each g.zones as z (z)}<option value={z}>{z}</option>{/each}
    </optgroup>
  {/each}
</select>

<style>
  .zsel {
    max-width: 20rem;
    font-size: 0.82rem;
    padding: 0.35rem 0.5rem;
    box-sizing: border-box;
    background: var(--input-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--fg);
  }

  .zsel:focus {
    outline: none;
    border-color: var(--accent);
  }
</style>
