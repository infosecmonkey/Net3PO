<script lang="ts">
  // SIP ladder: one column per IP:port, one arrow per message, newest at the
  // bottom. Time and delta in the left gutter. Click an arrow to select it.
  import type { MsgOut } from "./model";

  interface Props {
    endpoints: string[];
    messages: MsgOut[];
    selected: number | null;
    onselect: (index: number) => void;
  }

  let { endpoints, messages, selected, onselect }: Props = $props();

  const GUTTER = 120;
  const COL = 190;
  const TOP = 44;
  const ROW = 30;

  const width = $derived(GUTTER + Math.max(2, endpoints.length) * COL);
  const height = $derived(TOP + messages.length * ROW + 16);
  const x = (col: number) => GUTTER + col * COL + COL / 2;
  const base = $derived(messages[0]?.tsNs ?? 0);

  function delta(i: number): string {
    if (i === 0) return "";
    return `+${((messages[i].tsNs - messages[i - 1].tsNs) / 1e9).toFixed(3)}`;
  }

  function onkey(e: KeyboardEvent, i: number) {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      onselect(i);
    }
  }
</script>

<div class="wrap">
  <svg data-chart="SIP ladder" {width} {height} viewBox="0 0 {width} {height}" role="group" aria-label="SIP ladder diagram">
    {#each endpoints as e, c (e)}
      <text class="ep" x={x(c)} y="16" text-anchor="middle">{e}</text>
      <line class="life" x1={x(c)} x2={x(c)} y1="26" y2={height - 6} />
    {/each}
    {#each messages as m, i (m.index)}
      {@const y = TOP + i * ROW + 14}
      {@const x1 = x(m.srcCol)}
      {@const x2 = x(m.dstCol)}
      {@const dir = x2 >= x1 ? 1 : -1}
      {@const cls = m.class === "req" ? "req" : m.class === "1xx" ? "c1" : m.class === "2xx" ? "c2" : m.class === "3xx" ? "c3" : "c4"}
      <g
        class="msg {cls}"
        class:sel={selected === i}
        class:re={m.retransmission}
        role="button"
        tabindex="0"
        aria-label="{m.label} from {m.src} to {m.dst}"
        onclick={() => onselect(i)}
        onkeydown={(e) => onkey(e, i)}
      >
        <rect class="hit" x="0" y={y - 18} width={width} height={ROW} />
        <text class="t" x="6" y={y + 4}>{((m.tsNs - base) / 1e9).toFixed(3)}</text>
        <text class="d" x={GUTTER - 8} y={y + 4} text-anchor="end">{delta(i)}</text>
        {#if x1 === x2}
          <path class="arrow" d="M {x1} {y - 6} h 30 v 12 h -30" fill="none" />
          <text class="lbl" x={x1 + 36} y={y + 4}>{m.label}</text>
        {:else}
          <line class="arrow" x1={x1} y1={y} x2={x2 - dir * 7} y2={y} />
          <polygon class="head" points="{x2},{y} {x2 - dir * 8},{y - 4} {x2 - dir * 8},{y + 4}" />
          <text class="lbl" x={(x1 + x2) / 2} y={y - 5} text-anchor="middle">
            {m.label}{m.hasSdp ? " (SDP)" : ""}{m.retransmission ? " [retrans]" : ""}
          </text>
        {/if}
      </g>
    {/each}
  </svg>
</div>

<style>
  .wrap {
    overflow: auto;
    max-height: 32rem;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--bg);
  }

  svg {
    display: block;
    font-size: 11px;
  }

  .ep {
    fill: var(--fg);
    font-family: var(--mono);
    font-weight: 600;
  }

  .life {
    stroke: var(--border);
    stroke-width: 1;
  }

  .hit {
    fill: transparent;
  }

  .msg {
    cursor: pointer;
    outline: none;
  }

  .msg:hover .hit,
  .msg:focus-visible .hit {
    fill: var(--hover);
  }

  .msg.sel .hit {
    fill: var(--active-bg);
  }

  .t,
  .d {
    fill: var(--muted);
    font-family: var(--mono);
  }

  .lbl {
    font-family: var(--mono);
  }

  .arrow {
    stroke-width: 1.5;
  }

  .re .arrow {
    stroke-dasharray: 4 3;
  }

  .req .arrow {
    stroke: var(--fg);
  }
  .req .head,
  .req .lbl {
    fill: var(--fg);
  }

  .c1 .arrow {
    stroke: var(--muted);
  }
  .c1 .head,
  .c1 .lbl {
    fill: var(--muted);
  }

  .c2 .arrow {
    stroke: var(--diff-add-fg);
  }
  .c2 .head,
  .c2 .lbl {
    fill: var(--diff-add-fg);
  }

  .c3 .arrow {
    stroke: var(--accent);
  }
  .c3 .head,
  .c3 .lbl {
    fill: var(--accent);
  }

  .c4 .arrow {
    stroke: var(--error-fg);
  }
  .c4 .head,
  .c4 .lbl {
    fill: var(--error-fg);
  }
</style>
