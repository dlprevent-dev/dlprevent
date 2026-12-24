<script lang="ts">
  import type { Snippet } from 'svelte';
  /** One step of a rollout. With `of` it counts devices and draws a bar. */
  let { title, value, of, unit = '', now = false, children }:
    { title: string; value: string | number; of?: number; unit?: string; now?: boolean; children?: Snippet } = $props();
</script>

<div class="step" class:now>
  <h3>{title}</h3>
  <div class="big">{value}<span>{of !== undefined ? `/${of}` : unit}</span></div>
  {#if of !== undefined}
    <div class="bar" role="progressbar" aria-label={title} aria-valuemin="0" aria-valuemax={of} aria-valuenow={Number(value)}><i style:width="{of ? (100 * Number(value)) / of : 0}%"></i></div>
  {/if}
  {@render children?.()}
</div>

<style>
  .step { background: var(--panel); padding: 15px 18px 16px; display: flex; flex-direction: column; gap: 6px; }
  .step.now { box-shadow: inset 0 3px 0 var(--accent); }
  .step.now h3 { color: var(--accent); }
  .big { font-family: var(--font-mono); font-size: 28px; line-height: 1.1; letter-spacing: -0.03em; }
  .big span { color: var(--muted); }
  .bar { height: 5px; background: var(--panel-3); }
  .bar i { display: block; height: 100%; background: var(--accent); }
</style>
