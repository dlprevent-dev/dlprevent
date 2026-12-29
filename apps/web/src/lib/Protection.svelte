<script lang="ts">
  import { api, canProtect } from './api';
  import { ask } from './confirm.svelte';
  import { notify } from './session.svelte';
  import type { Agent } from './types';
  import { protectionDevices as Devices } from '$extension';
  let { agents, enabled, onchange, onshow }:
    { agents: Agent[]; enabled: boolean | undefined; onchange: () => void; onshow: (a: Agent) => void } = $props();

  const able = $derived(agents.filter(canProtect));
  const meant = $derived(able.filter((a) => a.tamper_protection));
  const locked = $derived(meant.filter((a) => a.status?.protection === 'locked'));
  const open = $derived(meant.filter((a) => a.status?.protection === 'open'));
  const rest = $derived(meant.filter((a) => !a.status?.protection || a.status.protection === 'failed'));
  let busy = $state(false);

  async function flip() {
    const on = !enabled;
    if (!(await ask(on
      ? { title: 'Switch on tamper protection', body: `${able.length} Windows and Linux agents lock themselves on their next report.`, detail: 'From then on nobody stops, removes or replaces an agent on the device without a release from here. Scripts and package updates that do so today need one too; updates from this dashboard do not.', confirmLabel: 'Switch on' }
      : { title: 'Switch off tamper protection', body: 'Every agent lets go on its next report.', detail: 'Local administrators can stop and remove the agents again, and nothing about it is reported.', confirmLabel: 'Switch off', danger: true }))) return;
    busy = true;
    try { await api('/api/protection', { method: 'PUT', body: { enabled: on } }); notify(on ? 'Tamper protection is on' : 'Tamper protection is off'); onchange(); }
    catch (e) { notify((e as Error).message, true); }
    finally { busy = false; }
  }
</script>

<div class="card" style="padding:16px;margin-bottom:18px">
  <div style="display:flex;gap:12px;align-items:center">
    <b>Tamper protection</b>
    {#if enabled !== undefined}<span class="badge {enabled ? 'ok' : ''}">{enabled ? 'on' : 'off'}</span>{/if}
    <span class="spacer"></span>
    <button class="btn sm" class:primary={!enabled} disabled={busy || enabled === undefined} onclick={flip}>{enabled ? 'Switch off' : 'Switch on'}</button>
  </div>
  <p class="muted">Local administrators can no longer stop, remove or replace the agent in passing. A killed agent comes back by itself, and every attempt the agent notices becomes an alert. For planned work, release a single device under Devices.</p>
  <p class="muted small">This is a hurdle and an alarm, not a wall: whoever becomes SYSTEM or root can still break it. The strongest protection is not to give users local administrator rights.</p>
  {#if meant.length}
    <div class="kv">
      <span class="k">Protected</span><span>{locked.length} of {meant.length}</span>
      <span class="k">Released</span><span>{#each open as a}<button class="linkish" onclick={() => onshow(a)}>{a.name}</button> {:else}<span class="muted">none</span>{/each}</span>
      <span class="k">Not or not fully protected</span><span>{#each rest as a}<button class="linkish" onclick={() => onshow(a)}>{a.name}</button> {:else}<span class="muted">none</span>{/each}{#if rest.length}<div class="cell-2">Older than this feature, offline since it was switched on, or something on the device is in the way.</div>{/if}</span>
    </div>
  {/if}
  {#if Devices && enabled !== undefined}<Devices agents={able} {enabled} {onchange} />{/if}
</div>
