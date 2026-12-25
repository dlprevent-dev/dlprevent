<script lang="ts">
  import { agentOutdated, api, attention, fmtTime, selfReplacingPlatform } from './api';
  import { resource } from './resource.svelte';
  import { notify } from './session.svelte';
  import type { Agent, Binary, Rollout } from './types';
  import Modal from './Modal.svelte';
  import RolloutStep from './RolloutStep.svelte';
  import { ask } from './confirm.svelte';
  import { rolloutSteps as Steps } from '$extension';

  let { agents, binaries, version, onshow, onorder }:
    { agents: Agent[]; binaries: Binary[]; version: string; onshow: (a: Agent) => void; onorder: () => void } = $props();

  const res = resource(() => api<Rollout>('/api/rollout'), { poll: 15000 });
  const r = $derived(res.data);
  const pending = $derived(r ? r.total - r.done : 0);

  const macs = $derived(agents.filter((a) => !a.revoked_at && a.kind === 'mac').length);
  /// Only what stands in the way of an update; a long review does not.
  const blocked = $derived(agents.filter((a) => !a.revoked_at && selfReplacingPlatform(a.kind, a.status?.arch) && agentOutdated(a, binaries))
    .map((a) => ({ a, why: attention(a).find((x) => x.update) }))
    .filter((x) => x.why));

  const STAGE: Record<Rollout['stage'], [string, string]> = {
    idle: ['', 'nothing planned'], waiting: ['accent', 'scheduled'], running: ['accent', 'rolling out'],
    held: ['accent', 'on hold'], paused: ['warn', 'paused'], done: ['ok', 'complete'],
  };
  const MODES: [Rollout['mode'], string][] = [['window', 'Maintenance window'], ['at', 'Once at a time'], ['now', 'Right away'], ['manual', 'By hand']];
  const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  function dayText(d: number[]) {
    const s = [...d].sort();
    if (s.length === 7) return 'every day';
    if (s.length > 2 && s.every((x, i) => i === 0 || x === s[i - 1] + 1)) return `${DAYS[s[0] - 1]}–${DAYS[s[s.length - 1] - 1]}`;
    return s.map((x) => DAYS[x - 1]).join(', ');
  }
  type Plan = Pick<Rollout, 'mode' | 'days' | 'from' | 'to'> & { start_local: string };
  function whenText(p: Pick<Rollout, 'mode' | 'days' | 'from' | 'to' | 'start_local'>) {
    if (p.mode === 'manual') return 'only when you start it';
    if (p.mode === 'now') return 'as soon as it is on this server';
    if (p.mode === 'at') return p.start_local ? `once, from ${p.start_local.replace('T', ' ')}` : 'once, at the time you set';
    return `${dayText(p.days)}, ${p.from}–${p.to}`;
  }

  let edit = $state<Plan | null>(null);
  function open() {
    if (r) edit = { mode: r.mode, days: [...r.days], from: r.from, to: r.to, start_local: r.start_local ?? '' };
  }
  async function send(path: string, method: string, ok: string, body?: unknown) {
    try { await api(path, { method, body }); notify(ok); edit = null; res.reload(); onorder(); } catch (e) { notify((e as Error).message, true); }
  }
  function save(e: Event) {
    e.preventDefault();
    if (edit) send('/api/rollout', 'PUT', 'Plan saved', { ...edit, start_local: edit.mode === 'at' ? edit.start_local : null });
  }
  async function startNow() {
    if (!(await ask({
      title: 'Start now',
      body: `${pending} device${pending === 1 ? '' : 's'} update without waiting for the plan${Steps ? ' or the pilot' : ''}.`,
      detail: 'Each fetches the program on its next report and restarts its service. Devices that are offline follow when they are back.',
      confirmLabel: 'Start now', danger: true,
    }))) return;
    send('/api/rollout/start', 'POST', 'Rollout started');
  }
  const toggleDay = (d: number) => { if (edit) edit.days = edit.days.includes(d) ? edit.days.filter((x) => x !== d) : [...edit.days, d]; };
</script>

<div class="card">
  <div class="card-head">
    <h2>Rollout {version}</h2>
    {#if r}
      <span class="badge {STAGE[r.stage][0]}">{STAGE[r.stage][1]}</span>
      {#if r.stage === 'paused' && r.mode !== 'manual'}
        <button class="btn sm primary" onclick={() => send('/api/rollout/resume', 'POST', 'Rollout resumed')}>Resume</button>
      {:else if !['paused', 'done', 'idle'].includes(r.stage)}
        <button class="btn sm" onclick={() => send('/api/rollout/pause', 'POST', 'Rollout paused')} title="Nothing more goes out, and devices you started but that have not fetched it yet stay as they are. Resume follows the plan; for those devices press Start now again.">Pause</button>
      {/if}
      {#if pending && r.stage !== 'running'}<button class="btn sm" onclick={startNow}>Start now</button>{/if}
      <button class="btn sm" onclick={open}>Edit plan</button>
    {/if}
  </div>
  {#if res.error}
    <p class="error" style="margin:16px">{res.error}</p>
  {:else if r}
    <div class="steps">
      {#if Steps}<Steps {agents} onchange={res.reload} />{/if}
      <RolloutStep title="All devices" value={r.done} of={r.total} now={r.stage === 'waiting' || r.stage === 'running'}>
        {#if r.next_start}<div class="small"><b>next start {fmtTime(r.next_start)}</b></div>
        {:else if r.mode === 'at' && r.stage === 'idle' && pending}<div class="small"><b>The date in the plan was for an earlier version. Set a new one.</b></div>{/if}
        <div class="muted small">{whenText(r)}</div>
      </RolloutStep>
    </div>
  {:else}
    <div style="padding:16px"><div class="skel"></div></div>
  {/if}
  {#if macs}<div class="note muted small">{macs} Mac{macs === 1 ? ' is' : 's are'} not part of this. Macs update through the app or your MDM.</div>{/if}
</div>

{#if blocked.length}
  <div class="card">
    <div class="card-head"><h2>Will not update by themselves yet ({blocked.length})</h2></div>
    <div class="tablewrap"><table>
      <thead><tr><th><span class="th">Device</span></th><th><span class="th">Reason</span></th><th><span class="th">What to do</span></th><th><span class="th"></span></th></tr></thead>
      <tbody>
        {#each blocked as { a, why } (a.id)}
          <tr><td style="white-space:nowrap"><strong>{a.name}</strong></td><td class="nowrap"><span class="badge {why!.short === 'offline' ? '' : 'bad'}">{why!.short}</span></td><td class="small">{why!.what}</td>
            <td class="nowrap"><button class="btn sm ghost" onclick={() => onshow(a)}>Open device</button></td></tr>
        {/each}
      </tbody>
    </table></div>
  </div>
{/if}

{#if edit}
  <Modal title="Rollout plan" subtitle="When a new agent program goes out to the Windows and Linux devices." wide onclose={() => (edit = null)}>
    <form id="plan-form" onsubmit={save}>
      <div class="field"><span class="lbl">When</span>
        <div class="seg">
          {#each MODES as [v, l]}
            <button type="button" class:on={edit.mode === v} aria-pressed={edit.mode === v} onclick={() => (edit!.mode = v)}>{l}</button>
          {/each}
        </div>
      </div>
      {#if edit.mode === 'window'}
        <div class="field"><span class="lbl">Days</span>
          <div class="seg">{#each DAYS as d, i}<button type="button" class:on={edit.days.includes(i + 1)} aria-pressed={edit.days.includes(i + 1)} onclick={() => toggleDay(i + 1)}>{d}</button>{/each}</div>
          {#if edit.from > edit.to}<div class="hint">The window ends on the following day. It counts for the day it starts on.</div>{/if}
        </div>
        <div class="row">
          <div class="field"><label for="rf">From</label><input id="rf" type="time" bind:value={edit.from} required /></div>
          <div class="field"><label for="rt">To</label><input id="rt" type="time" bind:value={edit.to} required /></div>
          <div class="field"><span class="lbl">Time zone</span><div class="tz mono">{r?.timezone}</div></div>
        </div>
        <div class="hint">The time zone is under Settings → General.</div>
      {:else if edit.mode === 'at'}
        <div class="field" style="max-width:280px"><label for="rs">Start ({r?.timezone})</label><input id="rs" type="datetime-local" bind:value={edit.start_local} required /></div>
        <div class="hint">Covers what is on this server by then. A version fetched later waits until you set a new time.</div>
      {:else if edit.mode === 'now'}
        <div class="hint">Every new version reaches the devices within about half a minute, without anybody confirming it.</div>
      {:else}
        <div class="hint">Nothing goes out until you press "Start now" here or "Update now" on a device.</div>
      {/if}
      <div class="sum"><b>In short:</b> devices update {whenText(edit)}.</div>
    </form>
    {#snippet actions()}
      <button type="button" class="btn" onclick={() => (edit = null)}>Cancel</button>
      <button type="submit" form="plan-form" class="btn primary" disabled={edit!.mode === 'window' && !edit!.days.length}>Save plan</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .card { margin-bottom: 18px; }
  .steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 1px; background: var(--border); }
  .note { padding: 10px 18px; border-top: var(--rule); }
  .lbl { display: block; font-size: 10.5px; color: var(--muted); margin-bottom: 5px; font-weight: 700; font-family: var(--font-mono); text-transform: uppercase; letter-spacing: 0.11em; }
  .tz { padding: 7px 0; }
  input[type=time], input[type=datetime-local] { border: 1px solid var(--border-strong); background: var(--panel); border-radius: var(--radius-sm); padding: 6px 10px; }
  .sum { background: var(--accent-2); border-left: 3px solid var(--accent); padding: 9px 12px; font-size: 12.5px; margin-top: 14px; }
</style>
