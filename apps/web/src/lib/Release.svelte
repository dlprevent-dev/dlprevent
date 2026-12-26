<script lang="ts">
  import { api, fmtTime, releasedUntil } from './api';
  import Modal from './Modal.svelte';
  import { notify } from './session.svelte';
  import type { Agent } from './types';
  let { agent, onclose, onchange }: { agent: Agent; onclose: () => void; onchange: () => void } = $props();

  let reason = $state('');
  let minutes = $state(30);
  let code = $state('');
  let busy = $state(false);
  const until = $derived(releasedUntil(agent));
  const windows = $derived(agent.kind.startsWith('windows'));
  const command = $derived(windows ? `deelpe-winagent service unlock --code ${code}` : `sudo deelpe protection unlock --code ${code}`);

  async function run(what: () => Promise<void>) {
    busy = true;
    try { await what(); } catch (e) { notify((e as Error).message, true); } finally { busy = false; }
  }
  const start = () => run(async () => {
    await api(`/api/agents/${agent.id}/maintenance`, { method: 'POST', body: { minutes, reason } });
    notify('Released — the device lets go on its next report'); onchange(); onclose();
  });
  const end = () => run(async () => {
    await api(`/api/agents/${agent.id}/maintenance`, { method: 'DELETE' });
    notify('Maintenance ended — the device locks on its next report'); onchange(); onclose();
  });
  const show = () => run(async () => {
    code = (await api<{ code: string }>(`/api/agents/${agent.id}/release-code`, { method: 'POST', body: { reason } })).code;
  });
</script>

<Modal title="Release {agent.name}" subtitle="While it is released, the agent can be stopped, replaced and removed without an alert." {onclose}>
  {#if until}
    <p>In maintenance until <b>{fmtTime(until)}</b>.</p>
    <button class="btn" disabled={busy} onclick={end}>End now</button>
  {:else if code}
    <p>On the device, as administrator. It works once, for 30 minutes, also without a connection:</p>
    <pre class="detail">{command}</pre>
    <p class="muted small">Looking at the code was logged with your name. The device gets a new one after it is used, or a day after it was shown.</p>
  {:else}
    <form id="release-form" onsubmit={(e) => { e.preventDefault(); start(); }}>
      <label class="field"><span>Reason, for the audit log</span>
        <input bind:value={reason} required maxlength="200" placeholder="Ticket or planned work" /></label>
      <label class="field"><span>Duration</span>
        <select bind:value={minutes}>
          <option value={30}>30 minutes</option><option value={60}>1 hour</option><option value={240}>4 hours</option><option value={1440}>24 hours</option>
        </select></label>
    </form>
    {#if !agent.online}<p class="muted">This device is offline and will not hear of the release. Use its one-time code instead.</p>{/if}
  {/if}
  {#snippet actions()}
    <button type="button" class="btn" onclick={onclose}>Close</button>
    {#if !until && !code}
      <button type="button" class="btn" class:primary={!agent.online} disabled={busy || !reason.trim()} onclick={show}>Show one-time code</button>
      <button type="submit" form="release-form" class="btn" class:primary={agent.online} disabled={busy || !reason.trim()}>Start maintenance</button>
    {/if}
  {/snippet}
</Modal>
