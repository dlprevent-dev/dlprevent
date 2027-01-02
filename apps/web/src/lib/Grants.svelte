<script lang="ts">
  import { api, fmtTime } from './api';
  import { ask } from './confirm.svelte';
  import { resource } from './resource.svelte';
  import { notify } from './session.svelte';
  import type { Agent, Grant, Rule } from './types';
  import Icon from './Icon.svelte';
  import Modal from './Modal.svelte';
  let { rules, agents, admin }: { rules: Rule[]; agents: Agent[]; admin: boolean } = $props();

  // Polled, so that an expired one leaves the list.
  const res = resource(() => api<Grant[]>('/api/grants'), { poll: 30_000 });
  const grants = $derived(res.data ?? []);
  const folders = $derived(rules.filter((r) => (r.strict || r.linux_guard) && r.enabled));
  /// Nothing leaves through a file server: the device that sends is meant.
  const devices = $derived(agents.filter((a) => !a.revoked_at && a.kind !== 'windows_server'));

  let form = $state<{ rule_id: string; agent_id: string; path: string; to: string; minutes: number; reason: string } | null>(null);
  let error = $state('');
  let busy = $state(false);

  function open() {
    form = { rule_id: folders[0]?.id ?? '', agent_id: devices[0]?.id ?? '', path: '', to: '', minutes: 60, reason: '' };
    error = '';
  }

  async function save(e: Event) {
    e.preventDefault();
    if (!form) return;
    const { to, ...rest } = form;
    busy = true;
    try {
      await api('/api/grants', { method: 'POST', body: { ...rest, destinations: to.split(/[\n,;]+/).map((d) => d.trim()).filter(Boolean) } });
      notify('Permission given');
      form = null;
      res.reload();
    } catch (err) { error = (err as Error).message; }
    finally { busy = false; }
  }

  async function end(g: Grant) {
    if (!(await ask({ title: 'End permission', body: `${g.agent_name} may no longer send ${g.path || 'this folder'} to ${g.destinations.join(', ')}.`, detail: 'The device learns of it with its next report. If it is offline, the permission lasts there until the time it was given for.', confirmLabel: 'End', danger: true }))) return;
    try { await api(`/api/grants/${g.id}`, { method: 'DELETE' }); notify('Permission ended'); } catch (err) { notify((err as Error).message, true); }
    res.reload();
  }
</script>

{#if folders.length || grants.length}
<div class="card" style="margin-top:18px">
  <div style="display:flex;gap:12px;align-items:center;padding:16px 16px 0">
    <b>Temporary permissions</b>
    {#if admin}<button class="btn sm" style="margin-left:auto" disabled={!folders.length || !devices.length} onclick={open}><Icon name="plus" size={14} /> New permission</button>{/if}
  </div>
  <p class="muted" style="padding:0 16px">For a while, one device may send a file or a folder out of a strict folder to the destinations you name. An SFTP client at one of these addresses also gets through the Linux open guard.</p>
  {#if res.error}
    <p class="error" style="padding:0 16px 16px">{res.error}</p>
  {:else if grants.length}
  <div class="tablewrap">
    <table>
      <thead><tr>{#each ['Device', 'What', 'May go to', 'Until', 'Reason', ''] as h}<th><span class="th">{h}</span></th>{/each}</tr></thead>
      <tbody>
        {#each grants as g (g.id)}
          <tr>
            <td><strong>{g.agent_name}</strong></td>
            <td class="mono">{g.path || 'the whole folder'}<div class="cell-2">{g.rule_name} · {g.rule_path}</div></td>
            <td class="mono">{g.destinations.join(', ')}</td>
            <td class="nowrap">{fmtTime(g.until)}</td>
            <td>{g.reason}<div class="cell-2">{g.created_by}</div></td>
            <td class="nowrap">{#if admin}<button class="btn sm ghost danger" onclick={() => end(g)}>End</button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  {:else if !res.loading}
    <p class="muted small" style="padding:0 16px 16px">None at the moment.</p>
  {/if}
</div>
{/if}

{#if form}
  <Modal title="New temporary permission" subtitle="It ends by itself, on a device that is offline too." onclose={() => (form = null)}>
    <form id="grant-form" onsubmit={save}>
      <div class="field"><label for="gr">Folder</label>
        <select id="gr" bind:value={form.rule_id}>{#each folders as r}<option value={r.id}>{r.name} ({r.path})</option>{/each}</select></div>
      <div class="field"><label for="ga">Device</label>
        <select id="ga" bind:value={form.agent_id}>{#each devices as a}<option value={a.id}>{a.name}</option>{/each}</select>
        <div class="hint">It needs agent 0.5.3 or newer, for SFTP through the Linux open guard 0.5.4. An older one keeps blocking.</div></div>
      <div class="field"><label for="gp">File or subfolder</label>
        <input id="gp" class="mono" type="text" bind:value={form.path} placeholder="Offers/plan.pdf" />
        <div class="hint">Within the folder above. Empty means <strong>the whole folder</strong>.</div></div>
      <div class="field"><label for="gt">May go to</label>
        <textarea id="gt" class="mono" rows="3" bind:value={form.to} placeholder="partner.example&#10;203.0.113.9:443" required></textarea>
        <div class="hint">One per line, as in the rule. Host names count for browser uploads on Windows only; everything else needs the IP or network. To let an SFTP client in, enter its address <strong>without a port</strong>. Copies to a USB stick or a network drive stay forbidden.</div></div>
      <div class="field"><label for="gm">For</label>
        <select id="gm" bind:value={form.minutes}>
          {#each [[15, '15 minutes'], [60, '1 hour'], [240, '4 hours'], [480, '8 hours'], [1440, '1 day'], [10080, '7 days']] as [m, label]}<option value={m}>{label}</option>{/each}
        </select></div>
      <div class="field"><label for="gw">Reason</label>
        <input id="gw" type="text" maxlength="200" bind:value={form.reason} required />
        <div class="hint">Goes into the audit log.</div></div>
      {#if error}<p class="error" style="margin:12px 0 0">{error}</p>{/if}
    </form>
    {#snippet actions()}
      <button type="button" class="btn" onclick={() => (form = null)}>Cancel</button>
      <button type="submit" form="grant-form" class="btn primary" disabled={busy}>Allow</button>
    {/snippet}
  </Modal>
{/if}
