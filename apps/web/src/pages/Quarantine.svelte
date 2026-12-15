<script lang="ts">
  import { api, fmtBytes, fmtTime, fmtUtc, tzName } from '../lib/api';
  import { ask } from '../lib/confirm.svelte';
  import { resource } from '../lib/resource.svelte';
  import { notify } from '../lib/session.svelte';
  import Icon from '../lib/Icon.svelte';
  import PageHead from '../lib/PageHead.svelte';
  import SearchBox from '../lib/SearchBox.svelte';

  type Action = 'restore' | 'delete';
  type Entry = {
    kind: 'linux' | 'windows_client'; agent_id: string; agent: string; last_seen: string | null; revoked: boolean;
    entry_id: string; revision: string; present: boolean; alert: number | null;
    metadata: { original: string; uid: number; gid: number; owner_sid?: string; quarantined_at: string; size: number };
    pending: Action | null; requested_by: string | null; requested_at: string | null;
    result: 'failed' | 'restored' | null; message: string | null;
  };

  const inventory = resource(() => api<Entry[]>('/api/quarantine'), { poll: 5000 });
  let search = $state('');
  let filter = $state('');
  let busy = $state(false);
  const rows = $derived((inventory.data ?? []).filter((r) => {
    const text = [r.metadata.original, r.agent, r.entry_id, r.alert, r.metadata.owner_sid ?? [r.metadata.uid, r.metadata.gid].join(" ")].join(' ');
    return text.toLowerCase().includes(search.trim().toLowerCase())
      && (!filter || (r.pending ? 'queued' : r.result ?? 'held') === filter);
  }));

  async function request(row: Entry, action: Action) {
    const restore = action === 'restore';
    if (!await ask({
      title: restore ? 'Restore this copy?' : 'Permanently delete this copy?',
      body: row.agent + '\n' + row.metadata.original + '\nEntry ' + row.entry_id,
      detail: restore
        ? 'At the next check-in the agent will restore the file to its original path and keep the quarantine copy. Existing files are never overwritten.'
        : 'At the next check-in the agent will permanently delete only the quarantine copy. Any restored file stays in place. This cannot be undone.',
      confirmLabel: restore ? 'Restore' : 'Permanently delete',
      danger: !restore,
    })) return;
    busy = true;
    try {
      await api('/api/quarantine/' + row.agent_id + '/' + row.entry_id, {
        method: 'POST', body: { revision: row.revision, action },
      });
      notify((restore ? 'Restore' : 'Deletion') + ' queued for ' + row.agent);
    } catch (e) {
      notify((e as Error).message, true);
    } finally {
      await inventory.reload();
      busy = false;
    }
  }
</script>

<PageHead title="Quarantine">
  {#snippet actions()}
    <button class="btn" onclick={inventory.reload}><Icon name="refresh" />Refresh</button>
  {/snippet}
</PageHead>
<p class="muted intro">Files stay on their agents. Offline agents pick up queued actions when they reconnect. See the <a href="/audit">audit log</a> for completed actions.</p>

<div class="toolbar">
  <SearchBox bind:value={search} placeholder="Path, agent, owner or alert…" />
  <select bind:value={filter} aria-label="Status">
    <option value="">Any status</option>
    <option value="held">Quarantined</option>
    <option value="queued">Queued</option>
    <option value="restored">Restored</option>
    <option value="failed">Failed</option>
  </select>
  <span class="spacer"></span>
  <span class="muted small" aria-live="polite">{rows.length} {rows.length === 1 ? 'entry' : 'entries'}</span>
</div>

{#if inventory.error}<p class="error">{inventory.error}</p>{/if}
<div class="card">
  {#if inventory.loading}
    <div class="stack" style="padding:16px">{#each Array(4) as _}<div class="skel"></div>{/each}</div>
  {:else if rows.length === 0 && !inventory.error}
    <div class="empty">
      <span class="ico"><Icon name="quarantine" size={26} /></span>
      {#if search || filter}
        <b>No matching copies</b><button class="btn sm" onclick={() => { search = ''; filter = ''; }}>Clear filters</button>
      {:else}
        <b>No quarantined copies reported</b>
        <span>Updated Linux and Windows workstation agents report retained copies at check-in. Configure copy actions in <a href="/rules">Rules</a>.</span>
      {/if}
    </div>
  {:else}
    <div class="tablewrap">
      <table>
        <thead><tr>
          {#each ['Original path', 'Agent', 'Owner', 'Quarantined (' + tzName() + ')', 'Status', 'Actions'] as title}
            <th><span class="th">{title}</span></th>
          {/each}
        </tr></thead>
        <tbody>
          {#each rows as r (r.agent_id + '/' + r.entry_id)}
            {@const m = r.metadata}
            <tr>
              <td class="path">
                <bdi class="mono">{m.original}</bdi>
                <div class="meta">
                  {#if r.alert}<a href={'/alerts?alert=' + r.alert}>Alert #{r.alert}</a>
                  {:else}Local alert #{r.entry_id.split('-')[0]}{/if}
                  · {fmtBytes(m.size)}
                </div>
              </td>
              <td><strong>{r.agent}</strong>
                <div class="meta">{r.kind === 'windows_client' ? 'Windows' : 'Linux'}</div>
                <div class="meta">{r.revoked ? 'Revoked' : r.last_seen ? 'Seen ' + fmtTime(r.last_seen) : 'No check-in'}</div>
              </td>
              <td class="mono owner">{#if m.owner_sid}{m.owner_sid}{:else}UID {m.uid} · GID {m.gid}{/if}</td>
              <td title={fmtUtc(m.quarantined_at)}>{fmtTime(m.quarantined_at)}</td>
              <td>
                {#if r.pending}
                  <span class="badge warn">{r.pending === 'restore' ? 'Restore' : 'Deletion'} queued</span>
                  <div class="meta">{r.requested_by}{r.requested_at ? ' · ' + fmtTime(r.requested_at) : ''}</div>
                {:else if r.result === 'failed'}
                  <span class="badge bad">Failed</span><div class="meta">{r.message}</div>
                {:else if r.result === 'restored'}
                  <span class="badge ok">Restored</span><div class="meta">Copy retained</div>
                {:else}
                  <span class="badge accent">Quarantined</span>
                {/if}
              </td>
              <td>
                {#if r.revoked || !r.present}
                  <span class="muted">{r.revoked ? 'Agent revoked' : 'Entry unavailable'}</span>
                {:else}
                  <div class="controls">
                    <button class="btn sm" disabled={busy || !!r.pending || !!inventory.error} onclick={() => request(r, 'restore')}>Restore</button>
                    <button class="btn sm danger" disabled={busy || !!r.pending || !!inventory.error} onclick={() => request(r, 'delete')}>Permanently delete</button>
                  </div>
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</div>

<style>
  .intro { margin: 0 0 18px; }
  td { vertical-align: top; overflow-wrap: anywhere; }
  .owner { max-width: 17em; font-size: 12px; }
  .path { min-width: 180px; width: 23%; }
  td:nth-child(2) { width: 17%; }
  .path bdi { white-space: pre-wrap; }
  .meta { margin-top: 5px; font-size: 12px; color: var(--muted); }
  .controls { display: flex; flex-wrap: wrap; gap: 6px; }
  @media (max-width: 800px) {
    thead { display: none; }
    tr { display: grid; grid-template-columns: 1fr 1fr; border-bottom: var(--rule); padding: 8px; }
    td { border: 0; min-width: 0; padding: 6px; }
    td:nth-child(2) { width: auto; }
    .path, td:last-child { width: auto; grid-column: 1 / -1; }
    .owner::before { content: 'Owner '; }
    td:nth-child(4)::before { content: 'Quarantined '; }
  }
</style>
