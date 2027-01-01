<script lang="ts">
  import { api, fmtBytes, fmtTime, fmtUtc, tzName } from '../lib/api';
  import { ask } from '../lib/confirm.svelte';
  import { resource } from '../lib/resource.svelte';
  import { notify, isAdmin } from '../lib/session.svelte';
  import Icon from '../lib/Icon.svelte';
  import PageHead from '../lib/PageHead.svelte';
  import { pick } from '../lib/pick';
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

  const key = (r: Entry) => r.agent_id + '/' + r.entry_id;
  const ready = (r: Entry) => r.present && !r.revoked && !r.pending;
  let picked = $state<Set<string>>(new Set());
  // For range selection with the shift key.
  let anchor: string | null = null;
  const admin = $derived(isAdmin());
  const open = $derived(admin ? rows.filter(ready) : []);
  // Only what is on screen: a tick hidden by the search must not be deleted
  // along with the visible ones.
  const chosen = $derived(open.filter((r) => picked.has(key(r))));
  const allPicked = $derived(open.length > 0 && chosen.length === open.length);

  function toggle(r: Entry, e: MouseEvent) {
    picked = pick(picked, open.map(key), key(r), e.shiftKey ? anchor : null);
    anchor = key(r);
  }

  function toggleAll() {
    picked = allPicked ? new Set() : new Set(open.map(key));
    anchor = null;
  }

  async function request(targets: Entry[], action: Action) {
    const restore = action === 'restore';
    const one = targets.length === 1 ? targets[0] : null;
    const listed = targets.slice(0, 5).map((r) => r.agent + ': ' + r.metadata.original);
    if (targets.length > 5) listed.push('and ' + (targets.length - 5) + ' more');
    const what = one ? 'this copy' : targets.length + ' copies';
    if (!await ask({
      title: restore ? `Restore ${what}?` : `Permanently delete ${what}?`,
      body: one ? one.agent + '\n' + one.metadata.original + '\nEntry ' + one.entry_id : listed.join('\n'),
      detail: restore
        ? 'At the next check-in the agent will restore each file to its original path and keep the quarantine copy. Existing files are never overwritten.'
        : 'At the next check-in the agent will permanently delete only the quarantine copy. Any restored file stays in place. This cannot be undone.',
      confirmLabel: restore ? 'Restore' : 'Permanently delete',
      danger: !restore,
    })) return;
    busy = true;
    let failed = 0, reason = '';
    // ponytail: one request per copy, each with its own revision check and
    // audit entry. A bulk endpoint if anyone clears thousands at once.
    for (const r of targets) {
      try {
        await api('/api/quarantine/' + key(r), { method: 'POST', body: { revision: r.revision, action } });
      } catch (e) {
        failed++;
        reason ||= (e as Error).message;
      }
    }
    const verb = restore ? 'Restore' : 'Deletion';
    if (failed) notify(one ? reason : `${verb} queued for ${targets.length - failed} of ${targets.length} copies. ${reason}`, true);
    else notify(`${verb} queued for ${one ? one.agent : targets.length + ' copies'}`);
    const next = new Set(picked);
    for (const r of targets) next.delete(key(r));
    picked = next;
    await inventory.reload();
    busy = false;
  }
</script>

<PageHead title="Quarantine">
  {#snippet actions()}
    <button class="btn" onclick={inventory.reload}><Icon name="refresh" />Refresh</button>
  {/snippet}
</PageHead>
<p class="muted intro">Files stay on their agents. Offline agents pick up queued actions when they reconnect. {#if admin}See the <a href="/audit">audit log</a> for completed actions.{/if}</p>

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
  {#if chosen.length > 0}
    <span class="badge accent">{chosen.length} selected</span>
    <button class="btn sm" disabled={busy || !!inventory.error} onclick={() => request(chosen, 'restore')}>Restore selected</button>
    <button class="btn sm danger" disabled={busy || !!inventory.error} onclick={() => request(chosen, 'delete')}>Permanently delete selected</button>
    <button class="btn ghost sm" onclick={() => (picked = new Set())}>Clear selection</button>
  {/if}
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
          {#if admin}<th class="pick"><input type="checkbox" checked={allPicked} onchange={toggleAll} disabled={open.length === 0}
            title="Select every copy listed" aria-label="Select every copy listed" /></th>{/if}
          {#each ['Original path', 'Agent', 'Owner', 'Quarantined (' + tzName() + ')', 'Status', ...(admin ? ['Actions'] : [])] as title}
            <th><span class="th">{title}</span></th>
          {/each}
        </tr></thead>
        <tbody>
          {#each rows as r (key(r))}
            {@const m = r.metadata}
            <tr class:picked={ready(r) && picked.has(key(r))}>
              {#if admin}<td class="pick">
                {#if ready(r)}
                  <input type="checkbox" checked={picked.has(key(r))} onclick={(e) => toggle(r, e)}
                    aria-label="Select {m.original} on {r.agent}" title="Shift-click selects a range" />
                {/if}
              </td>{/if}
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
              {#if admin}<td>
                {#if r.revoked || !r.present}
                  <span class="muted">{r.revoked ? 'Agent revoked' : 'Entry unavailable'}</span>
                {:else}
                  <div class="controls">
                    <button class="btn sm" disabled={busy || !!r.pending || !!inventory.error} onclick={() => request([r], 'restore')}>Restore</button>
                    <button class="btn sm danger" disabled={busy || !!r.pending || !!inventory.error} onclick={() => request([r], 'delete')}>Permanently delete</button>
                  </div>
                {/if}
              </td>{/if}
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
  td:nth-child(3) { width: 17%; }
  .path bdi { white-space: pre-wrap; }
  .meta { margin-top: 5px; font-size: 12px; color: var(--muted); }
  .controls { display: flex; flex-wrap: wrap; gap: 6px; }
  @media (max-width: 800px) {
    th:not(.pick) { display: none; }
    tr { display: grid; grid-template-columns: 30px 1fr 1fr; border-bottom: var(--rule); padding: 8px; }
    tr.picked { background: var(--accent-2); }
    td { border: 0; min-width: 0; padding: 6px; }
    td:nth-child(3) { width: auto; }
    .path, td:last-child { width: auto; grid-column: 2 / -1; }
    td.pick { grid-row: 1 / span 4; }
    .owner::before { content: 'Owner '; }
    td:nth-child(5)::before { content: 'Quarantined '; }
  }
</style>
