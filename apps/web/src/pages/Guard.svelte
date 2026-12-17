<script lang="ts">
  import { resource } from '../lib/resource.svelte';
  import { api } from '../lib/api';
  import { notify } from '../lib/session.svelte';
  import { ask } from '../lib/confirm.svelte';
  import { BUILT_IN, RULES, cleaned, entries, guardState, profileRules, savedRule, type TextRule, type GuardAssigned, type GuardHost, type GuardProfile, type GuardView } from '../lib/guard';
  import Modal from '../lib/Modal.svelte';
  import Icon from '../lib/Icon.svelte';
  import PageHead from '../lib/PageHead.svelte';

  const res = resource(() => api<GuardView>('/api/guard'), { poll: 10000 });
  const hosts = $derived(res.data?.hosts ?? []);
  const own = $derived(res.data?.profiles ?? {});
  const names = $derived([...Object.keys(BUILT_IN), ...Object.keys(own)]);

  /// What was chosen and not saved yet, by agent: a poll must not take it away.
  let drafts = $state<Record<string, GuardAssigned>>({});
  const chosen = (h: GuardHost) => drafts[h.agent_id] ?? h.assigned;

  function choose(h: GuardHost, route: string | null, name: string) {
    const a = chosen(h);
    drafts[h.agent_id] = route === null ? { ...a, default: name || undefined } : { ...a, routes: { ...a.routes, [route]: name } };
  }

  async function assign(h: GuardHost) {
    try {
      await api(`/api/guard/hosts/${h.agent_id}`, { method: 'PUT', body: cleaned(chosen(h), h) });
      delete drafts[h.agent_id];
      notify('Saved. In force within a minute.');
      res.reload();
    } catch (err) { notify((err as Error).message, true); }
  }

  const usedBy = (name: string) => [
    ...hosts.flatMap((h) => [
      ...(h.assigned.default === name ? [`${h.name}: all others`] : []),
      ...Object.entries(h.assigned.routes).filter(([, p]) => p === name).map(([r]) => `${h.name}: ${r}`),
    ]),
    ...Object.entries(own).filter(([, p]) => p.extends === name).map(([n]) => `profile ${n}`),
  ];
  const modeLabel = (m?: string | null) => (m === 'block' ? 'Block' : m === 'flag' ? 'Report' : 'As on the host');

  let editing = $state<{ name: string; isNew: boolean; extends: string; mode: string; trust: boolean; allow: string; deny: string; models: string; hosts: string; tokens: number | null; rate: number | null; report: string[]; more: string; text: TextRule[]; original: TextRule[] } | null>(null);
  let error = $state('');
  const lines = (l?: string[]) => (l ?? []).join('\n');

  function edit(name: string, p: GuardProfile, isNew: boolean) {
    const known = RULES.map(([r]) => r);
    error = '';
    editing = {
      name, isNew, extends: p.extends ?? '', mode: p.mode ?? '', trust: p.trust_user ?? false,
      allow: lines(p.tool_allowlist), deny: lines(p.tool_denylist), models: lines(p.models), hosts: lines(p.upload_hosts),
      tokens: p.max_tokens ?? null, rate: p.rate ?? null,
      text: (p.text_rules ?? []).map((r) => ({ ...r, action: isNew ? 'flag' : r.action })),
      original: isNew ? [] : (p.text_rules ?? []),
      report: (p.report_only_rules ?? []).filter((r) => known.includes(r)),
      more: lines(p.report_only_rules?.filter((r) => !known.includes(r))),
    };
  }

  /// Rules the profile below already only reports: lists add up, so they
  /// cannot be taken back here.
  const parent = $derived(profileRules(own, editing?.extends ?? ''));
  const inherited = $derived(parent.report);
  const exceptions = $derived(new Set([...inherited, ...entries(editing?.more ?? '')]));

  async function save(e: Event) {
    e.preventDefault();
    if (!editing) return;
    const f = editing;
    const body: GuardProfile = {
      extends: f.extends || undefined, mode: (f.mode || undefined) as GuardProfile['mode'], trust_user: f.trust || undefined,
      max_tokens: f.tokens || undefined, rate: f.rate || undefined,
      tool_allowlist: entries(f.allow), tool_denylist: entries(f.deny), models: entries(f.models), upload_hosts: entries(f.hosts),
      report_only_rules: [...f.report, ...entries(f.more)],
      text_rules: f.text.map((r) => ({ ...r, action: savedRule(r, f.original) ? r.action : 'flag' })),
    };
    try {
      await api(`/api/guard/profiles/${encodeURIComponent(f.name.trim())}`, { method: f.isNew ? 'POST' : 'PUT', body });
      notify('Profile saved');
      editing = null;
      res.reload();
    } catch (err) { error = (err as Error).message; }
  }

  async function remove(name: string) {
    if (!(await ask({ title: 'Delete profile', body: `"${name}" is deleted.`, detail: 'No route uses it.', confirmLabel: 'Delete', danger: true }))) return;
    try { await api(`/api/guard/profiles/${encodeURIComponent(name)}`, { method: 'DELETE' }); notify('Profile deleted'); res.reload(); } catch (err) { notify((err as Error).message, true); }
  }
</script>

<PageHead title="Guard">
  {#snippet actions()}
    <button class="btn primary" onclick={() => edit('', { extends: 'assistant' }, true)}><Icon name="plus" size={15} /> New profile</button>
  {/snippet}
</PageHead>

{#if res.loading}
  <div class="card pad stack">{#each Array(4) as _}<div class="skel"></div>{/each}</div>
{:else if res.error && !res.data}
  <div class="card pad"><p class="error">{res.error}</p></div>
{:else}
  <div class="stack">
    {#if res.error}<p class="error" role="alert">{res.error}</p>{/if}
    {#each hosts as h (h.agent_id)}
      {@const state = guardState(h)}
      {@const locked = !h.status?.managed}
      <div class="card">
        <div class="toolbar" style="padding:14px 16px 0">
          <strong>{h.name}</strong>
          <span class="badge {state.tone}"><span class="dot"></span> {state.label}</span>
          <span class="spacer"></span>
          {#if drafts[h.agent_id]}
            <button class="btn sm" onclick={() => delete drafts[h.agent_id]}>Cancel</button>
            <button class="btn sm primary" onclick={() => assign(h)}>Save</button>
          {/if}
        </div>
        {#if state.detail}<p class="muted small" style="padding:0 16px;margin:6px 0 10px">{state.detail}</p>{/if}
        <div class="tablewrap">
          <table>
            <thead><tr><th><span class="th">Route</span></th><th><span class="th">Profile</span></th><th><span class="th">Running now</span></th></tr></thead>
            <tbody>
              {#each [...(h.status?.routes ?? []).filter((r) => r.route !== null).map((r) => ({ ...r, label: `/${r.route}` })), { route: null, label: 'All others', profile: null, mode: null, ...h.status?.routes.find((r) => r.route === null) }] as r (r.route)}
                {@const value = (r.route === null ? chosen(h).default : chosen(h).routes[r.route]) ?? ''}
                <tr>
                  <td class="mono">{r.label}</td>
                  <td>
                    <select aria-label="Profile of {r.label} on {h.name}" {value} disabled={locked} onchange={(e) => choose(h, r.route, e.currentTarget.value)}>
                      <option value="">{r.route === null ? 'As on the host (.env)' : 'Not set here'}</option>
                      {#each names as n}<option value={n}>{n}</option>{/each}
                    </select>
                  </td>
                  <td>
                    {#if r.mode}{r.profile ?? 'no profile'} <span class="badge" class:ok={r.mode === 'block'}>{modeLabel(r.mode)}</span>
                    {:else}<span class="muted">–</span>{/if}
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
        <p class="hint" style="padding:0 16px 12px">Not set here: what the guard's <code>.env</code> says about the route, or else the profile of “All others”.</p>
      </div>
    {:else}
      <div class="card"><div class="empty">
        <span class="ico"><Icon name="shield" size={26} /></span>
        <b>No guard yet</b>
        <span>A machine appears here once dlprevent-guard and the DLPrevent Linux agent run on it, both up to date.</span>
      </div></div>
    {/each}

    <div class="card">
      <div class="toolbar" style="padding:14px 16px 0"><strong>Profiles</strong></div>
      <div class="tablewrap">
        <table>
          <thead><tr><th><span class="th">Name</span></th><th><span class="th">Built on</span></th><th><span class="th">Findings</span></th><th><span class="th">Used by</span></th><th><span class="th"></span></th></tr></thead>
          <tbody>
            {#each Object.entries(BUILT_IN) as [name, what]}
              <tr>
                <td><strong>{name}</strong><div class="cell-2" style="white-space:normal">{what}</div></td>
                <td><span class="badge">built in</span></td>
                <td>{modeLabel()}</td>
                <td class="small">{usedBy(name).join(', ') || '–'}</td>
                <td class="nowrap"><button class="btn sm ghost" onclick={() => edit('', { extends: name }, true)} title="New profile from {name}" aria-label="New profile from {name}"><Icon name="copy" size={14} /></button></td>
              </tr>
            {/each}
            {#each Object.entries(own) as [name, p] (name)}
              <tr>
                <td><strong>{name}</strong>
                  <div class="cell-2">{[
                    p.tool_allowlist?.length && `${p.tool_allowlist.length} allowed`, p.tool_denylist?.length && `${p.tool_denylist.length} denied`,
                    p.text_rules?.length && `${p.text_rules.length} text rules`,
                    p.report_only_rules?.length && `${p.report_only_rules.length} only reported`, p.models?.length && `models: ${p.models.join(', ')}`, p.rate && `${p.rate} requests a minute`,
                  ].filter(Boolean).join(' · ')}</div></td>
                <td>{p.extends ?? '–'}</td>
                <td><span class="badge" class:ok={p.mode === 'block'}>{modeLabel(p.mode)}</span></td>
                <td class="small">{usedBy(name).join(', ') || '–'}</td>
                <td class="nowrap">
                  <button class="btn sm ghost" onclick={() => edit(name, p, false)} title="Edit" aria-label="Edit {name}"><Icon name="edit" size={14} /></button>
                  <button class="btn sm ghost" onclick={() => edit('', p, true)} title="Copy" aria-label="Copy {name}"><Icon name="copy" size={14} /></button>
                  <button class="btn sm ghost danger" onclick={() => remove(name)} disabled={usedBy(name).length > 0} title={usedBy(name).length ? 'Still in use' : 'Delete'} aria-label="Delete {name}"><Icon name="trash" size={14} /></button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  </div>
{/if}

{#if editing}
  <Modal wide title={editing.isNew ? 'New profile' : `Edit ${editing.name}`} subtitle="What an agent behind the guard may do." onclose={() => (editing = null)}>
    <form id="guard-form" onsubmit={save}>
      <fieldset class="fset">
        <legend>Profile</legend>
        <div class="row">
          <div class="field"><label for="gn">Name</label><input id="gn" type="text" bind:value={editing.name} disabled={!editing.isNew} required maxlength="64" pattern="[A-Za-z0-9_\-]+" placeholder="homelab" />
            <div class="hint">Letters, digits, - and _.</div></div>
          <div class="field"><label for="ge">Built on</label>
            <select id="ge" bind:value={editing.extends}>
              <option value="">Nothing</option>
              {#each names.filter((n) => n !== editing?.name) as n}<option value={n}>{n}</option>{/each}
            </select>
            <div class="hint">{BUILT_IN[editing.extends] ?? (editing.extends ? 'Lists below add to its lists.' : 'Every tool is allowed unless you list some below.')}</div></div>
        </div>
        <div class="seg" role="group" aria-label="What happens with a finding">
          {#each [['', 'As on the host'], ['flag', 'Report'], ['block', 'Block']] as [m, label]}
            <button type="button" class:on={editing.mode === m} aria-pressed={editing.mode === m} onclick={() => { if (editing) editing.mode = m; }}>{label}</button>
          {/each}
        </div>
        <div class="hint">Start with Report, read the alerts for a few days, then switch to Block.</div>
      </fieldset>

      <fieldset class="fset">
        <legend>Tools</legend>
        <div class="row">
          <div class="field"><label for="ga">Allowed as well</label><textarea id="ga" class="mono" rows="4" bind:value={editing.allow} placeholder="mcp__github__*"></textarea></div>
          <div class="field"><label for="gd">Denied</label><textarea id="gd" class="mono" rows="4" bind:value={editing.deny} placeholder="mcp__*__delete_*"></textarea></div>
        </div>
        <div class="hint">One per line, <code>*</code> stands for anything. Denied always wins.</div>
      </fieldset>

      <fieldset class="fset">
        <legend>Text rules</legend>
        <div class="hint">Matches part of the text, ignoring case. Punctuation is literal. Input includes tool results, output includes tool calls. Use a descriptive name for alerts. Keep secrets out of both fields.</div>
        {#each parent.text as r}
          <div class="small" style="margin-top:8px"><b>{r.name}</b> · {r.direction} · {exceptions.has(`text:${r.name}`) ? 'Report' : modeLabel(r.action)} · inherited from {editing.extends}</div>
        {/each}
        {#each editing.text as r, i}
          {@const saved = savedRule(r, editing.original)}
          {@const excepted = exceptions.has(`text:${r.name}`)}
          <div class="text-rule">
            <div class="row">
              <div class="field"><label for="rn-{i}">Rule name</label><input id="rn-{i}" type="text" required maxlength="64" pattern="[A-Za-z0-9_\-]+" placeholder="project-name" bind:value={r.name} /></div>
              <div class="field" style="flex:2"><label for="rt-{i}">Text to match</label><input id="rt-{i}" type="text" required maxlength="200" placeholder="Project Blue" bind:value={r.text} /></div>
            </div>
            <div class="toolbar" style="margin-bottom:0">
              <select aria-label="Direction of rule {i+1}" bind:value={r.direction}>
                <option value="both">Input and output</option><option value="input">Input</option><option value="output">Output</option>
              </select>
              <select aria-label="Action of rule {i+1}" disabled={!saved || excepted} value={saved && !excepted ? r.action : 'flag'}
                onchange={(e) => r.action = e.currentTarget.value as TextRule['action']}>
                <option value="flag">Report</option><option value="block">Block</option>
              </select>
              <span class="spacer"></span>
              <button type="button" class="btn sm ghost danger" aria-label="Remove rule {i+1}" onclick={() => editing?.text.splice(i, 1)}><Icon name="trash" size={14} /> Remove</button>
            </div>
            {#if excepted}<div class="hint">An exception under “Rules that only report” keeps this rule in Report.</div>
            {:else if !saved}<div class="hint">Save first, then reopen the profile to enable blocking.</div>{/if}
          </div>
        {/each}
        <div class="toolbar" style="margin:12px 0 0">
          <button type="button" class="btn sm" disabled={editing.text.length + parent.text.length >= 32}
            onclick={() => editing?.text.push({ name: '', text: '', direction: 'both', action: 'flag' })}><Icon name="plus" size={14} /> Add text rule</button>
          <span class="muted small">{editing.text.length + parent.text.length} / 32</span>
        </div>
        <div class="hint">New and edited rules start in Report. Blocking also requires the profile to run in Block mode.</div>
      </fieldset>

      <fieldset class="fset">
        <legend>Rules that only report</legend>
        <div class="hint" style="margin:0 0 10px">A ticked rule never blocks with this profile, it only raises an alert.</div>
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:8px">
          {#each RULES as [rule, what]}
            {#if inherited.has(rule)}
              <label class="check"><input type="checkbox" checked disabled /><span class="t"><b>{what}</b><span>Set in {editing.extends}</span></span></label>
            {:else}
              <label class="check"><input type="checkbox" value={rule} bind:group={editing.report} /><span class="t"><b>{what}</b><span class="mono">{rule}</span></span></label>
            {/if}
          {/each}
        </div>
        <div class="field" style="margin-top:12px"><label for="gm">Other rules</label><textarea id="gm" class="mono" rows="2" bind:value={editing.more} placeholder="ignore_prior_instructions"></textarea>
          <div class="hint">By the name the alert shows, one per line.</div></div>
      </fieldset>

      <fieldset class="fset">
        <legend>Limits</legend>
        <div class="row">
          <div class="field"><label for="gr">Requests a minute</label><input id="gr" type="number" min="1" max="4000000000" bind:value={editing.rate} placeholder="no limit here" /></div>
          <div class="field"><label for="gt">Tokens an answer</label><input id="gt" type="number" min="1" max="4000000000" bind:value={editing.tokens} placeholder="no limit here" /></div>
        </div>
        <div class="row">
          <div class="field"><label for="gmo">Models</label><textarea id="gmo" class="mono" rows="2" bind:value={editing.models} placeholder="deepseek-*"></textarea><div class="hint">Empty: as below or on the host.</div></div>
          <div class="field"><label for="gh">Hosts it may upload to</label><textarea id="gh" class="mono" rows="2" bind:value={editing.hosts} placeholder="*.example.ch"></textarea><div class="hint">An upload there is reported, not blocked.</div></div>
        </div>
        <label class="check"><input type="checkbox" bind:checked={editing.trust} />
          <span class="t"><b>Trust what the user types</b><span>Only if nobody but you can write to the agent. Reported, never blocked.</span></span></label>
      </fieldset>
      {#if error}<p class="error" role="alert" style="margin:12px 0 0">{error}</p>{/if}
    </form>
    {#snippet actions()}
      <button type="button" class="btn" onclick={() => (editing = null)}>Cancel</button>
      <button type="submit" form="guard-form" class="btn primary">Save</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .text-rule { margin-top: 12px; padding: 12px; border: var(--rule); border-radius: 8px; }
  .text-rule .field { margin-bottom: 8px; }
  @media (max-width: 540px) { .text-rule .row { display: block; } }
</style>
