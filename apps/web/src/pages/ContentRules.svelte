<script lang="ts">
  import { resource } from '../lib/resource.svelte';
  import { api } from '../lib/api';
  import { notify } from '../lib/session.svelte';
  import { createSort, sortRows, matches } from '../lib/sort.svelte';
  import { BUILTINS, describe, fromForm, toForm, type PatternForm } from '../lib/content';
  import type { ContentFinding, ContentRule } from '../lib/types';
  import Modal from '../lib/Modal.svelte';
  import Icon from '../lib/Icon.svelte';
  import PageHead from '../lib/PageHead.svelte';
  import SearchBox from '../lib/SearchBox.svelte';
  import SortHeader from '../lib/SortHeader.svelte';
  import { ask } from '../lib/confirm.svelte';

  const ACTIONS = { monitor: 'Monitor', alert: 'Alert', block: 'Block', quarantine: 'Quarantine' };
  const SEVERITIES = { low: 'Low', medium: 'Medium', high: 'High' };
  const EGRESS = { browser: 'Browser', copy: 'Copies' };

  let editing = $state<ContentRule | null>(null);
  let patterns = $state<PatternForm>(toForm([]));
  let error = $state('');
  let q = $state('');
  const sort = createSort('name');

  let text = $state('');
  let found = $state<ContentFinding[] | null>(null);
  let trying = $state(false);

  const res = resource(() => api<ContentRule[]>('/api/content-rules'));
  const rules = $derived(res.data ?? []);
  const egress = (r: ContentRule) => (r.applies_to.length ? r.applies_to.map((e) => EGRESS[e]).join(', ') : 'Everywhere');
  const view = $derived(sortRows(
    rules.filter((r) => matches(`${r.name} ${describe(r.patterns)} ${r.action} ${r.severity}`, q)),
    sort,
    (r, k) => ({ name: r.name, severity: Object.keys(SEVERITIES).indexOf(r.severity), action: Object.keys(ACTIONS).indexOf(r.action), enabled: r.enabled }[k]),
  ));

  function edit(r?: ContentRule) {
    editing = r ? { ...r, applies_to: [...r.applies_to] }
      : { id: '', name: '', enabled: true, severity: 'medium', action: 'alert', patterns: [], min_matches: 1, unscannable_matches: false, applies_to: [] };
    patterns = toForm(editing.patterns);
    error = '';
    text = '';
    found = null;
  }

  function body(): ContentRule {
    return { ...editing!, min_matches: editing!.min_matches || 1, patterns: fromForm(patterns) };
  }

  async function save(e: Event) {
    e.preventDefault();
    if (!editing) return;
    try {
      if (editing.id) await api(`/api/content-rules/${editing.id}`, { method: 'PUT', body: body() });
      else await api('/api/content-rules', { method: 'POST', body: body() });
      notify('Content rule saved');
      editing = null;
      res.reload();
    } catch (err) { error = (err as Error).message; }
  }

  /// The server runs the agents' own matcher: a regex behaves the same there.
  async function attempt() {
    trying = true;
    error = '';
    found = null;
    try { found = await api<ContentFinding[]>('/api/content-rules/test', { method: 'POST', body: { rule: body(), text } }); }
    catch (err) { error = (err as Error).message; }
    trying = false;
  }

  async function remove(r: ContentRule) {
    if (!(await ask({ title: 'Delete content rule', body: `Nothing is checked against "${r.name}" any more.`, detail: 'Agents drop the rule with their next report. Alerts it already produced stay.', confirmLabel: 'Delete', danger: true }))) return;
    try { await api(`/api/content-rules/${r.id}`, { method: 'DELETE' }); notify('Content rule deleted'); res.reload(); } catch (err) { notify((err as Error).message, true); }
  }
</script>

<PageHead title="Content rules">
  {#snippet actions()}
    <button class="btn primary" onclick={() => edit()}><Icon name="plus" size={15} /> New content rule</button>
  {/snippet}
</PageHead>

<div class="toolbar">
  <SearchBox bind:value={q} placeholder="Search name, pattern or action…" />
  <span class="spacer"></span>
  <span class="muted small">{view.length} of {rules.length}</span>
</div>

<div class="card">
  {#if res.loading}
    <div style="padding:16px" class="stack">{#each Array(4) as _}<div class="skel"></div>{/each}</div>
  {:else if res.error}
    <p class="error" style="padding:16px">{res.error}</p>
  {:else if view.length === 0}
    <div class="empty">
      <span class="ico"><Icon name="search" size={26} /></span>
      <b>{rules.length ? 'Nothing found' : 'No content rules yet'}</b>
      <span>{rules.length ? 'Try other words.' : 'A content rule says what sensitive data looks like. It is checked when a file or text is about to leave, wherever it came from.'}</span>
      {#if !rules.length}<button class="btn primary" onclick={() => edit()}><Icon name="plus" size={15} /> New content rule</button>{/if}
    </div>
  {:else}
  <div class="tablewrap">
    <table>
      <thead><tr>
        <SortHeader {sort} key="name" label="Name" />
        <th><span class="th">Looks for</span></th>
        <SortHeader {sort} key="severity" label="Severity" />
        <SortHeader {sort} key="action" label="Action" />
        <th><span class="th">Checked at</span></th>
        <SortHeader {sort} key="enabled" label="Status" />
        <th><span class="th"></span></th>
      </tr></thead>
      <tbody>
        {#each view as r (r.id)}
          <tr>
            <td><strong>{r.name}</strong></td>
            <td>{describe(r.patterns)}{#if r.min_matches > 1}<div class="cell-2">from {r.min_matches} matches on</div>{/if}</td>
            <td><span class="badge {r.severity === 'high' ? 'bad' : r.severity === 'medium' ? 'warn' : ''}">{SEVERITIES[r.severity]}</span></td>
            <td>{ACTIONS[r.action]}{#if r.unscannable_matches}<div class="cell-2">unscannable files too</div>{/if}</td>
            <td>{egress(r)}</td>
            <td>{#if r.enabled}<span class="badge ok"><span class="dot"></span> on</span>{:else}<span class="badge">off</span>{/if}</td>
            <td class="nowrap">
              <button class="btn sm ghost" onclick={() => edit(r)} title="Edit" aria-label="Edit {r.name}"><Icon name="edit" size={14} /></button>
              <button class="btn sm ghost danger" onclick={() => remove(r)} title="Delete" aria-label="Delete {r.name}"><Icon name="trash" size={14} /></button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  {/if}
</div>

{#if editing}
  <Modal wide title={editing.id ? 'Edit content rule' : 'New content rule'}
    subtitle="What sensitive data looks like, and what happens when it is about to leave."
    onclose={() => (editing = null)}>
    <form id="content-form" onsubmit={save}>
      <div class="field"><label for="cn">Name</label><input id="cn" type="text" bind:value={editing.name} placeholder="Customer IDs" required />
        <div class="hint">Shown in the alert, and in the reason the user's upload was refused.</div></div>

      <fieldset class="fset">
        <legend>What to look for</legend>
        <div class="checks">
          {#each BUILTINS as [key, label, hint]}
            <label class="check"><input type="checkbox" value={key} bind:group={patterns.builtins} />
              <span class="t"><b>{label}</b>{#if hint}<span>{hint}</span>{/if}</span></label>
          {/each}
        </div>
        <div class="field" style="margin-top:12px"><label for="ck">Keywords</label>
          <textarea id="ck" rows="3" bind:value={patterns.keywords} placeholder="Projekt Falke&#10;streng vertraulich"></textarea>
          <div class="hint">One per line. A line break between two words of a keyword does not matter.</div></div>
        <div class="checks">
          <label class="check"><input type="checkbox" bind:checked={patterns.whole_word} />
            <span class="t"><b>Whole words only</b><span>"Falke" does not match "Falkenstein".</span></span></label>
          <label class="check"><input type="checkbox" bind:checked={patterns.case_sensitive} />
            <span class="t"><b>Match case</b></span></label>
        </div>
        <div class="field" style="margin-top:12px"><label for="cr">Regular expressions</label>
          <textarea id="cr" class="mono" rows="2" bind:value={patterns.regexes} placeholder={'\\bKD-\\d{6}\\b'} aria-describedby="cerr"></textarea>
          <div class="hint">One per line, <a href="https://docs.rs/regex/latest/regex/#syntax" target="_blank" rel="noreferrer noopener">Rust syntax</a>: no look-around, no back-references.</div></div>
        <div class="field"><label for="cm">Matches needed</label>
          <input id="cm" type="number" min="1" max="100000" bind:value={editing.min_matches} />
          <div class="hint">All patterns of this rule counted together. One card number is a receipt, twenty are a list.</div></div>
        {#if error}<p id="cerr" class="error" role="alert" style="margin:12px 0 0;white-space:pre-wrap">{error}</p>{/if}
      </fieldset>

      <fieldset class="fset">
        <legend>Try it</legend>
        <div class="field"><label for="ct">Text</label>
          <textarea id="ct" rows="3" bind:value={text} placeholder="Paste a sample here"></textarea>
          <div class="hint">Checked on the server with the agents' own code. Not stored.</div></div>
        <button type="button" class="btn" onclick={attempt} disabled={trying || !text}>Check text</button>
        <div aria-live="polite">
          {#if found}
            {#each found as f}
              <p style="margin:12px 0 0"><span class="badge bad">hit</span> {f.count} × · <span class="mono">{(f.samples ?? []).join(' · ')}</span></p>
            {:else}
              <p class="muted" style="margin:12px 0 0">No hit: fewer than {editing.min_matches || 1} matches.</p>
            {/each}
          {/if}
        </div>
      </fieldset>

      <fieldset class="fset">
        <legend>What happens</legend>
        <div class="row">
          <div class="field"><label for="ca">Action</label>
            <select id="ca" bind:value={editing.action}>{#each Object.entries(ACTIONS) as [k, l]}<option value={k}>{l}</option>{/each}</select></div>
          <div class="field"><label for="cs">Severity</label>
            <select id="cs" bind:value={editing.severity}>{#each Object.entries(SEVERITIES) as [k, l]}<option value={k}>{l}</option>{/each}</select></div>
        </div>
        <div class="hint" style="margin-top:0">
          {#if editing.action === 'monitor'}Only a line in the agent's own log, no alert. For trying out a rule.
          {:else if editing.action === 'alert'}Nothing is stopped, the alert names the rule.
          {:else if editing.action === 'block'}Refuses the upload or paste in the browser before it is sent. A copy cannot be stopped beforehand: it raises an alert and stays.
          {:else}Refuses the upload or paste in the browser. A copy is moved to quarantine right after it was written; an administrator can restore it.{/if}
        </div>
        <div class="checks" style="margin-top:12px">
          {#each Object.entries({ browser: ['Uploads and pastes in the browser', 'Windows, through the browser connector.'], copy: ['Copies', 'Copies of files out of protected folders, checked right after they were written. Windows and Linux.'] }) as [key, [label, hint]]}
            <label class="check"><input type="checkbox" value={key} bind:group={editing.applies_to} />
              <span class="t"><b>{label}</b><span>{hint}</span></span></label>
          {/each}
        </div>
        {#if !editing.applies_to.length}<div class="hint">None chosen: checked everywhere.</div>{/if}
        <label class="check" style="margin-top:12px"><input type="checkbox" bind:checked={editing.unscannable_matches} />
          <span class="t"><b>Treat unscannable files as a hit</b><span>Too big, password-protected, damaged, a scan without text, an unknown format or too slow to read. Strict: this stops every encrypted document and every photo.</span></span></label>
      </fieldset>

      <label class="check"><input type="checkbox" bind:checked={editing.enabled} />
        <span class="t"><b>Rule active</b><span>Disabled rules are not sent to the agents.</span></span></label>
    </form>
    {#snippet actions()}
      <button type="button" class="btn" onclick={() => (editing = null)}>Cancel</button>
      <button type="submit" form="content-form" class="btn primary">Save</button>
    {/snippet}
  </Modal>
{/if}
