<script lang="ts">
  import { go, handoff, showAlertsFor } from '../lib/router.svelte';
  import { onMount } from 'svelte';
  import { resource } from '../lib/resource.svelte';
  import { agentOutdated, api, ago, attention, bulkEligible, canFinishLearning, canProtect, canUpdate, certState, daysInReview, fmtBytes, fmtTime, fmtUtc, platformFor, protectionText, releasedUntil, selfReplacingPlatform, updateStuck } from '../lib/api';
  import { notify, isAdmin, canOperate } from '../lib/session.svelte';
  import { createSort, sortRows, matches } from '../lib/sort.svelte';
  import type { Agent, Binary, LogRow, ReleaseView, Token, TokenCreated } from '../lib/types';
  import Modal from '../lib/Modal.svelte';
  import Icon from '../lib/Icon.svelte';
  import PageHead from '../lib/PageHead.svelte';
  import SearchBox from '../lib/SearchBox.svelte';
  import SortHeader from '../lib/SortHeader.svelte';
  import Rollout from '../lib/Rollout.svelte';
  import Protection from '../lib/Protection.svelte';
  import Release from '../lib/Release.svelte';
  import { ask } from '../lib/confirm.svelte';

  let uploading = $state<string | null>(null);
  let created = $state<TokenCreated | null>(null);
  let label = $state('');
  let validFor = $state(24);
  let unit = $state<'hours' | 'days' | 'weeks'>('hours');
  const UNIT_HOURS = { hours: 1, days: 24, weeks: 24 * 7 };
  /// Empty is any number of devices until the token is revoked; a number
  /// caps it (1 is a token per device).
  let maxUses = $state<number | null>(null);
  /// Only decides which command the dashboard offers for copying — the token
  /// itself is valid for every kind.
  let platform = $state<'mac' | 'linux' | 'windows_server' | 'windows_client'>('mac');
  /// Windows is the only platform with a role underneath it, so the dialog
  /// asks this twice and the answer belongs in one place.
  const isWindows = $derived(platform === 'windows_client' || platform === 'windows_server');
  /// Terminal servers and Citrix/VDI pools reset to their image every night.
  /// Only for workstations: the server refuses it for anything else.
  let nonPersistent = $state(false);
  let showToken = $state(false);
  let expanded = $state<string | null>(null);
  // Log of the expanded agent. Only one: it is fetched on expanding and
  // refreshed together with the list every 15 seconds.
  let log = $state<LogRow[]>([]);
  let logLevel = $state('');
  let logQ = $state('');
  let logError = $state('');
  let logLoading = $state(false);
  let logTimer: ReturnType<typeof setTimeout> | undefined;
  let q = $state('');
  const sort = createSort('name');
  const tokenSort = createSort('created', { descFirst: true });
  const admin = $derived(isAdmin());
  const kinds: Record<string, string> = { mac: 'macOS', linux: 'Linux', windows_server: 'Windows Server', windows_client: 'Windows Client' };
  /// Not the same list: `kinds` names an agent's role, this one names the
  /// binary's platform (`Binary.platform`), where the two Windows roles share
  /// a single file.
  const platformNames: Record<string, string> = { windows: 'Windows', mac: 'macOS', 'linux-amd64': 'Linux amd64', 'linux-arm64': 'Linux arm64' };
  /// The glob names the architecture on purpose: a plain `deelpe_*.deb` in a
  /// directory holding both builds matches the wrong one just as happily,
  /// and `dpkg` only says so once it is on the target machine.
  const DEB_INSTALL = 'sudo apt install ./deelpe_*_amd64.deb\nsystemctl is-active deelpe';

  const res = resource(async () => {
    const r = await Promise.all([api<Agent[]>('/api/agents'), isAdmin() ? api<Token[]>('/api/tokens') : Promise.resolve<Token[]>([]), api<Binary[]>('/api/binaries')]);
    // The expanded log belongs to the same round: otherwise the row shows a
    // fresh list above a stale log.
    if (expanded) await loadLog();
    return r;
  }, { poll: 15000 });
  const load = res.reload;
  const agents = $derived(res.data?.[0] ?? []);
  const tokens = $derived(res.data?.[1] ?? []);
  const binaries = $derived(res.data?.[2] ?? []);

  /// Where the file sits on the device. Shown in the dashboard so that
  /// somebody on site can keep reading where the central server's reach ends
  /// — and so they still have something when the agent no longer reports.
  function logPath(a: Agent) {
    return a.kind.startsWith('windows') ? 'C:\\ProgramData\\deelpe\\agent.log' : '/var/lib/deelpe/agent.log';
  }

  async function loadLog() {
    const id = expanded;
    if (!id) return;
    const level = logLevel, term = logQ.trim();
    logLoading = true;
    try {
      const p = new URLSearchParams({ limit: '300' });
      if (level) p.set('level', level);
      // Shorter terms are filtered out by the server.
      if (term.length > 2) p.set('q', term);
      const r = await api<LogRow[]>(`/api/agents/${id}/log?` + p);
      // The 15-second refresh and a click on a filter can overtake each
      // other. Only take what matches what is currently set on screen —
      // otherwise every level would sit under a highlighted "Error"
      // button.
      if (expanded !== id || logLevel !== level || logQ.trim() !== term) return;
      log = r;
      logError = '';
    } catch (e) {
      logError = (e as Error).message;
    } finally {
      logLoading = false;
    }
  }

  function toggle(a: Agent) {
    if (expanded === a.id) { expanded = null; return; }
    expanded = a.id;
    log = [];
    logError = '';
    loadLog();
  }

  function logSearch() { clearTimeout(logTimer); logTimer = setTimeout(loadLog, 250); }

  /// Which binary belongs to the role in the enrollment dialog? Workstation
  /// and file server share the same EXE on Windows — the role decides the
  /// enrollment, not the file.
  function binFor(p: string): Binary | undefined {
    // The enrollment dialog carries the role (`windows_server`), the table
    // the same one — both go through the same mapping as the server.
    return binaries.find((b) => b.platform === platformFor(p));
  }

  /// With the rollout plan open, uploading is rolling out at the same time:
  /// whatever lands here is picked up by the agents on their next report. On
  /// 2026-09-10 we walked into exactly that in the lab — an old file was
  /// still staged, and the file server replaced itself with a build without
  /// self-renewal. After that only the manual route helped.
  ///
  /// Hence the same confirmation as for fetching from a release, and hence it
  /// says what is currently running: a checksum you recognise is the only
  /// protection against a slip.
  async function uploadBinary(platform: string, file: File, sig?: File) {
    const cur = binaries.find((b) => b.platform === platform);
    const running = [...new Set(agents.filter((a) => (platformFor(a.kind) === platform || selfReplacingPlatform(a.kind, a.status?.arch) === platform) && a.status?.build).map((a) => a.status!.build!))];
    // Asked now: the plan may have been changed since the page was loaded,
    // right here in the card above.
    await loadRelease();
    if (rel?.rolls_out_at_once) {
      if (!(await ask({
        title: 'Upload and roll out',
        body: `"${file.name}" replaces ${cur?.present ? cur.file_name : 'nothing'} on the server — and goes straight to the agents.`,
        detail:
          'The rollout plan lets updates out right now, so agents running something else pick this up on their next report, within about half a minute.' +
          (running.length ? ` Right now they run: ${running.join(', ')}. Make sure this file is newer than that — an agent replaced by an older one cannot update itself again.` : ''),
        confirmLabel: 'Upload and roll out',
        danger: true,
      }))) return;
    }
    uploading = platform;
    try {
      // With a signing key configured the server wants the signature too;
      // without one it ignores it.
      const q = sig ? `?sig=${encodeURIComponent((await sig.text()).trim())}` : '';
      await api(`/api/binaries/${platform}${q}`, { method: 'POST', body: file });
      notify(`${file.name} uploaded`);
      await load();
      // The command carries the checksum of the binary — after an upload the
      // old one is out of date. Creating a new one costs a token, so only a
      // hint.
      if (created) notify('Create the token again so the command picks up the new file', true);
    } catch (e) {
      notify(`Upload failed: ${e instanceof Error ? e.message : e}`, true);
    } finally {
      uploading = null;
    }
  }

  function pickFile(platform: string) {
    const input = document.createElement('input');
    input.type = 'file';
    // Linux: the bare program, which has no extension — so no filter. The
    // program and its `.sig` are picked together.
    if (platform === 'windows' || platform === 'mac') input.accept = platform === 'windows' ? '.exe,.sig' : '.zip,.sig';
    input.multiple = true;
    input.onchange = () => {
      const files = [...(input.files ?? [])];
      const f = files.find((x) => !x.name.endsWith('.sig'));
      if (f) uploadBinary(platform, f, files.find((x) => x.name.endsWith('.sig')));
    };
    input.click();
  }
  onMount(() => () => clearTimeout(logTimer));

  /// Create a rule from a share: path and agent are set by that, the rest is
  /// filled in by the form on the rules page.
  function ruleFromShare(a: Agent, sh: { name: string; path?: string }) {
    if (!sh.path) return;
    handoff.rule = { path: sh.path, name: sh.name, agent_id: a.id };
    go('/rules');
  }

  function agentState(a: Agent) { return a.revoked_at ? 'revoked' : a.online ? 'online' : 'offline'; }
  /// Prefer the agent's own addresses as it reports them. Behind a proxy,
  /// Docker or a tunnel the server only sees the last hop (last_addr), which
  /// is then identical for every agent and worthless.
  ///
  /// If an agent reports nothing (build too old), the hop is marked as such
  /// instead of being printed as the device address. Without that the
  /// dashboard convincingly shows the wrong address, and the next
  /// investigation starts in the wrong place — on 2026-09-07 exactly that
  /// happened: an agent on an old build stood there with the Docker gateway.
  function agentAddr(a: Agent): string {
    const own = a.status?.addrs;
    if (own && own.length) return own.join(', ');
    return a.last_addr ? `via ${a.last_addr}` : '–';
  }

  // ---------- Tabs and tiles ----------
  // Three questions, three tabs: how are the devices, what goes out when, and
  // how does a new one get in. The tab sits in the address so that it can be
  // linked and survives a reload.
  type Tab = 'devices' | 'updates' | 'protection' | 'enrollment';
  const fromUrl = new URLSearchParams(location.search).get('tab');
  let tab = $state<Tab>(fromUrl === 'updates' || fromUrl === 'protection' || fromUrl === 'enrollment' ? fromUrl : 'devices');
  function pickTab(t: Tab) { tab = t; history.replaceState({}, '', t === 'devices' ? '/agents' : `/agents?tab=${t}`); }

  type Tile = 'offline' | 'outdated' | 'attention' | 'learning';
  let tile = $state<Tile | null>(null);
  const TILES: Record<Tile, (a: Agent) => boolean> = {
    offline: (a) => !a.revoked_at && !a.online,
    outdated: (a) => !a.revoked_at && agentOutdated(a, binaries),
    attention: (a) => attention(a).length > 0,
    learning: (a) => canFinishLearning(a),
  };
  const live = $derived(agents.filter((a) => !a.revoked_at));
  const count = $derived({
    offline: agents.filter(TILES.offline).length, outdated: agents.filter(TILES.outdated).length,
    attention: agents.filter(TILES.attention).length, learning: agents.filter(TILES.learning).length,
  });
  function pickTile(t: Tile) { tile = tile === t ? null : t; pickTab('devices'); }
  function showDevice(a: Agent) { tile = null; q = a.name; pickTab('devices'); if (expanded !== a.id) toggle(a); }

  const view = $derived(sortRows(
    agents.filter((a) => (!tile || TILES[tile](a)) && matches(`${a.name} ${a.id} ${kinds[a.kind] ?? a.kind} ${a.version} ${a.status?.build ?? ''} ${agentAddr(a)} ${agentState(a)} ${a.status?.hostname ?? ''} ${a.status?.fqdn ?? ''}`, q)),
    sort,
    (a, k) => ({ name: a.name, kind: kinds[a.kind] ?? a.kind, version: a.version, state: agentState(a), seen: a.last_seen, addr: agentAddr(a), attention: -attention(a).length }[k]),
  ));

  const tokenView = $derived(sortRows(tokens, tokenSort, (t, k) => ({
    label: t.label, created: t.created_at, expires: t.expires_at,
    state: spent(t) ? 'used' : new Date(t.expires_at) < new Date() ? 'expired' : 'open',
  }[k])));

  async function createToken(e: Event) {
    e.preventDefault();
    try { created = await api<TokenCreated>('/api/tokens', { method: 'POST', body: { label, hours: validFor * UNIT_HOURS[unit], max_uses: maxUses || undefined, platform, non_persistent: platform === 'windows_client' && nonPersistent } }); label = ''; load(); } catch (err) { notify((err as Error).message, true); }
  }
  async function copy(t: string) { await navigator.clipboard.writeText(t); notify('Copied'); }
  async function revoke(a: Agent) {
    if (!(await ask({ title: 'Revoke agent', body: `"${a.name}" will no longer be let in.`, detail: 'Its certificate is rejected from the next report on. The device keeps running and keeps its local log; it just cannot report any more. Tamper protection lets go of it, so the agent can be removed.', confirmLabel: 'Revoke', danger: true }))) return;
    try { await api(`/api/agents/${a.id}`, { method: 'DELETE' }); notify('Agent revoked'); load(); } catch (err) { notify((err as Error).message, true); }
  }
  /// Let this one agent fetch its binary. The rollout plan applies
  /// to all of them — this is about the first device, before the
  /// whole workforce's turn.
  async function updateAgent(a: Agent) {
    const bin = binaries.find((b) => b.platform === selfReplacingPlatform(a.kind, a.status?.arch));
    if (!(await ask({ title: 'Update this agent', body: `"${a.name}" will replace its program with ${bin?.file_name ?? 'the uploaded one'}.`, detail: 'It fetches the file on its next report, checks the checksum and restarts into it. If the new program does not come up, the agent goes offline and the previous one is still on the device as .old.', confirmLabel: 'Update' }))) return;
    try { await api(`/api/agents/${a.id}/update`, { method: 'POST' }); notify('Update requested — it goes out with the next report'); load(); } catch (err) { notify((err as Error).message, true); }
  }
  /// End one agent's learning phase from here — "Confirm all" from afar. A
  /// Windows workstation or a Linux server has no other way to do it.
  async function finishLearning(a: Agent) {
    if (!(await ask({ title: 'Finish learning', body: `"${a.name}" treats what it has learned as known.`, detail: 'From its next report on it reports new destinations and deviations instead of storing them silently. Pairs you do not recognise can still be flagged per alert afterwards.', confirmLabel: 'Finish learning' }))) return;
    try { await api(`/api/agents/${a.id}/finish-learning`, { method: 'POST' }); notify('Sent — it goes out with the next report'); load(); } catch (err) { notify((err as Error).message, true); }
  }
  async function finishLearningAll(n: number) {
    if (!(await ask({ title: 'Finish learning on all agents', body: `${n} agent${n === 1 ? '' : 's'} still learning or waiting for review will treat what they learned as known.`, detail: 'Each one reports new destinations and deviations from its next report on. File servers are not affected — their baseline ends by itself.', confirmLabel: 'Finish learning' }))) return;
    try { const r = await api<{ agents: number }>('/api/agents/finish-learning', { method: 'POST' }); notify(`Sent to ${r.agents} agent${r.agents === 1 ? '' : 's'}`); load(); } catch (err) { notify((err as Error).message, true); }
  }
  // Delete only after revoking: the revocation locks the certificate out,
  // the delete merely tidies up the list.
  async function deleteAgent(a: Agent) {
    if (!(await ask({ title: 'Delete agent for good', body: `"${a.name}" disappears from the list.`, detail: 'Its alerts stay — they are the record. Rules that applied only to this device, and its access counts, go with it.', confirmLabel: 'Delete', danger: true }))) return;
    try { await api(`/api/agents/${a.id}/delete`, { method: 'DELETE' }); notify('Agent deleted'); load(); } catch (err) { notify((err as Error).message, true); }
  }
  /// What the release has on offer. Administrators only — a viewer cannot
  /// fetch anything anyway.
  const releases = resource(async () => (isAdmin() ? api<ReleaseView>('/api/release') : null), { poll: 60000 });
  const rel = $derived(releases.data);
  const loadRelease = releases.reload;
  let relBusy = $state('');

  /// Tamper protection: the switch for all, and the device being released.
  const guarded = resource(async () => (isAdmin() ? api<{ enabled: boolean }>('/api/protection') : null));
  let releasing = $state<Agent | null>(null);

  async function checkRelease() {
    relBusy = 'check';
    try {
      const result = await api<{ error: string | null }>('/api/release/check', { method: 'POST' });
      await loadRelease();
      notify(result.error ?? 'Checked', !!result.error);
    }
    catch (e) { notify((e as Error).message, true); await loadRelease(); }
    finally { relBusy = ''; }
  }

  async function fetchRelease() {
    // The dialog has to tell the truth, and the truth hangs on the
    // rollout plan: while it is open, the agents fetch the binary by themselves on their
    // next report — then fetching is rolling out at the same time. Asked now:
    // the plan may have been changed since the page was loaded.
    await loadRelease();
    if (!(await ask({
      title: rel?.rolls_out_at_once ? 'Fetch and roll out' : 'Fetch this version',
      body: `${rel?.server_update ? 'This release is newer than your server. Update the server first if possible. ' : ''}The latest release is downloaded and its signature checked against the configured key.`,
      detail: rel?.rolls_out_at_once
        ? 'The rollout plan lets updates out right now, so this does not stop at the server: Windows and Linux agents pick the new program up on their next report, within about half a minute. Pause the rollout first if you want to try one device.'
        : 'The program lands on the server. It reaches the devices when the rollout plan says so, or when you start it.',
      confirmLabel: rel?.rolls_out_at_once ? 'Fetch and roll out' : 'Fetch',
      danger: rel?.rolls_out_at_once,
    }))) return;
    relBusy = 'fetch';
    try {
      const r = await api<{ tag: string; platforms: string[]; refused: string[] }>('/api/release/fetch', { method: 'POST' });
      // What was refused must not get lost: a build that only half arrived
      // is exactly what you go looking for later.
      if (r.refused.length) notify(`${r.tag}: ${r.platforms.join(', ')} stored, refused ${r.refused.join('; ')}`, true);
      else notify(`${r.tag} stored for ${r.platforms.join(', ')}${rel?.rolls_out_at_once ? ' — agents pick it up now' : ' — it goes out when the plan says so'}`);
      await Promise.all([loadRelease(), load()]);
    } catch (e) { notify((e as Error).message, true); }
    finally { relBusy = ''; }
  }

  // ---------- Several at once ----------
  // A fleet of a thousand devices cannot be walked through one row at a
  // time. Ticked rows survive a reload as long as the agent is still in the
  // list — the list refreshes itself every 15 seconds, and a selection that
  // vanished with it would be unusable.
  let picked = $state<Set<string>>(new Set());
  /// For range selection with the shift key.
  let anchor: string | null = null;
  let bulkBusy = $state(false);
  const pickedAgents = $derived(agents.filter((a) => picked.has(a.id)));
  const eligible = $derived(bulkEligible(pickedAgents, binaries));
  /// Select-all applies to what the filter shows, not to the whole fleet:
  /// the search box is how a selection of 40 out of 1000 is made in the
  /// first place.
  const allPicked = $derived(view.length > 0 && view.every((a) => picked.has(a.id)));

  $effect(() => {
    // What is no longer in the list cannot stay ticked.
    const here = new Set(agents.map((a) => a.id));
    if ([...picked].some((id) => !here.has(id))) picked = new Set([...picked].filter((id) => here.has(id)));
  });

  function pick(a: Agent, e: MouseEvent) {
    const next = new Set(picked);
    const ids = e.shiftKey && anchor !== null ? rangeOf(anchor, a.id) : [a.id];
    // The range follows the clicked row: ticking or unticking goes by what
    // happens to that one.
    const on = !picked.has(a.id);
    for (const id of ids) (on ? next.add(id) : next.delete(id));
    picked = next;
    anchor = a.id;
  }

  /// All rows between two ids, in the order the table shows them.
  function rangeOf(from: string, to: string): string[] {
    const ids = view.map((a) => a.id);
    const i = ids.indexOf(from), j = ids.indexOf(to);
    if (i < 0 || j < 0) return [to];
    return ids.slice(Math.min(i, j), Math.max(i, j) + 1);
  }

  function pickAll() {
    picked = allPicked ? new Set() : new Set(view.map((a) => a.id));
    anchor = null;
  }

  type BulkKind = keyof ReturnType<typeof bulkEligible>;

  /// What each action says before it runs. The count is the one the buttons
  /// show: what the server will actually reach, not how many boxes are
  /// ticked — everything else it skips in silence.
  function bulkAsk(action: BulkKind, n: number) {
    const s = n === 1 ? '' : 's';
    return {
      finish_learning: {
        title: 'Finish learning on the selected agents',
        body: `${n} agent${s} treat what they learned as known.`,
        detail: 'Each one reports new destinations and deviations from its next report on. File servers, revoked agents and any that already finished are not affected.',
        confirmLabel: 'Finish learning',
        danger: false,
      },
      update: {
        title: 'Update the selected agents',
        body: `${n} agent${s} replace their program with the one uploaded here.`,
        detail: 'Each fetches the file on its next report, checks the checksum and restarts into it. If a new program does not come up, that agent goes offline and the previous one is still on the device as .old. Macs and agents from before self-update are skipped — they cannot fetch anything.',
        confirmLabel: 'Update',
        danger: false,
      },
      revoke: {
        title: 'Revoke the selected agents',
        body: `${n} agent${s} will no longer be let in.`,
        detail: 'Their certificates are rejected from the next report on. The devices keep running and keep their local logs; they just cannot report any more. Getting one back means enrolling it again.',
        confirmLabel: 'Revoke',
        danger: true,
      },
      delete: {
        title: 'Delete the selected agents for good',
        body: `${n} revoked agent${s} disappear from the list.`,
        detail: 'Their alerts stay — they are the record. Rules that applied only to one of these devices, and their access counts, go with them. Agents that are not revoked are not touched.',
        confirmLabel: 'Delete',
        danger: true,
      },
    }[action];
  }

  async function bulk(action: BulkKind) {
    const n = eligible[action];
    if (!n) return;
    if (!(await ask(bulkAsk(action, n)))) return;
    bulkBusy = true;
    try {
      // Every ticked id goes along, not just the ones counted: the server
      // decides what qualifies, and it must not be a second opinion.
      const r = await api<{ changed: number; asked: number }>('/api/agents/bulk', { method: 'POST', body: { action, ids: [...picked] } });
      notify(`${r.changed} of ${r.asked} agent${r.asked === 1 ? '' : 's'} ${action === 'delete' ? 'deleted' : action === 'revoke' ? 'revoked' : 'reached — it goes out with their next report'}`);
      picked = new Set();
      anchor = null;
      load();
    } catch (err) { notify((err as Error).message, true); } finally { bulkBusy = false; }
  }

  const spent = (t: Token) => t.max_uses != null && t.uses >= t.max_uses;
  async function delToken(t: Token) {
    if (!(await ask({ title: 'Revoke token', body: `"${t.label}" will no longer enroll any device.`, detail: 'Agents already enrolled with it keep running.', confirmLabel: 'Revoke', danger: true }))) return;
    try { await api(`/api/tokens/${t.id}`, { method: 'DELETE' }); load(); } catch (err) { notify((err as Error).message, true); }
  }
</script>

<PageHead title="Agents">
  {#snippet actions()}
    {#if admin}
      {@const learning = agents.filter((a) => canFinishLearning(a) && !a.learn_confirm_requested).length}
      {#if learning}<button class="btn" onclick={() => finishLearningAll(learning)} title="Agents still learning or waiting in review keep unknown traffic silent until the phase is finished.">Finish learning ({learning})</button>{/if}
      <button class="btn primary" onclick={() => { showToken = true; created = null; }}><Icon name="plus" size={15} /> Enroll agent</button>
    {/if}
  {/snippet}
</PageHead>

<div class="cards">
  <button class="stat {count.offline ? 'is-bad' : 'is-ok'}" class:sel={tile === 'offline'} onclick={() => pickTile('offline')}>
    <span class="label">Online</span><span class="value">{live.length - count.offline}<span class="of">/{live.length}</span></span><span class="sub">{count.offline ? `${count.offline} offline` : 'all reporting'}</span></button>
  <button class="stat {count.attention ? 'is-bad' : 'is-ok'}" class:sel={tile === 'attention'} onclick={() => pickTile('attention')}>
    <span class="label">Need attention</span><span class="value">{count.attention}</span><span class="sub">offline, blocked or waiting for you</span></button>
  <button class="stat is-accent" class:sel={tile === 'outdated'} onclick={() => pickTile('outdated')}>
    <span class="label">Update pending</span><span class="value">{count.outdated}</span><span class="sub">{rel?.installed_tag ? `not on ${rel.installed_tag} yet` : 'not on the staged program'}</span></button>
  <button class="stat is-accent" class:sel={tile === 'learning'} onclick={() => pickTile('learning')}>
    <span class="label">Learning</span><span class="value">{count.learning}</span><span class="sub">unknown traffic stays silent</span></button>
</div>

<nav class="tabs" aria-label="Agents sections">
  {#each [['devices', 'Devices'], ['updates', 'Updates'], ['protection', 'Protection'], ['enrollment', 'Enrollment']] as [id, name]}
    {#if admin || id === 'devices'}
      <button type="button" class:on={tab === id} aria-current={tab === id ? 'page' : undefined} onclick={() => pickTab(id as Tab)}>{name}</button>
    {/if}
  {/each}
</nav>

{#if tab === 'updates' && admin}
  {@const fresh = rel?.tag && (rel.tag !== rel.installed_tag || rel.platforms.some((p) => !rel?.installed_platforms.includes(p)))}
  <Rollout {agents} {binaries} onorder={load} version={rel?.installed_tag ?? ''} onshow={showDevice} />
  <div class="card release">
    <!-- What sits here is two things in one: the binary the enrollment
         command installs, and the one an agent fetches when it renews. The
         start of the checksum is deliberately shown large — it is the same
         value as in the "Version" column of the table below, so you can see
         without any arithmetic who is already on it. -->
    <div class="bins">
      <div class="binhead">Programs on this server<span class="spacer"></span><span class="muted small">for updates and new enrollments</span></div>
      <!-- Windows only, as long as nothing else is staged. The Mac service
           sits inside a bundle and cannot replace itself
           (`binaries::self_replacing_platform`) — a row saying "nothing
           stored" that nobody needs only makes the card restless. If one is
           staged after all, it appears here and can be replaced; uploading it
           still works from the enrollment dialog. -->
      {#each binaries.filter((b) => b.platform === 'windows' || b.platform === 'linux-amd64' || b.present) as b (b.platform)}
        <div class="bin">
          <b class="plat">{platformNames[b.platform] ?? b.platform}</b>
          {#if b.version}<span class="badge ok" title="Signature checked against the release key">{b.version} signed</span>{/if}
          <div>
            <span class="mono">{b.file_name}</span>
            {#if b.present}
              <div class="cell-2">
                <span class="mono" title="SHA-256 of the file; the first twelve characters appear in the Version column">{b.sha256.slice(0, 12)}</span>
                <span class="muted">· {fmtBytes(b.size)}{b.uploaded_at ? ` · ${fmtTime(b.uploaded_at)}` : ''}</span>
              </div>
            {:else}
              <div class="cell-2 muted">nothing stored — the enrollment command can only enrol, not install</div>
            {/if}
          </div>
          <span class="spacer"></span>
          <button class="btn sm" disabled={uploading === b.platform}
                  onclick={() => pickFile(b.platform)}>
            {uploading === b.platform ? 'Uploading…' : b.present ? 'Replace' : 'Upload'}
          </button>
        </div>
      {/each}
      <!-- Linux: the bare `deelpe` per architecture, not the `.deb`. The agent
           compares the fingerprint of its own program against this file, and
           replaces itself with it (`binaries::self_replacing_platform`). The
           `.deb` stays the first install. amd64 always shows; arm64 once
           something is staged, like the Mac. -->
      <div class="muted small">Linux: upload the bare <span class="mono">deelpe</span> (<span class="mono">dist/deelpe-linux-&lt;arch&gt;</span> from <span class="mono">scripts/build-agent-deb.sh</span>), not the <span class="mono">.deb</span>. Agents from 0.1.4 on replace themselves with it.</div>
    </div>
    <div class="rel-row">
      <div>
        <b>Release</b>
        <div class="cell-2" style="max-width:none">
          {#if releases.error}
            <span class="badge bad">status unavailable</span> <span class="muted">{releases.error}</span>
          {:else if rel?.error}
            <span class="badge bad">check failed</span> <span class="muted">{rel.error}</span>
          {:else if fresh && rel}
            <span class="badge warn">{rel.tag} available</span>
            <span class="muted">{rel.installed_tag ? `last fetched ${rel.installed_tag}` : 'nothing fetched here yet'}{rel.platforms.length ? ` · ${rel.platforms.join(', ')}` : ' · no signed agent programs'}</span>
          {:else if rel?.tag}
            <span class="badge ok">{rel.tag} fetched</span>
            <span class="muted">{rel.installed_platforms.join(', ')}</span>
          {:else if !rel?.repo}
            <span class="muted">No repository configured — new versions arrive by upload only. Settings, Interfaces.</span>
          {:else}
            <span class="muted">not checked yet</span>
          {/if}
          {#if rel?.server_update}
            <div>Server {rel.server_update} available. See Overview for update instructions.</div>
          {/if}
          {#if rel?.check_enabled && rel.auto_fetch}
            <div class="muted" style="white-space:normal">
              {#if rel.server_update}
                Automatic downloads will wait for the server update.
              {:else}
                New versions are downloaded by themselves. They reach the devices when the plan above says so.
              {/if}
            </div>
            {#if rel.auto_fetch_error}<div class="error">Automatic download failed — {rel.auto_fetch_error}</div>{/if}
          {/if}
          {#if rel?.repo && !rel.key_set}
            <div class="muted">No signing key configured — nothing from a release is trusted. Settings, Interfaces.</div>
          {/if}
        </div>
      </div>
      <span class="spacer"></span>
      {#if rel?.url}<a class="btn sm ghost" href={rel.url} target="_blank" rel="noreferrer noopener">Release notes</a>{/if}
      <button class="btn sm" disabled={!!relBusy || !rel?.repo} onclick={checkRelease}>{relBusy === 'check' ? 'Checking…' : 'Check now'}</button>
      {#if fresh && rel?.key_set && rel.platforms.length}
        <button class="btn sm primary" disabled={!!relBusy} onclick={fetchRelease}>{relBusy === 'fetch' ? 'Fetching…' : 'Fetch'}</button>
      {/if}
    </div>
  </div>
{/if}

{#if tab === 'protection' && admin}
  <Protection {agents} enabled={guarded.data?.enabled} onchange={() => { guarded.reload(); load(); }} onshow={showDevice} />
{/if}

{#if tab === 'devices'}
<div class="toolbar">
  <SearchBox bind:value={q} placeholder="Name, address, version, state…" />
  {#if tile}<span class="badge accent">{{ offline: 'offline', outdated: 'update pending', attention: 'needs attention', learning: 'learning' }[tile]}
    <button class="iconbtn" onclick={() => (tile = null)} aria-label="Remove filter"><Icon name="x" size={11} /></button></span>{/if}
  <span class="spacer"></span>
  {#if admin && picked.size > 0}
    <!-- Every button says how many of the ticked agents it actually
         reaches. The rest the server skips in silence — "Revoke (120)" that
         revokes three is a button nobody trusts a second time. -->
    <span class="badge accent">{picked.size} selected</span>
    {#if eligible.finish_learning}
      <button class="btn sm" disabled={bulkBusy} onclick={() => bulk('finish_learning')}
              title="End the learning phase on the selected endpoints: what they learned counts as known.">Finish learning ({eligible.finish_learning})</button>
    {/if}
    {#if eligible.update}
      <button class="btn sm" disabled={bulkBusy} onclick={() => bulk('update')}
              title="Have the selected agents fetch the uploaded program on their next report.">Update ({eligible.update})</button>
    {/if}
    {#if eligible.revoke}
      <button class="btn sm ghost danger" disabled={bulkBusy} onclick={() => bulk('revoke')}>Revoke ({eligible.revoke})</button>
    {/if}
    {#if eligible.delete}
      <button class="btn sm ghost danger" disabled={bulkBusy} onclick={() => bulk('delete')}
              title="Only agents that are already revoked can be deleted.">Delete ({eligible.delete})</button>
    {/if}
    <button class="btn ghost sm" onclick={() => { picked = new Set(); anchor = null; }}>Clear selection</button>
  {/if}
  <span class="muted small">{view.length} of {agents.length}</span>
</div>

<div class="card" style="margin-bottom:18px">
  {#if res.loading}
    <div style="padding:16px" class="stack">{#each Array(3) as _}<div class="skel"></div>{/each}</div>
  {:else if res.error}
    <p class="error" style="padding:16px">{res.error}</p>
  {:else if view.length === 0}
    <div class="empty">
      <span class="ico"><Icon name={agents.length ? 'search' : 'agents'} size={26} /></span>
      <b>{agents.length ? 'Nothing found' : 'No agents yet'}</b>
      <span>{agents.length ? 'Try other words.' : '"Enroll agent" creates a token and the command to run on the device.'}</span>
    </div>
  {:else}
  <div class="tablewrap">
    <table>
      <thead><tr>
        {#if admin}
          <th class="pick"><input type="checkbox" checked={allPicked} onchange={pickAll} disabled={view.length === 0}
            title="Select every agent the filter shows" aria-label="Select every agent the filter shows" /></th>
        {/if}
        <SortHeader {sort} key="name" label="Device" />
        <SortHeader {sort} key="state" label="State" />
        <SortHeader {sort} key="attention" label="Attention" />
        <SortHeader {sort} key="version" label="Version" />
        <SortHeader {sort} key="addr" label="Address" />
        <th><span class="th"></span></th>
      </tr></thead>
      <tbody>
        {#each view as a (a.id)}
          {@const cert = certState(a.cert_not_after)}
          {@const why = attention(a)}
          <tr class="click" class:open={expanded === a.id} class:picked={picked.has(a.id)} onclick={() => toggle(a)}>
            {#if admin}
              <!-- A click on the checkbox does not expand the row. -->
              <td class="pick" onclick={(e) => e.stopPropagation()}>
                <input type="checkbox" checked={picked.has(a.id)} onclick={(e) => pick(a, e)}
                  aria-label="Select agent {a.name}" title="Shift-click selects a range" />
              </td>
            {/if}
            <td><strong>{a.name}</strong><div class="cell-2">{kinds[a.kind] ?? a.kind}{a.non_persistent ? ' · non-persistent' : ''}</div></td>
            <td>{#if a.revoked_at}<span class="badge bad">revoked</span>{:else if a.online}<span class="badge ok"><span class="dot"></span> online</span>{:else}<span class="badge warn"><span class="dot"></span> offline</span>{/if}
              <div class="cell-2">{ago(a.last_seen)}</div></td>
            <td>{#if why.length}<span class="badge {why[0].short === 'offline' || why[0].short.startsWith('in review') ? 'warn' : 'bad'}" title={why[0].what}>{why[0].short}</span>{#if why.length > 1}<div class="cell-2">and {why.length - 1} more</div>{/if}{:else}<span class="muted">–</span>{/if}</td>
            <td class="mono">{a.version || '–'}{#if TILES.outdated(a)}<div class="cell-2">{a.update_sent_at ? 'update sent' : a.update_requested ? 'update ordered' : 'update pending'}</div>{/if}</td>
            <td class="mono">{agentAddr(a)}</td>
            <td class="nowrap">
              <button class="btn sm ghost" onclick={(e) => { e.stopPropagation(); showAlertsFor({ agent: a.id, name: a.name }); }} title="Show only alerts from this agent">Alerts</button>
              {#if canOperate() && !a.revoked_at && agentOutdated(a, binaries)}
                <button class="btn sm ghost" disabled={!!(a.update_requested || a.update_sent_at) && !updateStuck(a)} onclick={(e) => { e.stopPropagation(); updateAgent(a); }} title="Update this one device on its next report, without waiting for the plan.">{updateStuck(a) ? 'Try again' : a.update_requested || a.update_sent_at ? 'Update sent' : 'Update now'}</button>
              {/if}
            </td>
          </tr>
          {#if expanded === a.id}
            <tr class="sub"><td colspan={admin ? 7 : 6}>
              {#each why as w}<p class="error"><b>{w.short}</b> — {w.what}</p>{/each}
              {#if admin}
                <div class="acts">
                  {#if a.revoked_at}
                    <button class="btn sm danger" onclick={() => deleteAgent(a)}>Delete</button>
                  {:else}
                    {#if canFinishLearning(a)}<button class="btn sm" disabled={!!a.learn_confirm_requested} onclick={() => finishLearning(a)}>{a.learn_confirm_requested ? 'Finishing…' : 'Finish learning'}</button>{/if}
                    {#if a.tamper_protection && canProtect(a)}<button class="btn sm" onclick={() => (releasing = a)}>{releasedUntil(a) ? 'Maintenance…' : 'Release…'}</button>{/if}
                    <button class="btn sm danger" onclick={() => revoke(a)}>Revoke</button>
                  {/if}
                </div>
              {/if}
              {#if a.status}
                <div class="kv">
                  <span class="k">Host</span><span>{a.status.hostname}{#if a.status.fqdn}<div class="cell-2 mono" title="Fully qualified name. The short name above is resolved by mechanisms that can be spoofed — this is the one that counts as evidence.">{a.status.fqdn}</div>{/if}</span>
                  <span class="k">Service running since</span><span>{fmtTime(a.status.started_at)}</span>
                  <span class="k">Learning phase</span><span>{a.status.learn_phase}{#if daysInReview(a.status) !== null} <span class="badge warn" title="Learning ended; the agent keeps unknown traffic silent until the phase is finished.">waiting for review {daysInReview(a.status)} d</span>{/if}</span>
                  <span class="k">Sensors</span><span>{#each a.status.sensors as s}<span class="badge {s.ok ? 'ok' : 'bad'}" title={s.error ?? ''}><span class="dot"></span> {s.name}</span> {/each}</span>
                  {#if a.tamper_protection && canProtect(a)}
                    <span class="k">Tamper protection</span><span>{protectionText(a)}{#if releasedUntil(a)} <span class="badge warn">maintenance until {fmtTime(releasedUntil(a)!)}</span>{/if}{#if a.signed_off && !a.online}<div class="cell-2">{a.signed_off === 'shutdown' ? 'The machine was shut down.' : 'The agent was stopped.'}</div>{/if}</span>
                  {/if}
                  <span class="k">Protected folders</span><span>{#each a.status.watched as w}<div class="mono">{w}</div>{:else}<span class="muted">none</span>{/each}</span>
                  {#if a.kind !== 'windows_server'}
                    <span class="k">Content rules</span><span>{#if a.status.content_rules?.length}{a.status.content_rules.map((e) => e === 'browser' ? 'browser uploads and pastes' : 'copies').join(', ')}{:else}<span class="muted" title={a.status.content_rules ? 'This platform cannot check contents.' : 'The agent is older than the content rules. Update it.'}>not applied</span>{/if}</span>
                  {/if}
                  {#if a.status.shares?.length}
                    <span class="k">Shares</span>
                    <span>
                      {#each a.status.shares as sh}
                        <div class="share">
                          <span class="mono">{sh.name}</span>
                          {#if sh.path}<span class="mono muted">{sh.path}</span>
                          {:else}<span class="muted">path not readable — the service account may not read the share table</span>{/if}
                          {#if sh.path_from === 'events'}<span class="badge" title="Learned from access events, not from the share table">learned</span>{/if}
                          {#if admin && sh.path}
                            <button class="btn sm ghost" onclick={(e) => { e.stopPropagation(); ruleFromShare(a, sh); }}>Create rule</button>
                          {/if}
                        </div>
                      {/each}
                    </span>
                  {/if}
                  <span class="k">Certificate</span><span>until {fmtTime(a.cert_not_after)}{#if cert === 'due'} <span class="badge" title="The agent renews it by itself on its next report.">renews by itself</span>{/if}<div class="cell-2 mono" style="max-width:none">{a.cert_fingerprint}</div></span>
                  <span class="k">Program</span><span class="mono" title="First 12 characters of the agent file's SHA-256">{a.status.build || '–'}</span>
                  <span class="k">Agent ID</span><span class="mono">{a.id}</span>
                </div>
              {:else}<span class="muted">No status report yet.</span>{/if}

              <!-- The device's log. It comes in line by line with the
                   reports, so also what happened during an outage —
                   delivered later, as soon as the agent gets through
                   again. -->
              <div class="logbox">
                <div class="logbar">
                  <b>Log</b>
                  <div class="seg">
                    {#each [['', 'All'], ['info', 'Info'], ['warn', 'Warn'], ['error', 'Error']] as [v, l]}
                      <button type="button" class:on={logLevel === v} onclick={() => { logLevel = v; loadLog(); }}>{l}</button>
                    {/each}
                  </div>
                  <input type="search" placeholder="Search the log…" bind:value={logQ} oninput={logSearch} aria-label="Search the log" />
                  <span class="spacer"></span>
                  <span class="muted small">on the device: <span class="mono">{logPath(a)}</span></span>
                </div>
                {#if logError}
                  <p class="error">{logError}</p>
                {:else if logLoading && log.length === 0}
                  <div class="stack">{#each Array(3) as _}<div class="skel"></div>{/each}</div>
                {:else if log.length === 0}
                  <p class="muted small">
                    Nothing yet. Lines arrive with the agent's next report — an agent on an older version does not
                    send any, and the file on the device is the full record either way.
                  </p>
                {:else}
                  <div class="loglines">
                    {#each log as l (l.id)}
                      <div class="logline {l.level}">
                        <span class="mono" title={fmtUtc(l.at)}>{fmtTime(l.at)}</span>
                        <span class="badge {l.level === 'error' ? 'bad' : l.level === 'warn' ? 'warn' : ''}">{l.level}</span>
                        <span class="msg">{l.msg}<span class="tgt">{l.target}</span></span>
                      </div>
                    {/each}
                  </div>
                {/if}
              </div>
            </td></tr>
          {/if}
        {/each}
      </tbody>
    </table>
  </div>
  {/if}
</div>
{/if}

{#if tab === 'enrollment'}
<div class="card">
  <div class="card-head"><h2>Enrollment tokens</h2><span class="spacer"></span><span class="muted small">good for as many enrollments as they were created for</span></div>
  {#if tokens.length === 0}
    <div class="empty"><span class="ico"><Icon name="key" size={24} /></span><b>No tokens</b><span>Open tokens stay here until they are used or expire.</span></div>
  {:else}
  <div class="tablewrap">
    <table>
      <thead><tr>
        <SortHeader sort={tokenSort} key="label" label="Label" />
        <SortHeader sort={tokenSort} key="created" label="Created" />
        <SortHeader sort={tokenSort} key="expires" label="Valid until" />
        <SortHeader sort={tokenSort} key="state" label="State" />
        <th><span class="th"></span></th>
      </tr></thead>
      <tbody>
        {#each tokenView as t (t.id)}
          <tr>
            <td><strong>{t.label}</strong>{#if t.non_persistent}<div class="cell-2">non-persistent</div>{/if}</td><td class="nowrap">{fmtTime(t.created_at)}</td><td class="nowrap">{fmtTime(t.expires_at)}</td>
            <td>{#if spent(t)}<span class="badge ok">used {t.max_uses! > 1 ? `up ${t.uses}/${t.max_uses}` : ''} {ago(t.used_at)}</span>{:else if new Date(t.expires_at) < new Date()}<span class="badge">expired{t.uses ? ` · ${t.uses}${t.max_uses ? `/${t.max_uses}` : ''}` : ''}</span>{:else}<span class="badge accent">open{t.max_uses == null ? ` · ${t.uses} enrolled` : t.max_uses > 1 ? ` · ${t.uses}/${t.max_uses}` : ''}</span>{/if}</td>
            <td class="nowrap">{#if admin && !spent(t)}<button class="btn sm ghost danger" onclick={() => delToken(t)} title="Revoke" aria-label="Revoke"><Icon name="trash" size={14} /></button>{/if}</td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  {/if}
</div>
{/if}

{#if releasing}
  <Release agent={releasing} onclose={() => (releasing = null)} onchange={load} />
{/if}

{#if showToken}
  <Modal title="Enroll agent" subtitle={created ? 'The token is shown only once.' : 'One token per device, or one for a whole rollout.'} onclose={() => (showToken = false)}>
    {#if !created}
      <form id="token-form" onsubmit={createToken}>
        <div class="row">
          <div class="field"><label for="tl">Label (device)</label><input id="tl" type="text" bind:value={label} placeholder="mac-hans, fileserver-01" required /></div>
          <div class="field" style="max-width:110px"><label for="tu">Devices</label><input id="tu" type="number" min="1" max="100000" bind:value={maxUses} placeholder="unlimited" /></div>
        </div>
        <div class="row" style="margin-top:10px">
          <div class="field" style="max-width:110px"><label for="th">Valid for</label><input id="th" type="number" min="1" max={Math.floor(24 * 365 / UNIT_HOURS[unit])} bind:value={validFor} required /></div>
          <div class="field" style="max-width:130px"><label for="tn">&nbsp;</label>
            <select id="tn" bind:value={unit}><option value="hours">hours</option><option value="days">days</option><option value="weeks">weeks</option></select>
          </div>
        </div>
        <div class="field" style="margin-top:10px"><span class="lbl">Device</span>
          <div class="seg">
            <button type="button" class:on={platform === 'mac'} onclick={() => (platform = 'mac')}>macOS</button>
            <button type="button" class:on={platform === 'linux'} onclick={() => (platform = 'linux')}>Linux</button>
            <button type="button" class:on={isWindows} onclick={() => (platform = 'windows_client')}>Windows</button>
          </div>
          {#if platform === 'mac'}
            <div class="hint">Watches reads from the protected folders and outbound traffic of the same process.</div>
          {:else if platform === 'linux'}
            <div class="hint">
              The same, through fanotify and <span class="mono">ss</span>. The next screen gives you both commands:
              installing the <span class="mono">.deb</span>, which does not come from this server, and enrolling.
            </div>
          {/if}
        </div>

        {#if isWindows}
          <!-- One binary, two loops. The role is fixed at enrollment time;
               pick the wrong one and it silently reports nothing (b2f776c).
               Hence one level deeper instead of next to the platform. -->
          <div class="field" style="margin-top:10px"><span class="lbl">Role</span>
            <div class="seg">
              <button type="button" class:on={platform === 'windows_client'} onclick={() => (platform = 'windows_client')}>Workstation</button>
              <button type="button" class:on={platform === 'windows_server'} onclick={() => (platform = 'windows_server')}>File server</button>
            </div>
            <div class="hint">
              {#if platform === 'windows_client'}
                Watches what processes read from the protected folders and where they send it — the only place an upload
                to a browser or an AI service can be seen. The file server cannot: for it, reading a file looks the same
                whether it is opened in Word or dropped into a chat.
              {:else}
                Watches who reads how much from the shares. Mass access raises an alert; a single file does not.
              {/if}
              Same program either way; the role is fixed at enrollment and can only be changed by enrolling again.
            </div>
          </div>
          {#if platform === 'windows_client'}
            <label class="check" style="margin-top:10px"><input type="checkbox" bind:checked={nonPersistent} /> Non-persistent (terminal server, Citrix/VDI)</label>
            {#if nonPersistent}
              <div class="hint">
                For machines reset to a golden image every night. Run the command once on the image: the agent keeps the
                token and enrolls again on every boot, and a host name the server already knows gets its agent back —
                with its learning phase and alert numbers, which the server keeps for it. The token must stay valid as
                long as the image is in use; revoking it stops the pool from enrolling.
              </div>
            {/if}
          {/if}
        {/if}
        <p class="hint" style="margin:0">{!maxUses ? 'The same command enrolls any number of devices until you revoke the token in the list; anyone holding it can enroll one until then, so keep it where your deployment tool keeps secrets and revoke it when the rollout is done.' : maxUses > 1 ? `The same command enrolls up to ${maxUses} devices; anyone holding it can enroll one until then, so keep it where your deployment tool keeps secrets and revoke it when the rollout is done.` : 'The token is good for exactly one enrollment and is burned afterwards.'} The agent creates its own key; the central server only signs.</p>
      </form>
    {:else}
      {#if binFor(platform)?.present}
        <p style="margin-top:0">
          Run on the device {platform === 'mac' ? 'in Terminal' : 'in Windows PowerShell as administrator'}. It fetches
          <span class="mono">{binFor(platform)!.file_name}</span> ({fmtBytes(binFor(platform)!.size)}) from this
          server, checks the fingerprint and {created.enroll_command ? 'installs the app' : 'enrolls'}:
        </p>
      {:else if platform === 'linux'}
        <!-- Two commands, not one, and the first one says where the file
             comes from. Windows and macOS get their program from this server,
             Linux never does — so a dialog that only prints the enrolment
             leaves the reader with "install what, from where?", which is
             exactly the question this platform kept raising. -->
        <p style="margin-top:0">
          <b>1.</b> Install the package on the device. It does <b>not</b> come from this server — build it with
          <span class="mono">scripts/build-agent-deb.sh</span> or take it from your own apt repository
          (<span class="mono">apt install deelpe</span>), see INSTALL.md section 4. For arm64 machines, the
          <span class="mono">arm64</span> package instead:
        </p>
        <div class="copy"><code style="white-space:pre-wrap">{DEB_INSTALL}</code><button class="btn sm" onclick={() => copy(DEB_INSTALL)}><Icon name="copy" size={14} /> Copy</button></div>
        <p style="margin-bottom:6px"><b>2.</b> Enroll. Updates afterwards come from this dashboard (the Linux program under Updates):</p>
      {:else}
        <p class="hint" style="margin-top:0">
          No agent program stored on the server for this platform, so the command below only enrolls — you have to
          bring the file onto the device yourself.
          {#if admin}
            <button class="btn sm" style="margin-left:6px" disabled={uploading === (platform === 'mac' ? 'mac' : 'windows')}
                    onclick={() => pickFile(platform === 'mac' ? 'mac' : 'windows')}>
              {uploading ? 'Uploading…' : 'Upload it now'}
            </button>
          {:else}
            An administrator can upload it here.
          {/if}
        </p>
      {/if}
      <div class="copy"><code style="white-space:pre-wrap">{created.command}</code><button class="btn sm" onclick={() => copy(created!.command)}><Icon name="copy" size={14} /> Copy</button></div>
      {#if created.enroll_command}
        <p style="margin-bottom:6px">
          Then in the app, lock icon in the menu bar: <strong>Install service…</strong>. It asks for the admin
          password and puts <span class="mono">/usr/local/bin/deelpe</span> in place — until it has, the command
          below does not exist on the device. Only then:
        </p>
        <div class="copy"><code style="white-space:pre-wrap">{created.enroll_command}</code><button class="btn sm" onclick={() => copy(created!.enroll_command!)}><Icon name="copy" size={14} /> Copy</button></div>
      {/if}
      <div class="kv small" style="margin-top:14px">
        <span class="k">Central server (agents)</span><span class="mono">{created.agent_url}</span>
        <span class="k">CA SHA-256</span><span class="mono">{created.ca_sha256}</span>
        <span class="k">Token valid until</span><span>{fmtTime(created.expires_at)}</span>
      </div>
      <p class="hint">If the server answers under a different name than in the command, adjust the address; the CA fingerprint stays the same.</p>
    {/if}
    {#snippet actions()}
      {#if !created}
        <button type="button" class="btn" onclick={() => (showToken = false)}>Cancel</button>
        <button type="submit" form="token-form" class="btn primary">Create token</button>
      {:else}
        <button class="btn primary" onclick={() => (showToken = false)}>Done</button>
      {/if}
    {/snippet}
  </Modal>
{/if}

<style>
  button.stat { border: 0; text-align: left; cursor: pointer; font: inherit; }
  button.stat:hover { background: var(--panel-2); }
  button.stat.sel { background: var(--accent-2); }
  .of { color: var(--muted); }
  .tabs { display: flex; gap: 2px; border-bottom: 1px solid var(--border-strong); margin-bottom: 16px; }
  .tabs button { border: 0; border-bottom: 2px solid transparent; margin-bottom: -1px; background: none; padding: 8px 14px; cursor: pointer; font-family: var(--font-mono); font-size: 11.5px; font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted); }
  .tabs button:hover { color: var(--text); }
  .tabs button.on { color: var(--accent); border-bottom-color: var(--accent); }
  .acts { display: flex; gap: 8px; margin-bottom: 12px; }
  .release { margin-bottom: 14px; padding: 12px 14px; }
  .rel-row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .bins { display: flex; flex-direction: column; gap: 8px; margin-bottom: 12px; }
  .bin { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  /* A fixed width, so the file names line up under one another and the eye
     finds the platform before it reads anything. */
  .bin .plat { width: 96px; flex: none; }
  .binhead { display: flex; align-items: baseline; gap: 10px; font-weight: 600; margin-bottom: 2px; }
  .bin .spacer { flex: 1; }
  .rel-row .spacer { flex: 1; }

  /* Narrow and centred: the column should not stand out next to the name. */
  .pick { width: 30px; text-align: center; padding-right: 0 !important; }
  .pick input { accent-color: var(--accent); cursor: pointer; margin: 0; }
  tr.picked > td { background: var(--accent-2); }

  .logbox { margin-top: 14px; border-top: var(--rule); padding-top: 12px; }
  .logbar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 8px; }
  .logbar input { width: 200px; }
  /* A fixed line height would be wrong: an error message with paths is long,
     and truncated it helps nobody. */
  .loglines { max-height: 340px; overflow-y: auto; border: var(--rule); background: var(--panel); }
  .logline { display: grid; grid-template-columns: 150px 62px minmax(0, 1fr); gap: 10px; align-items: baseline; padding: 4px 10px; border-top: var(--rule); font-size: 12px; }
  .logline:first-child { border-top: 0; }
  .logline.error { background: var(--bad-2); }
  .logline.warn { background: var(--warn-2); }
  .msg { overflow-wrap: anywhere; }
  /* The module name says which part of the agent is speaking — important
     enough to stand there, unimportant enough not to glow. */
  .tgt { color: var(--muted); font-family: var(--font-mono); font-size: 10.5px; margin-left: 8px; }
</style>
