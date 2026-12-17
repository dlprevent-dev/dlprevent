<script lang="ts">
  import { api } from './api';
  import { ask } from './confirm.svelte';
  import { notify } from './session.svelte';
  import { resource } from './resource.svelte';
  import { reportChoices, type GuardView } from './guard';

  let { agent, profile, route, rules }: { agent: string; profile: string; route?: string; rules: string } = $props();
  const view = resource(() => api<GuardView>('/api/guard'));
  const choices = $derived(view.data ? reportChoices(view.data, agent, route, profile, rules) : []);
  let busy = $state(false);

  async function report(rule: string) {
    const name = profile;
    if (!(await ask({
      title: 'Only report for this profile?',
      body: `“${rule}” will still raise alerts in “${name}” but will no longer block.`,
      detail: 'This affects every route using this profile and profiles built on it. Other rules can still block the same request.',
      confirmLabel: 'Only report', danger: true,
    }))) return;
    busy = true;
    try {
      await api(`/api/guard/profiles/${encodeURIComponent(name)}`, { method: 'PUT', body: { report_only_rule: rule } });
      notify(`Saved. Check “${name}” under Guard for rollout status.`);
      await view.reload();
    } catch (err) { notify((err as Error).message, true); }
    finally { busy = false; }
  }
</script>

{#if view.error}
  <span class="k">Profile rules</span><span class="error">{view.error}</span>
{:else if choices.length}
  <span class="k">Profile rules</span>
  <div class="stack">
    {#each choices as rule}
      <div class="toolbar" style="margin:0">
        <code>{rule}</code>
        <button class="btn sm" disabled={busy} onclick={() => report(rule)}>Only report for this profile</button>
      </div>
    {/each}
  </div>
{/if}
