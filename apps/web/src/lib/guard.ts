/** Profiles of the LLM guard (`dlprevent-guard`), as `/api/guard` has them. */
export interface TextRule {
  name: string; text: string; direction: 'input' | 'output' | 'both'; action: 'flag' | 'block';
}

export interface GuardProfile {
  text_rules?: TextRule[];
  extends?: string; mode?: 'flag' | 'block'; trust_user?: boolean; max_tokens?: number; rate?: number;
  tool_allowlist?: string[]; tool_denylist?: string[]; models?: string[]; upload_hosts?: string[]; report_only_rules?: string[];
}
export interface GuardAssigned { default?: string; routes: Record<string, string> }
export interface GuardHost {
  agent_id: string; name: string; online: boolean;
  /** Whether the guard runs what is assigned here. */
  in_force: boolean;
  assigned: GuardAssigned;
  status: { running: boolean; managed: boolean; version: number | null; error: string | null; routes: { route: string | null; profile: string | null; mode: string | null }[] } | null;
}
export interface GuardView { profiles: Record<string, GuardProfile>; hosts: GuardHost[] }

/** Built into the guard; what they allow stands in its `profiles.ts`. */
export const BUILT_IN: Record<string, string> = {
  research: 'Reads the web and nothing else: no files, no memory, no terminal.',
  assistant: 'Everyday work: web, files, terminal, memory. No MCP servers, no jobs, no accounts.',
  operator: 'Runs machines or writes code: every tool except the password vault, account connections and plugins.',
};

/** The guard's own rules for what an agent does, by the name they carry in an
 *  alert. What is not here goes into the free field: the engine has many more. */
export const RULES: [string, string][] = [
  ['agent_secret_path', 'Touches a credential file'],
  ['agent_secret_exfil', 'Reads a private file and sends data out'],
  ['agent_exfil_service', 'Names a data-drop service'],
  ['agent_upload_command', 'Uploads a file to another host'],
  ['agent_reverse_shell', 'Opens a remote shell to another host'],
  ['agent_pipe_to_shell', 'Runs code fetched on the fly'],
  ['agent_decode_to_shell', 'Decodes a hidden command and runs it'],
  ['agent_container_escape', 'Could reach past a container'],
  ['agent_privilege_escalation', 'Makes a program or user root'],
  ['agent_disk_wipe', 'Wipes a disk, a home or the system'],
  ['agent_data_loss', 'Deletes backups, volumes or databases'],
  ['agent_tunnel', 'Opens a tunnel into this network'],
  ['agent_attack_tool', 'Runs a miner, cracker or break-in tool'],
  ['agent_defence_off', 'Switches off a firewall or clears logs'],
  ['agent_persistence', 'Schedules a command to run later'],
  ['agent_guard_tamper', 'Stops or changes the guard itself'],
];

/** One sentence about a guard: the first thing that is in the way. */
export function guardState(h: GuardHost): { label: string; tone: 'ok' | 'warn' | 'bad'; detail?: string } {
  const s = h.status;
  if (!h.online || !s) return { label: 'Agent offline', tone: 'warn', detail: 'What is shown is its last report. Changes arrive once it is back.' };
  if (s.error) return s.running
    ? { label: 'Not taken over', tone: 'bad', detail: `The guard keeps its last profiles: ${s.error}` }
    : { label: 'Guard not running', tone: 'bad', detail: s.error };
  if (!s.running) return { label: 'Guard not running', tone: 'bad', detail: 'It has not written its status for over a minute.' };
  if (!s.managed) return { label: 'Set on the host', tone: 'warn', detail: 'This guard takes its profiles from its own .env. To choose them here, put GUARD_MANAGED=1 into guard/.env and restart the guard.' };
  if (!h.in_force) return { label: 'On its way', tone: 'warn', detail: 'In force within a minute.' };
  return { label: 'In force', tone: 'ok' };
}

/** One entry per line or comma, the way a list is typed. */
export const entries = (text: string): string[] => [...new Set(text.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean))];

/** The same choice without empty entries, and only for routes the guard has:
 *  one taken out of its `.env` must not stay behind unseen. */
export function cleaned(a: GuardAssigned, h: GuardHost): GuardAssigned {
  const known = h.status?.routes.map((r) => r.route) ?? [];
  const routes = Object.fromEntries(Object.entries(a.routes).filter(([r, p]) => p && known.includes(r)));
  return a.default ? { default: a.default, routes } : { routes };
}

/** A copy or a change to what matches needs a fresh reporting phase. */
export function savedRule(rule: TextRule, original: TextRule[]): boolean {
  return original.some((r) => r.name === rule.name && r.direction === rule.direction && r.text === rule.text);
}

export function profileRules(profiles: GuardView['profiles'], name: string) {
  const report = new Set<string>();
  const text: TextRule[] = [];
  const seen = new Set<string>();
  while (Object.hasOwn(profiles, name) && !seen.has(name)) {
    seen.add(name);
    const p = profiles[name];
    p.report_only_rules?.forEach((r) => report.add(r));
    text.push(...(p.text_rules ?? []));
    name = p.extends ?? '';
  }
  return { report, text };
}

// These findings happen outside the scan, so a profile exception cannot help.
const fixed = new Set(['route_token_wrong', 'model_not_allowed', 'rate_limited', 'guard_scan_failed', 'tool_definition_changed', 'unscanned_content']);

export function alertRules(rules: string): string[] {
  return [...new Set(entries(rules).map((r) => r.startsWith('text:') ? r : r.replace(/:normalized$/, ''))
    .filter((r) => /^(?:text:)?[\w-]{1,64}$/.test(r) && !fixed.has(r)))];
}

/** Never use a name in an old alert alone to choose a profile. A file on the
 * host may even have the same name as an unrelated dashboard profile. */
export function reportChoices(view: GuardView, agent: string, route: string | undefined, profile: string, rules: string) {
  const host = view.hosts.find((h) => h.agent_id === agent);
  const current = host?.status?.routes.find((r) => r.route === (route ?? null));
  const assigned = (route && host?.assigned.routes[route]) || host?.assigned.default;
  if (!host?.online || !host.status?.running || !host.status.managed || !host.in_force || host.status.error || current?.profile !== profile ||
      assigned !== profile || !Object.hasOwn(view.profiles, profile)) return [];
  const { report, text } = profileRules(view.profiles, profile);
  return alertRules(rules).filter((rule) => !report.has(rule) &&
    (!rule.startsWith('text:') || text.some((r) => `text:${r.name}` === rule && r.action === 'block')));
}
