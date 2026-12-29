import type { Component } from 'svelte';
import type { Agent } from './lib/types';

/** A page that another build of the dashboard adds. The open-source build
 *  adds none; `vite.config.ts` swaps this file for the one named in
 *  `DEELPE_EXTENSION_UI`, whose pages import from here through `$web/...`. */
export type ExtraPage = { path: string; label: string; icon: string; admin: boolean; component: Component };

export const pages: ExtraPage[] = [];

/** A notice above every page, for administrators (e.g. a license running
 *  out). None here. */
export const banner: Component | null = null;

/** Steps in front of the rollout under Agents, Updates (`RolloutStep`), for a
 *  build that lets some devices go first. None here. `onchange` reloads the
 *  rollout. */
export const rolloutSteps: Component<{ agents: Agent[]; onchange: () => void }> | null = null;

/** Below the switch under Agents, Protection, for a build that decides per
 *  device (`Agent.tamper_protection`). None here. `enabled` is the switch for
 *  all, `onchange` reloads the agents. */
export const protectionDevices: Component<{ agents: Agent[]; enabled: boolean; onchange: () => void }> | null = null;
