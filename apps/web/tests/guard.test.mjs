import assert from 'node:assert/strict';
import test from 'node:test';
import { alertRules, cleaned, entries, guardState, profileRules, reportChoices, savedRule } from '../src/lib/guard.ts';

const host = (status, more = {}) => ({ agent_id: 'a', name: 'h', online: true, in_force: true, assigned: { routes: {} }, status: { running: true, managed: true, version: 1, error: null, routes: [{ route: 'home' }, { route: null }], ...status }, ...more });

test('a guard is only called in force when it really runs what was chosen', () => {
  assert.equal(guardState(host({})).label, 'In force');
  assert.equal(guardState(host({}, { in_force: false })).label, 'On its way');
  assert.equal(guardState(host({ managed: false })).label, 'Set on the host');
  assert.equal(guardState(host({ running: false })).label, 'Guard not running');
  assert.match(guardState(host({ error: 'no route "x"' }, { in_force: false })).detail, /keeps its last profiles: no route "x"/);
  assert.equal(guardState(host({ error: 'x', running: false })).label, 'Guard not running');
  assert.equal(guardState(host({}, { online: false })).label, 'Agent offline');
  assert.equal(guardState({ ...host({}), status: null }).tone, 'warn');
});

test('lists and choices go out without what nobody meant', () => {
  assert.deepEqual(entries(' a\n\nb, a ,'), ['a', 'b']);
  assert.deepEqual(cleaned({ default: undefined, routes: { home: 'lab', old: 'lab' } }, host({})), { routes: { home: 'lab' } });
  assert.deepEqual(cleaned({ default: 'assistant', routes: { home: '' } }, host({})), { default: 'assistant', routes: {} });
});

const text = { name: 'project', text: 'Blue House', direction: 'both', action: 'block' };

test('only unchanged text rules in this profile can switch to Block', () => {
  assert(savedRule({ ...text, action: 'flag' }, [text]));
  for (const change of [{ text: 'blue' }, { direction: 'output' }, { name: 'other' }]) {
    assert(!savedRule({ ...text, ...change }, [text]));
  }
  assert(!savedRule(text, []));
});

test('an alert changes one rule at a time and respects inherited reports and normalized names', () => {
  const profiles = { base: { text_rules: [text], report_only_rules: ['agent_data_loss'] }, lab: { extends: 'base' } };
  const h = host({ routes: [{ route: 'home', profile: 'lab' }] }, { assigned: { routes: { home: 'lab' } } });
  const view = { profiles, hosts: [h] };
  const choices = () => reportChoices(view, 'a', 'home', 'lab', 'agent_data_loss, text:project, text:gone, ignore_prior_instructions:normalized, ignore_prior_instructions');
  assert.deepEqual(profileRules(profiles, 'lab').text, [text]);
  assert.deepEqual(choices(), ['text:project', 'ignore_prior_instructions']);
  profiles.lab.report_only_rules = ['text:project'];
  assert.deepEqual(choices(), ['ignore_prior_instructions']);
  assert.deepEqual(alertRules('text:normalized, ignore:normalized'), ['text:normalized', 'ignore']);
  assert.deepEqual(alertRules('rate_limited, route_token_wrong, guard_scan_failed, model_not_allowed, bad/name, unscanned_content'), []);
});

test('old alerts, local profiles and pending changes cannot target a different dashboard profile', () => {
  const h = host({ routes: [{ route: null, profile: 'lab' }] }, { assigned: { default: 'lab', routes: {} } });
  const choices = (host) => reportChoices({ profiles: { lab: {} }, hosts: [host] }, 'a', undefined, 'lab', 'agent_upload_command');
  assert.deepEqual(choices(h), ['agent_upload_command']);
  for (const change of [{ agent_id: 'x' }, { online: false }, { in_force: false }, { status: null }, { assigned: { routes: {} } },
    { status: { ...h.status, managed: false } }, { status: { ...h.status, routes: [{ route: null, profile: 'new' }] } }]) {
    assert.deepEqual(choices({ ...h, ...change }), []);
  }
});
