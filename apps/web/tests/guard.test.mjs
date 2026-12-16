import assert from 'node:assert/strict';
import test from 'node:test';
import { cleaned, entries, guardState } from '../src/lib/guard.ts';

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
