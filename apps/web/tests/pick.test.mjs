import test from 'node:test';
import assert from 'node:assert/strict';
import { pick } from '../src/lib/pick.ts';

test('ticking rows, one by one and as a range', () => {
  const ids = ['a', 'b', 'c', 'd'];
  const has = (set, want) => assert.deepEqual([...set].sort(), want);
  has(pick(new Set(), ids, 'b', null), ['b']);
  has(pick(new Set(['b']), ids, 'b', null), []);
  has(pick(new Set(['b']), ids, 'd', 'b'), ['b', 'c', 'd']);
  has(pick(new Set(['d']), ids, 'a', 'd'), ['a', 'b', 'c', 'd']);
  has(pick(new Set(ids), ids, 'c', 'b'), ['a', 'd']);
  // The anchor is filtered away: only the clicked row, never a guess.
  has(pick(new Set(['x']), ids, 'c', 'x'), ['c', 'x']);
});
