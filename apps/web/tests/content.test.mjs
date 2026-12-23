import assert from 'node:assert/strict';
import test from 'node:test';
import { createServer } from 'vite';

test('content rules survive the form, and an alert shows what it hit', async () => {
  const server = await createServer({ server: { middlewareMode: true }, logLevel: 'error' });
  try {
    const { toForm, fromForm, describe, contentOf, findingLabel } = await server.ssrLoadModule('/src/lib/content.ts');
    const patterns = [
      { builtin: 'cnic' },
      { keyword: { text: 'Projekt Falke', whole_word: false, case_sensitive: true } },
      { keyword: { text: 'geheim', whole_word: false, case_sensitive: true } },
      { regex: { expr: '\\bKD-\\d{6}\\b' } },
    ];
    assert.deepEqual(fromForm(toForm(patterns)), patterns);
    assert.equal(describe(patterns), 'CNIC, 2 keywords, 1 regex');
    assert.deepEqual(fromForm({ ...toForm([]), keywords: ' a \n\n b' }).map((p) => p.keyword.text), ['a', 'b']);

    const hit = { rule_id: 'r', name: 'Cards', severity: 'high', action: 'block', count: 12, samples: ['4111 **** **** 1111'] };
    assert.deepEqual(contentOf({ kind: 'endpoint', detail: { content: [hit] } }), [hit]);
    assert.deepEqual(contentOf({ kind: 'endpoint', detail: null }), []);
    assert.equal(findingLabel(hit), 'Cards ×12');
    assert.equal(findingLabel({ ...hit, count: 0, unscannable: 'encrypted' }), 'Cards (not scannable)');

    const { interventionOf } = await server.ssrLoadModule('/src/lib/api.ts');
    const refused = { kind: 'endpoint', verdict: 'denied', reason: 'upload blocked before sending: content rule "Cards" (×12)' };
    assert.equal(interventionOf(refused).label, 'blocked');
    const copy = (note) => interventionOf({ ...refused, reason: `copy matches content rule "Cards" (×12) — ${note}` }).label;
    assert.equal(copy('copy quarantined (7-1)'), 'copy quarantined');
    assert.equal(copy('copy left in place (requires NTFS)'), 'copy left in place');
  } finally {
    await server.close();
  }
});
