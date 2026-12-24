import assert from 'node:assert/strict';
import test from 'node:test';
import { createServer } from 'vite';

/** The full checksum of the uploaded file; `build` is the start of it. */
const SHA = 'aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899';

function bin(over = {}) {
  return { platform: 'windows', file_name: 'deelpe-winagent.exe', present: true, size: 4700000, sha256: SHA, uploaded_at: null, ...over };
}

test('the agent list marks who runs a different program than the one uploaded', async () => {
  const server = await createServer({ server: { middlewareMode: true }, logLevel: 'error' });
  try {
    const { agentOutdated, canFinishLearning, daysInReview, platformFor, selfReplacingPlatform, updateStuck } = await server.ssrLoadModule('/src/lib/api.ts');

    // Finishing the learning phase: endpoints still learning or in review,
    // never a file server (its baseline ends by itself) or a revoked agent.
    const learner = (learn_phase, kind = 'windows_client', revoked_at = null) => ({ kind, revoked_at, status: { learn_phase } });
    assert.equal(canFinishLearning(learner('review')), true);
    assert.equal(canFinishLearning(learner('learning', 'linux')), true);
    assert.equal(canFinishLearning(learner('active', 'mac')), false);
    assert.equal(canFinishLearning(learner('review', 'windows_server')), false);
    assert.equal(canFinishLearning(learner('review', 'mac', '2026-09-01T00:00:00Z')), false);
    const now = Date.parse('2026-09-15T12:00:00Z');
    assert.equal(daysInReview({ learn_phase: 'review', learn_until: '2026-09-12T11:00:00Z' }, now), 3);
    assert.equal(daysInReview({ learn_phase: 'learning', learn_until: '2026-09-20T00:00:00Z' }, now), null);
    assert.equal(daysInReview({ learn_phase: 'review' }, now), null, 'an older agent does not say');

    // The same mapping as `binaries::platform_for` on the server. Get it
    // wrong here and you show an agent as outdated that the server does not
    // mean at all.
    assert.equal(platformFor('windows_server'), 'windows');
    assert.equal(platformFor('windows_client'), 'windows');
    assert.equal(platformFor('mac'), 'mac');
    // `null`, not `'mac'`: there is no Linux program in the store, and
    // falling through to the Mac branch would offer a Linux machine the
    // macOS bundle. The server fixed exactly this in `platform_for`; this
    // side kept the old answer until the Linux agent shipped.
    assert.equal(platformFor('linux'), null);
    assert.equal(selfReplacingPlatform('windows_server'), 'windows');
    assert.equal(selfReplacingPlatform('windows_client'), 'windows');
    assert.equal(selfReplacingPlatform('mac', 'arm64'), null);
    // Linux by architecture, and not at all from an agent that does not say
    // it (older than 0.1.4, and unable to replace itself anyway).
    assert.equal(selfReplacingPlatform('linux', 'amd64'), 'linux-amd64');
    assert.equal(selfReplacingPlatform('linux', 'arm64'), 'linux-arm64');
    assert.equal(selfReplacingPlatform('linux'), null);

    const agent = (build, kind = 'windows_server', arch) => ({ kind, status: build === null ? null : { build, arch } });

    // The most common case: the fingerprint is the start of the checksum.
    assert.equal(agentOutdated(agent(SHA.slice(0, 12)), [bin()]), false);
    assert.equal(agentOutdated(agent('0123456789ab'), [bin()]), true);

    // An agent from before the fingerprint does not say what it runs — that
    // one is not shown as outdated on suspicion.
    assert.equal(agentOutdated(agent(undefined), [bin()]), false);
    assert.equal(agentOutdated(agent(null), [bin()]), false);
    assert.equal(agentOutdated(agent('aabb'), [bin()]), false);

    // And with no staged binary nobody is outdated: an empty prefix would
    // otherwise match everything.
    assert.equal(agentOutdated(agent('0123456789ab'), []), false);
    assert.equal(agentOutdated(agent('0123456789ab'), [bin({ present: false, sha256: '' })]), false);

    // A Mac agent is not compared at all: it reports the fingerprint of its
    // executable, but what is staged is the zip around the bundle — the one
    // checksum can never be the start of the other. A comparison would label
    // every Mac "outdated" forever. `binaries::self_replacing_platform` draws
    // the same line on the server.
    assert.equal(agentOutdated(agent('0123456789ab', 'mac'), [bin({ platform: 'mac' })]), false);
    assert.equal(agentOutdated(agent('0123456789ab', 'linux'), [bin({ platform: 'mac' })]), false);
    // A Linux agent is compared against its architecture's program only.
    const linuxBin = bin({ platform: 'linux-amd64', file_name: 'deelpe-linux-amd64' });
    assert.equal(agentOutdated(agent('0123456789ab', 'linux', 'amd64'), [linuxBin]), true);
    assert.equal(agentOutdated(agent(SHA.slice(0, 12), 'linux', 'amd64'), [linuxBin]), false);
    assert.equal(agentOutdated(agent('0123456789ab', 'linux', 'arm64'), [linuxBin]), false, 'no arm64 program staged');
    assert.equal(agentOutdated(agent('0123456789ab', 'linux'), [linuxBin]), false, 'no architecture reported');

    // An order the agent has seen and not carried out. Without that
    // distinction the dashboard says "Update sent" forever and nobody knows
    // what they are waiting for — exactly what happened in the lab on
    // 2026-09-10: both Windows agents ran a build from before self-renewal
    // and could not see the order at all.
    const at = (s) => new Date(s).toISOString();
    const req = '2026-09-10T13:39:00Z';
    assert.equal(updateStuck({ update_requested: req, last_seen: at('2026-09-10T13:48:00Z') }), true);
    // Just issued, the agent has had no chance yet: that is not being left
    // lying, that is waiting.
    assert.equal(updateStuck({ update_requested: req, last_seen: at('2026-09-10T13:39:20Z') }), false);
    // And an agent that has not checked in at all since the order is
    // offline — that is not being left lying either.
    assert.equal(updateStuck({ update_requested: req, last_seen: at('2026-09-10T13:20:00Z') }), false);
    assert.equal(updateStuck({ update_requested: req, last_seen: null }), false);
    assert.equal(updateStuck({ update_requested: null, last_seen: at('2026-09-10T13:48:00Z') }), false);
    // The plan sends without an order on the row, and an order that waited
    // for days counts from the moment the agent was told.
    assert.equal(updateStuck({ update_requested: null, update_sent_at: req, last_seen: at('2026-09-10T13:48:00Z') }), true);
    assert.equal(updateStuck({ update_requested: '2026-09-08T10:00:00Z', update_sent_at: req, last_seen: at('2026-09-10T13:39:20Z') }), false);
  } finally {
    await server.close();
  }
});

test('a selection says per action how many agents it really reaches', async () => {
  const server = await createServer({ server: { middlewareMode: true }, logLevel: 'error' });
  try {
    const { bulkEligible, canUpdate } = await server.ssrLoadModule('/src/lib/api.ts');

    const a = (over = {}) => ({
      id: over.id ?? 'x', kind: 'windows_client', revoked_at: null, update_requested: null,
      learn_confirm_requested: null, status: { learn_phase: 'active', build: SHA.slice(0, 12) }, ...over,
    });

    // An order that is already on its way is not sent twice — the same line
    // the button on the row draws.
    assert.equal(canUpdate(a({ status: { learn_phase: 'active', build: '0123456789ab' } }), [bin()]), true);
    assert.equal(canUpdate(a({ status: { learn_phase: 'active', build: '0123456789ab' }, update_requested: '2026-09-16T08:00:00Z' }), [bin()]), false);
    assert.equal(canUpdate(a({ status: { learn_phase: 'active', build: '0123456789ab' }, revoked_at: '2026-09-16T08:00:00Z' }), [bin()]), false);
    // Already running the staged program: nothing to order.
    assert.equal(canUpdate(a(), [bin()]), false);

    const picked = [
      a({ id: '1', status: { learn_phase: 'review', build: SHA.slice(0, 12) } }),          // finish learning
      a({ id: '2', kind: 'windows_server', status: { learn_phase: 'review', build: SHA.slice(0, 12) } }), // file server: never
      a({ id: '3', status: { learn_phase: 'learning', build: SHA.slice(0, 12) }, learn_confirm_requested: '2026-09-16T08:00:00Z' }), // already asked
      a({ id: '4', status: { learn_phase: 'active', build: '0123456789ab' } }),            // outdated
      a({ id: '5', revoked_at: '2026-09-16T08:00:00Z' }),                                  // only deletable
    ];
    const n = bulkEligible(picked, [bin()]);
    assert.deepEqual(n, { finish_learning: 1, update: 1, revoke: 4, delete: 1 });

    // A selection of nothing offers nothing — no button may stand there with
    // a count of zero and still do something.
    assert.deepEqual(bulkEligible([], [bin()]), { finish_learning: 0, update: 0, revoke: 0, delete: 0 });
  } finally {
    await server.close();
  }
});

test('the agent list says who needs a human and whether that stops an update', async () => {
  const server = await createServer({ server: { middlewareMode: true }, logLevel: 'error' });
  try {
    const { attention } = await server.ssrLoadModule('/src/lib/api.ts');
    const now = Date.now();
    const iso = (d) => new Date(now + d * 86400000).toISOString();
    const a = (over = {}) => ({ online: true, revoked_at: null, cert_not_after: iso(200), last_seen: iso(0), update_requested: null, update_sent_at: null, status: { sensors: [] }, ...over });
    const says = (over) => attention(a(over), now).map((x) => [x.short, !!x.update]);

    assert.deepEqual(says({}), []);
    assert.deepEqual(says({ online: false }), [['offline', true]]);
    assert.deepEqual(says({ online: false, revoked_at: iso(-1) }), [], 'revoked is over and done with');
    assert.deepEqual(says({ cert_not_after: iso(-1) }), [['certificate expired', true]]);
    assert.deepEqual(says({ status: { sensors: [{ name: 'self-update', ok: false }, { name: 'etw', ok: false }] } }), [['cannot update itself', true], ['etw not working', false]]);
    assert.deepEqual(says({ update_sent_at: iso(-1) }), [['update not picked up', true]]);
    assert.deepEqual(says({ status: { sensors: [], learn_phase: 'review', learn_until: iso(-10) } }), [['in review for 10 d', false]]);
  } finally {
    await server.close();
  }
});
