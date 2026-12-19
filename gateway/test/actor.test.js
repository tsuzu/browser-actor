'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const { createActor } = require('../actor');

// Fake kubectl-ate driven by a scripted state machine.
function fakeAte(initial, transitions) {
  let state = initial;
  const calls = [];
  const ate = async (args) => {
    const verb = args[0];
    calls.push(verb);
    if (verb === 'get') {
      return { ok: true, stdout: JSON.stringify({ status: { state } }), stderr: '' };
    }
    const next = transitions[`${state}:${verb}`];
    if (next === undefined) return { ok: false, stdout: '', stderr: `cannot ${verb} from ${state}` };
    if (next !== null) state = next;
    return { ok: true, stdout: '', stderr: '' };
  };
  return { ate, calls, state: () => state };
}

const fast = { pollMs: 1, retryMs: 1, suspendingGraceMs: 5, sleep: async () => {}, log: () => {} };

test('ensureRunning reverts a CRASHED actor then resumes', async () => {
  const f = fakeAte('ACTOR_STATE_CRASHED', {
    'ACTOR_STATE_CRASHED:revert': 'ACTOR_STATE_SUSPENDED',
    'ACTOR_STATE_SUSPENDED:resume': 'ACTOR_STATE_RUNNING',
  });
  const actor = createActor({ ate: f.ate, ...fast });
  const r = await actor.ensureRunning(5000);
  assert.equal(r.ok, true);
  assert.deepEqual(f.calls.filter((c) => c !== 'get'), ['revert', 'resume']);
});

test('ensureRunning retries a failing revert', async () => {
  let revertAttempts = 0;
  let state = 'ACTOR_STATE_CRASHED';
  const ate = async (args) => {
    if (args[0] === 'get') return { ok: true, stdout: JSON.stringify({ status: { state } }), stderr: '' };
    if (args[0] === 'revert') {
      revertAttempts++;
      if (revertAttempts < 3) return { ok: false, stdout: '', stderr: 'api unavailable' };
      state = 'ACTOR_STATE_SUSPENDED';
      return { ok: true, stdout: '', stderr: '' };
    }
    if (args[0] === 'resume') { state = 'ACTOR_STATE_RUNNING'; return { ok: true, stdout: '', stderr: '' }; }
    return { ok: false, stdout: '', stderr: 'unexpected' };
  };
  const actor = createActor({ ate, ...fast });
  const r = await actor.ensureRunning(5000);
  assert.equal(r.ok, true);
  assert.equal(revertAttempts, 3);
});

test('ensureRunning unsticks SUSPENDING by re-issuing suspend, then resumes', async () => {
  const f = fakeAte('ACTOR_STATE_SUSPENDING', {
    'ACTOR_STATE_SUSPENDING:suspend': 'ACTOR_STATE_SUSPENDED',
    'ACTOR_STATE_SUSPENDED:resume': 'ACTOR_STATE_RUNNING',
  });
  const actor = createActor({ ate: f.ate, ...fast, sleep: (ms) => new Promise((r) => setTimeout(r, Math.min(ms, 10))) });
  const r = await actor.ensureRunning(5000);
  assert.equal(r.ok, true);
  assert.deepEqual(f.calls.filter((c) => c !== 'get'), ['suspend', 'resume']);
});

test('ensureRunning is a no-op when already running', async () => {
  const f = fakeAte('ACTOR_STATE_RUNNING', {});
  const actor = createActor({ ate: f.ate, ...fast });
  assert.equal((await actor.ensureRunning(1000)).ok, true);
  assert.deepEqual(f.calls, ['get']);
});

test('ensureSuspended reverts a CRASHED actor to the snapshot', async () => {
  const f = fakeAte('ACTOR_STATE_CRASHED', {
    'ACTOR_STATE_CRASHED:revert': 'ACTOR_STATE_SUSPENDED',
  });
  const actor = createActor({ ate: f.ate, ...fast });
  assert.equal((await actor.ensureSuspended(5000)).ok, true);
  assert.deepEqual(f.calls.filter((c) => c !== 'get'), ['revert']);
});

test('ensureSuspended suspends a running actor and verifies', async () => {
  const f = fakeAte('ACTOR_STATE_RUNNING', {
    'ACTOR_STATE_RUNNING:suspend': 'ACTOR_STATE_SUSPENDED',
  });
  const actor = createActor({ ate: f.ate, ...fast });
  assert.equal((await actor.ensureSuspended(5000)).ok, true);
});

test('ensureRunning times out with the last state instead of looping forever', async () => {
  const f = fakeAte('ACTOR_STATE_RESUMING', {});
  const actor = createActor({ ate: f.ate, ...fast, sleep: (ms) => new Promise((r) => setTimeout(r, 5)) });
  const r = await actor.ensureRunning(30);
  assert.equal(r.ok, false);
  assert.match(r.stderr, /ACTOR_STATE_RESUMING/);
});

test('ensureSuspended guard turning false stops issuance (no resume tug-of-war)', async () => {
  // Suspend RPC "fails" (actor stays RUNNING, as when a viewer resume
  // lands); guard allows the first issuance, then reports activity.
  const f = fakeAte('ACTOR_STATE_RUNNING', { 'ACTOR_STATE_RUNNING:suspend': null });
  const actor = createActor({ ate: f.ate, ...fast });
  let guardCalls = 0;
  const r = await actor.ensureSuspended(5000, { shouldSuspend: async () => ++guardCalls === 1 });
  assert.equal(r.ok, true);
  assert.equal(r.skipped, true);
  assert.deepEqual(f.calls.filter((c) => c !== 'get'), ['suspend']);
});

test('ensureSuspended guard false from the start issues nothing', async () => {
  const f = fakeAte('ACTOR_STATE_RUNNING', { 'ACTOR_STATE_RUNNING:suspend': 'ACTOR_STATE_SUSPENDED' });
  const actor = createActor({ ate: f.ate, ...fast });
  const r = await actor.ensureSuspended(5000, { shouldSuspend: async () => false });
  assert.equal(r.ok, true);
  assert.equal(r.skipped, true);
  assert.deepEqual(f.calls.filter((c) => c !== 'get'), []);
});

test('ensureSuspended without guard behaves as before', async () => {
  const f = fakeAte('ACTOR_STATE_RUNNING', { 'ACTOR_STATE_RUNNING:suspend': 'ACTOR_STATE_SUSPENDED' });
  const actor = createActor({ ate: f.ate, ...fast });
  const r = await actor.ensureSuspended(5000);
  assert.equal(r.ok, true);
  assert.equal(r.skipped, undefined);
});
