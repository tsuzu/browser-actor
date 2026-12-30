'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const { checkActivity, runWake } = require('../wake');

const NOW = 1_700_000_000_000;
const noSleep = async () => {};
const jsonRes = (body, ok = true, status = 200) => ({ ok, status, json: async () => body });

test('checkActivity classifies recent and idle by lastActivity age', async () => {
  const recent = await checkActivity({
    fetchFn: async () => jsonRes({ lastActivity: NOW - 60 * 1000 }),
    now: () => NOW, sleep: noSleep,
  });
  assert.equal(recent.status, 'recent');
  const idle = await checkActivity({
    fetchFn: async () => jsonRes({ lastActivity: NOW - 60 * 60 * 1000 }),
    now: () => NOW, sleep: noSleep,
  });
  assert.equal(idle.status, 'idle');
  // Future timestamp (clock skew) is recent, never idle.
  const future = await checkActivity({
    fetchFn: async () => jsonRes({ lastActivity: NOW + 60 * 1000 }),
    now: () => NOW, sleep: noSleep,
  });
  assert.equal(future.status, 'recent');
});

test('checkActivity retries transient failures, then reports unknown', async () => {
  let calls = 0;
  const flaky = await checkActivity({
    fetchFn: async () => {
      calls++;
      if (calls < 3) throw new Error('connect timeout');
      return jsonRes({ lastActivity: NOW - 60 * 60 * 1000 });
    },
    now: () => NOW, sleep: noSleep,
  });
  assert.equal(flaky.status, 'idle');
  assert.equal(calls, 3);

  calls = 0;
  const down = await checkActivity({
    fetchFn: async () => { calls++; throw new Error('connect timeout'); },
    now: () => NOW, sleep: noSleep,
  });
  assert.equal(down.status, 'unknown');
  assert.equal(calls, 3);
  assert.match(down.error, /timeout/);
});

test('checkActivity treats non-200 and malformed payloads as unknown', async () => {
  for (const res of [
    jsonRes({}, false, 502),
    jsonRes({}),
    jsonRes({ lastActivity: 'soon' }),
    jsonRes({ lastActivity: NaN }),
    jsonRes(null),
  ]) {
    const r = await checkActivity({ fetchFn: async () => res, now: () => NOW, sleep: noSleep, attempts: 1 });
    assert.equal(r.status, 'unknown');
  }
});

// Fake actor recording lifecycle calls; ensureSuspended honours the guard
// the way actor.js does (consulted before issuance).
function fakeActor() {
  const calls = [];
  return {
    calls,
    ensureRunning: async () => { calls.push('ensureRunning'); return { ok: true }; },
    ensureSuspended: async (_deadline, opts = {}) => {
      calls.push('ensureSuspended');
      if (opts.shouldSuspend && !(await opts.shouldSuspend())) {
        return { ok: true, stdout: 'suspend skipped', skipped: true };
      }
      calls.push('suspend-issued');
      return { ok: true, stdout: 'suspended' };
    },
  };
}

const wakeOpts = (actor, checkActivityFn) => ({
  actor, checkActivity: checkActivityFn, sleep: noSleep, awakeMs: 0, log: () => {},
  closeStaleTabs: async () => null,
});

test('runWake does NOT suspend when activity is unknown (fail-safe)', async () => {
  const actor = fakeActor();
  const r = await runWake(wakeOpts(actor, async () => ({ status: 'unknown', error: 'timeout' })));
  assert.equal(r.ok, true);
  assert.equal(r.suspended, false);
  assert.equal(r.reason, 'activity-unknown');
  assert.deepEqual(actor.calls, ['ensureRunning']);
});

test('runWake does not suspend on recent activity', async () => {
  const actor = fakeActor();
  const r = await runWake(wakeOpts(actor, async () => ({ status: 'recent' })));
  assert.equal(r.ok, true);
  assert.equal(r.suspended, false);
  assert.deepEqual(actor.calls, ['ensureRunning']);
});

test('runWake suspends when idle, as before', async () => {
  const actor = fakeActor();
  const r = await runWake(wakeOpts(actor, async () => ({ status: 'idle' })));
  assert.equal(r.ok, true);
  assert.equal(r.suspended, true);
  assert.deepEqual(actor.calls, ['ensureRunning', 'ensureSuspended', 'suspend-issued']);
});

test('runWake aborts suspend if activity appears before issuance', async () => {
  const actor = fakeActor();
  let checks = 0;
  // Idle at decision time, user arrives before the suspend is issued.
  const check = async () => (++checks === 1 ? { status: 'idle' } : { status: 'recent' });
  const r = await runWake(wakeOpts(actor, check));
  assert.equal(r.ok, true);
  assert.equal(r.suspended, false);
  assert.equal(r.reason, 'suspend-skipped');
  assert.ok(!actor.calls.includes('suspend-issued'));
});

test('runWake aborts suspend if the recheck becomes indeterminate', async () => {
  const actor = fakeActor();
  let checks = 0;
  const check = async () => (++checks === 1 ? { status: 'idle' } : { status: 'unknown', error: 'timeout' });
  const r = await runWake(wakeOpts(actor, check));
  assert.equal(r.ok, true);
  assert.equal(r.suspended, false);
  assert.ok(!actor.calls.includes('suspend-issued'));
});
