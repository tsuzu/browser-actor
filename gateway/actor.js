'use strict';
// Shared actor lifecycle state machine for the gateway sidecar (suspend.js)
// and the hourly wake job (wake.js).
//
// Why this exists: on 2026-12-19 a substrate rollout recreated the worker
// pods and left the running actor in ACTOR_STATE_CRASHED. Resume is
// rejected from CRASHED ("AssignWorker prerequisite not met ... want
// ACTOR_STATE_SUSPENDED"); the only way back is `revert actor` to the
// latest snapshot, which lands in SUSPENDED, then resume. Neither the
// gateway pre-resume path nor the wake job did that, so the browser stayed
// down for ~15 hours until a manual revert. ensureRunning/ensureSuspended
// now drive through CRASHED automatically, wherever they are called from
// (user access via gateway pre-resume, hourly wake, sidecar watchdog).
const { execFile } = require('child_process');

const log = (...a) => console.log(new Date().toISOString(), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Default kubectl-ate runner, configured from the environment the same way
// suspend.js/wake.js always have been.
function defaultAte() {
  const tokenFile = process.env.ATE_TOKEN_FILE || '/run/ate-token/token';
  const endpoint = process.env.ATE_ENDPOINT || 'api.ate-system.svc:443';
  const base = ['--endpoint', endpoint, '--token-file', tokenFile];
  return (args, timeout = 300000) => new Promise((resolve) => {
    execFile('kubectl-ate', [...base, ...args], { timeout }, (e, stdout, stderr) => {
      resolve({ ok: !e, stdout: String(stdout || ''), stderr: String(stderr || (e && e.message) || '') });
    });
  });
}

function createActor(opts = {}) {
  const target = opts.target || process.env.ATE_TARGET_ACTOR || 'browser/main';
  const [atespace, actor] = target.split('/');
  const ate = opts.ate || defaultAte();
  const logFn = opts.log || log;
  const sleepFn = opts.sleep || sleep;
  const pollMs = opts.pollMs ?? 3000;
  const retryMs = opts.retryMs ?? 10000;
  // A SUSPENDING actor whose suspend RPC errored after the checkpoint
  // (observed 2026-12-15/16) never finishes on its own; re-issuing suspend
  // unsticks it. Give a healthy in-flight suspend this long first.
  const suspendingGraceMs = opts.suspendingGraceMs ?? 30000;

  async function actorState() {
    const r = await ate(['get', 'actor', actor, '-a', atespace, '-o', 'json'], 30000);
    if (!r.ok) return null;
    try { return JSON.parse(r.stdout).status.state; } catch { return null; }
  }

  async function revert() {
    const r = await ate(['revert', 'actor', actor, '-a', atespace]);
    logFn('revert', target, r.ok ? 'ok (to latest snapshot)' : `failed: ${r.stderr.trim()}`);
    return r;
  }

  // Drive the actor to RUNNING from any state, reverting out of CRASHED.
  async function ensureRunning(deadlineMs = 280000) {
    const deadline = Date.now() + deadlineMs;
    let suspendingSince = null;
    let lastState = null;
    for (;;) {
      const state = await actorState();
      lastState = state;
      if (state === 'ACTOR_STATE_RUNNING') return { ok: true, stdout: 'running' };
      if (state === 'ACTOR_STATE_SUSPENDED') {
        suspendingSince = null;
        const r = await ate(['resume', 'actor', actor, '-a', atespace]);
        if (!r.ok) logFn('resume attempt failed:', r.stderr.trim());
        // Verify via the loop: resume returning ok is not proof of RUNNING.
      } else if (state === 'ACTOR_STATE_CRASHED') {
        suspendingSince = null;
        logFn('actor CRASHED; reverting to latest snapshot before resume');
        const r = await revert();
        if (!r.ok) await sleepFn(retryMs);
      } else if (state === 'ACTOR_STATE_SUSPENDING') {
        if (suspendingSince === null) suspendingSince = Date.now();
        if (Date.now() - suspendingSince >= suspendingGraceMs) {
          logFn('actor stuck SUSPENDING; re-issuing suspend to unstick');
          const r = await ate(['suspend', 'actor', actor, '-a', atespace, '--mode', 'sync']);
          logFn('suspend (unstick)', r.ok ? 'ok' : `failed: ${r.stderr.trim()}`);
          suspendingSince = Date.now();
        }
      } else {
        // RESUMING, unknown, or a transient API error: wait and re-check.
        // A resume started by the router may be cancelled by its timeout;
        // once the actor falls back to SUSPENDED the loop retries via API.
        suspendingSince = null;
      }
      if (Date.now() > deadline) {
        return { ok: false, stderr: `timeout waiting for RUNNING (state=${lastState})` };
      }
      await sleepFn(pollMs);
    }
  }

  // Drive the actor to SUSPENDED from any state. CRASHED reverts straight
  // to the snapshot, which is the suspended state we want anyway.
  //
  // opts.shouldSuspend, when given, is re-checked immediately before every
  // suspend/revert issuance. If it turns false (user became active, or
  // activity became indeterminate), stop issuing and return
  // { ok: true, skipped: true } instead of fighting a concurrent resume:
  // without this, the loop sees RUNNING after each viewer resume and
  // re-suspends, tug-of-war checkpointing for minutes (2026-12-20).
  // A suspend already in flight may still complete; the viewer's
  // pre-resume then brings the actor back exactly once.
  async function ensureSuspended(deadlineMs = 280000, opts = {}) {
    const deadline = Date.now() + deadlineMs;
    let lastState = null;
    for (;;) {
      const state = await actorState();
      lastState = state;
      if (state === 'ACTOR_STATE_SUSPENDED') return { ok: true, stdout: 'suspended' };
      const issuable = state === 'ACTOR_STATE_CRASHED'
        || state === 'ACTOR_STATE_RUNNING'
        || state === 'ACTOR_STATE_SUSPENDING';
      if (issuable && opts.shouldSuspend && !(await opts.shouldSuspend())) {
        logFn('suspend aborted by guard; leaving actor as-is');
        return { ok: true, stdout: 'suspend skipped', skipped: true };
      }
      if (state === 'ACTOR_STATE_CRASHED') {
        logFn('actor CRASHED; reverting to latest snapshot (= suspended)');
        const r = await revert();
        if (!r.ok) await sleepFn(retryMs);
      } else if (state === 'ACTOR_STATE_RUNNING' || state === 'ACTOR_STATE_SUSPENDING') {
        // Re-issuing suspend is also what unsticks a stuck SUSPENDING.
        const r = await ate(['suspend', 'actor', actor, '-a', atespace, '--mode', 'sync']);
        logFn('suspend', target, r.ok ? 'ok' : `failed (state=${state}): ${r.stderr.trim()}`);
        if (!r.ok) await sleepFn(retryMs);
      }
      // RESUMING/unknown/transient: wait and re-check.
      if (Date.now() > deadline) {
        return { ok: false, stderr: `timeout waiting for SUSPENDED (state=${lastState})` };
      }
      await sleepFn(pollMs);
    }
  }

  return { target, actorState, ensureRunning, ensureSuspended };
}

module.exports = { createActor };
