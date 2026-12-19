'use strict';
// Periodic wake (CronJob): resume the actor briefly so the 1Password
// extension's unlockedSessionKeepalive alarm can ping its server session,
// then sync-suspend again. Without this, a long snapshot freeze lets the
// session expire and the extension locks despite auto-lock=Never.
// Skips the suspend when the gateway saw user activity recently.
//
// Recovery is part of the job, not an error path: if the actor is CRASHED
// (worker/substrate rollout, OOM, ...), ensureRunning reverts it to the
// latest snapshot and resumes. Before this, a crashed actor made every
// hourly wake fail identically until a human reverted it by hand.
const { createActor } = require('./actor');

const ACTIVITY_URL = process.env.ACTIVITY_URL || 'http://browser-gateway.browser.svc:8080/api/activity';
const AWAKE_MS = parseInt(process.env.AWAKE_MS || '180000', 10);
const log = (...a) => console.log(new Date().toISOString(), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const actor = createActor();

(async () => {
  const t0 = Date.now();
  const r = await actor.ensureRunning();
  log('resume done', r.ok ? `${Date.now() - t0}ms` : `failed: ${r.stderr}`);
  if (!r.ok) process.exit(1);
  await sleep(AWAKE_MS);
  try {
    const a = await (await fetch(ACTIVITY_URL, { signal: AbortSignal.timeout(10000) })).json();
    if (Date.now() - a.lastActivity < 10 * 60 * 1000) {
      log('recent user activity; leaving actor running');
      return;
    }
  } catch (e) { log('activity check failed, suspending anyway:', e.message); }
  const s = await actor.ensureSuspended();
  log('suspend done', s.ok ? 'ok' : `failed: ${s.stderr}`);
  if (!s.ok) process.exit(1);
})().catch((e) => { log('wake error', e.message); process.exit(1); });
