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
//
// The suspend decision is fail-safe, never fail-open. On 2026-12-20 a wake
// job whose activity check timed out (gateway unreachable) logged
// "suspending anyway" and fought the viewer's resume for ~3 minutes,
// checkpointing repeatedly (snapshot gen102->108). "Cannot tell whether
// the user is active" must mean "do not suspend": the keepalive goal is
// already met by the resume, leaving the actor RUNNING only costs a
// worker slot, and the gateway's own 30-minute idle suspend is the
// backstop — its lastActivity resets to gateway start time, so it fires
// 30 minutes after the gateway recovers even if every wake check failed
// during the outage. The next hourly wake also retries the check.
const { createActor } = require('./actor');

const ACTIVITY_URL = process.env.ACTIVITY_URL || 'http://browser-gateway.browser.svc:8080/api/activity';
// Tab auto-close runs inside this awake window (actor already resumed
// for the keepalive) so it causes no extra resume; see tabs.js. The
// gateway endpoint does not count as user activity, so the suspend
// decision below is unaffected. Failures are logged, never fatal.
const TAB_CLOSE_URL = process.env.TAB_CLOSE_URL
  || ACTIVITY_URL.replace(/\/api\/activity$/, '/api/tabs/close-stale');
const AWAKE_MS = parseInt(process.env.AWAKE_MS || '180000', 10);
const RECENT_ACTIVITY_MS = 10 * 60 * 1000;
const log = (...a) => console.log(new Date().toISOString(), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Classify gateway activity as 'recent' | 'idle' | 'unknown'. Anything
// other than a well-formed response with a numeric lastActivity is
// 'unknown' (network error, timeout, non-200, malformed JSON, missing or
// non-numeric field) — callers must not suspend on 'unknown'.
// Retries absorb a transient blip so one dropped packet does not leave
// the actor running until the gateway idle suspend catches it.
async function checkActivity(opts = {}) {
  const url = opts.url || ACTIVITY_URL;
  const fetchFn = opts.fetchFn || fetch;
  const sleepFn = opts.sleep || sleep;
  const attempts = opts.attempts ?? 3;
  const retryMs = opts.retryMs ?? 5000;
  const timeoutMs = opts.timeoutMs ?? 10000;
  const now = opts.now || Date.now;
  let lastError = null;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      const res = await fetchFn(url, { signal: AbortSignal.timeout(timeoutMs) });
      if (!res.ok) throw new Error(`activity endpoint -> ${res.status}`);
      const body = await res.json();
      const lastActivity = body && body.lastActivity;
      if (typeof lastActivity !== 'number' || !Number.isFinite(lastActivity)) {
        throw new Error('activity endpoint returned no numeric lastActivity');
      }
      // A future timestamp (clock skew) counts as recent: fail-safe.
      const ageMs = now() - lastActivity;
      return { status: ageMs < RECENT_ACTIVITY_MS ? 'recent' : 'idle', lastActivity, ageMs };
    } catch (e) {
      lastError = e;
      if (attempt < attempts) await sleepFn(retryMs);
    }
  }
  return { status: 'unknown', error: lastError ? lastError.message : 'unknown error' };
}

async function closeStaleTabs(opts = {}) {
  const url = opts.url || TAB_CLOSE_URL;
  const fetchFn = opts.fetchFn || fetch;
  const logFn = opts.log || log;
  try {
    const res = await fetchFn(url, { method: 'POST', signal: AbortSignal.timeout(60000) });
    if (!res.ok) throw new Error(`tab-close endpoint -> ${res.status}`);
    const s = await res.json();
    logFn('tab-close', JSON.stringify({
      tabsBefore: s.tabsBefore, tabsAfter: s.tabsAfter,
      closed: (s.closed || []).map((c) => `${c.title} <${c.url}> ${c.ageHours}h`),
      kept: s.kept,
    }));
    return s;
  } catch (e) {
    logFn('tab-close failed (non-fatal):', e.message);
    return null;
  }
}

async function runWake(opts = {}) {
  const actor = opts.actor || createActor();
  const logFn = opts.log || log;
  const sleepFn = opts.sleep || sleep;
  const awakeMs = opts.awakeMs ?? AWAKE_MS;
  const check = opts.checkActivity || (() => checkActivity(opts.activityOpts));

  const t0 = Date.now();
  const r = await actor.ensureRunning();
  logFn('resume done', r.ok ? `${Date.now() - t0}ms` : `failed: ${r.stderr}`);
  if (!r.ok) return { ok: false, suspended: false, reason: 'resume-failed' };

  // Close long-unused tabs while awake; keep the total awake window
  // roughly awakeMs so the 1Password keepalive timing is unchanged.
  const tabClose = opts.closeStaleTabs || (() => closeStaleTabs({ log: logFn }));
  await tabClose();
  const remaining = awakeMs - (Date.now() - t0);
  if (remaining > 0) await sleepFn(remaining);

  const activity = await check();
  if (activity.status === 'recent') {
    logFn('recent user activity; leaving actor running');
    return { ok: true, suspended: false, reason: 'recent-activity' };
  }
  if (activity.status !== 'idle') {
    // Fail-safe: indeterminate activity never suspends. Keepalive is
    // already satisfied; gateway idle suspend / next wake will retry.
    logFn(`activity check indeterminate (${activity.error}); leaving actor running, not suspending`);
    return { ok: true, suspended: false, reason: 'activity-unknown' };
  }

  // Re-validate immediately before every suspend issuance inside
  // ensureSuspended: if the user arrives (or the check stops answering)
  // while a suspend is being driven, stop issuing instead of fighting
  // the viewer's resume. Single attempt here — an indeterminate recheck
  // aborts the suspend, which is the safe side.
  const shouldSuspend = async () => {
    const a = opts.checkActivity
      ? await check()
      : await checkActivity({ ...opts.activityOpts, attempts: 1 });
    if (a.status !== 'idle') {
      logFn(`activity recheck is ${a.status}${a.error ? ` (${a.error})` : ''}; aborting suspend`);
      return false;
    }
    return true;
  };

  const s = await actor.ensureSuspended(undefined, { shouldSuspend });
  if (s.skipped) {
    logFn('suspend skipped; leaving actor running');
    return { ok: true, suspended: false, reason: 'suspend-skipped' };
  }
  logFn('suspend done', s.ok ? 'ok' : `failed: ${s.stderr}`);
  return { ok: s.ok, suspended: s.ok, reason: s.ok ? 'suspended' : 'suspend-failed' };
}

if (require.main === module) {
  runWake()
    .then((r) => { if (!r.ok) process.exit(1); })
    .catch((e) => { log('wake error', e.message); process.exit(1); });
}

module.exports = { checkActivity, runWake, closeStaleTabs, RECENT_ACTIVITY_MS };
