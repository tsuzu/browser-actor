'use strict';
// Actor lifecycle hook for the gateway proxy:
//   POST /suspend -> drive actor to SUSPENDED (sync snapshot, durable)
//   POST /resume  -> drive actor to RUNNING, reverting out of CRASHED
//                    first if needed. The router's auto-resume is bound by
//                    its 30s request timeout, which cancels slow snapshot
//                    downloads on a cold worker; resuming through the API
//                    first avoids that cancel-and-retry loop.
//
// Plus a watchdog: if the actor is found CRASHED (e.g. a substrate/worker
// rollout recreated its worker pod), revert to the latest snapshot and
// resume without waiting for the next user access or hourly wake, so the
// 1Password keepalive cadence is not broken for hours. Attempts are
// rate-limited so an actor that crashes on every resume is not hammered;
// user access (pre-resume) and the wake job still try regardless.
const http = require('http');
const { createActor } = require('./actor');

const PORT = parseInt(process.env.SUSPEND_PORT || '8090', 10);
const WATCHDOG_INTERVAL_MS = parseInt(process.env.WATCHDOG_INTERVAL_MS || '60000', 10);
const WATCHDOG_COOLDOWN_MS = parseInt(process.env.WATCHDOG_COOLDOWN_MS || '600000', 10);
const log = (...a) => console.log(new Date().toISOString(), ...a);

const actor = createActor();

// Serialize lifecycle operations: a suspend must not race a resume/revert.
let chain = Promise.resolve();
let opInFlight = false;
function enqueue(fn) {
  const p = chain.then(async () => {
    opInFlight = true;
    try { return await fn(); } finally { opInFlight = false; }
  });
  chain = p.catch(() => {});
  return p;
}

let lastWatchdogAttempt = 0;
async function watchdogTick() {
  if (opInFlight) return;
  if (Date.now() - lastWatchdogAttempt < WATCHDOG_COOLDOWN_MS) return;
  const state = await actor.actorState();
  if (state !== 'ACTOR_STATE_CRASHED') return;
  lastWatchdogAttempt = Date.now();
  log('watchdog: actor CRASHED; auto-reverting and resuming');
  const r = await enqueue(() => actor.ensureRunning());
  log('watchdog recovery', r.ok ? 'ok' : `failed: ${r.stderr}`);
}

if (WATCHDOG_INTERVAL_MS > 0) {
  setInterval(() => { watchdogTick().catch((e) => log('watchdog error', e.message)); }, WATCHDOG_INTERVAL_MS).unref();
}

http.createServer(async (req, res) => {
  if (req.method !== 'POST') { res.writeHead(405); return res.end(); }
  const path = new URL(req.url, 'http://x').pathname;
  if (path === '/suspend' || path === '/resume') {
    const verb = path.slice(1);
    const r = await enqueue(() => (verb === 'resume' ? actor.ensureRunning() : actor.ensureSuspended()));
    log(verb, actor.target, r.ok ? 'ok' : `failed: ${r.stderr}`);
    res.writeHead(r.ok ? 200 : 500, { 'content-type': 'text/plain' });
    return res.end(r.ok ? r.stdout : r.stderr);
  }
  res.writeHead(404); return res.end();
}).listen(PORT, '127.0.0.1', () => log(`lifecycle hook on 127.0.0.1:${PORT} for ${actor.target} (watchdog ${WATCHDOG_INTERVAL_MS}ms)`));
