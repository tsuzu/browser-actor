'use strict';
// Actor lifecycle hook for the gateway proxy:
//   POST /suspend -> kubectl-ate suspend actor (sync mode, returns once the
//                    snapshot is durable in object storage)
//   POST /resume  -> kubectl-ate resume actor, waiting until RUNNING.
//                    The router's auto-resume is bound by its 30s request
//                    timeout, which cancels slow snapshot downloads on a
//                    cold worker; resuming through the API first avoids
//                    that cancel-and-retry loop.
const http = require('http');
const { execFile } = require('child_process');

const PORT = parseInt(process.env.SUSPEND_PORT || '8090', 10);
const TARGET = process.env.ATE_TARGET_ACTOR || 'browser/main';
const [atespace, actor] = TARGET.split('/');
const TOKEN_FILE = process.env.ATE_TOKEN_FILE || '/run/ate-token/token';
const ENDPOINT = process.env.ATE_ENDPOINT || 'api.ate-system.svc:443';
const BASE = ['--endpoint', ENDPOINT, '--token-file', TOKEN_FILE];

const log = (...a) => console.log(new Date().toISOString(), ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function ate(args, timeout = 300000) {
  return new Promise((resolve) => {
    execFile('kubectl-ate', [...BASE, ...args], { timeout }, (e, stdout, stderr) => {
      resolve({ ok: !e, stdout: String(stdout || ''), stderr: String(stderr || (e && e.message) || '') });
    });
  });
}

async function actorState() {
  const r = await ate(['get', 'actor', actor, '-a', atespace, '-o', 'json'], 30000);
  if (!r.ok) return null;
  try { return JSON.parse(r.stdout).status.state; } catch { return null; }
}

async function resume() {
  const deadline = Date.now() + 280000;
  for (;;) {
    const state = await actorState();
    if (state === 'ACTOR_STATE_RUNNING') return { ok: true, stdout: 'already running' };
    if (state === 'ACTOR_STATE_SUSPENDED') {
      const r = await ate(['resume', 'actor', actor, '-a', atespace]);
      if (r.ok) return r;
      log('resume attempt failed:', r.stderr.trim());
    }
    // RESUMING/SUSPENDING or transient error: wait and re-check. A resume
    // started by the router may be cancelled by its timeout; once the actor
    // falls back to SUSPENDED the loop above retries through the API.
    if (Date.now() > deadline) return { ok: false, stderr: `timeout waiting for RUNNING (state=${state})` };
    await sleep(3000);
  }
}

let resumeInFlight = null;

http.createServer(async (req, res) => {
  if (req.method !== 'POST') { res.writeHead(405); return res.end(); }
  const path = new URL(req.url, 'http://x').pathname;
  if (path === '/suspend') {
    // Retry: a suspend RPC erroring after checkpoint leaves the actor in
    // SUSPENDING with no self-recovery; re-issuing suspend unsticks it.
    let r = { ok: false, stderr: 'not attempted' };
    const deadline = Date.now() + 280000;
    for (;;) {
      if ((await actorState()) === 'ACTOR_STATE_SUSPENDED') { r = { ok: true, stdout: 'already suspended' }; break; }
      r = await ate(['suspend', 'actor', actor, '-a', atespace, '--mode', 'sync']);
      log('suspend', TARGET, r.ok ? 'ok' : `failed: ${r.stderr.trim()}`);
      if (r.ok || Date.now() > deadline) break;
      await sleep(10000);
    }
    res.writeHead(r.ok ? 200 : 500, { 'content-type': 'text/plain' });
    return res.end(r.ok ? r.stdout : r.stderr);
  }
  if (path === '/resume') {
    if (!resumeInFlight) {
      resumeInFlight = resume().finally(() => { resumeInFlight = null; });
    }
    const r = await resumeInFlight;
    log('resume', TARGET, r.ok ? 'ok' : `failed: ${r.stderr.trim()}`);
    res.writeHead(r.ok ? 200 : 500, { 'content-type': 'text/plain' });
    return res.end(r.ok ? r.stdout : r.stderr);
  }
  res.writeHead(404); return res.end();
}).listen(PORT, '127.0.0.1', () => log(`lifecycle hook on 127.0.0.1:${PORT} for ${TARGET}`));
