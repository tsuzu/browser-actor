'use strict';
// Periodic wake (CronJob): resume the actor briefly so the 1Password
// extension's unlockedSessionKeepalive alarm can ping its server session,
// then sync-suspend again. Without this, a long snapshot freeze lets the
// session expire and the extension locks despite auto-lock=Never.
// Skips the suspend when the gateway saw user activity recently.
const { execFile } = require('child_process');

const TARGET = process.env.ATE_TARGET_ACTOR || 'browser/main';
const [atespace, actor] = TARGET.split('/');
const TOKEN_FILE = process.env.ATE_TOKEN_FILE || '/run/ate-token/token';
const ENDPOINT = process.env.ATE_ENDPOINT || 'api.ate-system.svc:443';
const ACTIVITY_URL = process.env.ACTIVITY_URL || 'http://browser-gateway.browser.svc:8080/api/activity';
const AWAKE_MS = parseInt(process.env.AWAKE_MS || '180000', 10);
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

(async () => {
  const t0 = Date.now();
  const r = await ate(['resume', 'actor', actor, '-a', atespace]);
  log('resume', r.ok ? `ok ${Date.now() - t0}ms` : `failed: ${r.stderr.trim()}`);
  if (!r.ok && !/already|running/i.test(r.stderr)) process.exit(1);
  await sleep(AWAKE_MS);
  try {
    const a = await (await fetch(ACTIVITY_URL, { signal: AbortSignal.timeout(10000) })).json();
    if (Date.now() - a.lastActivity < 10 * 60 * 1000) {
      log('recent user activity; leaving actor running');
      return;
    }
  } catch (e) { log('activity check failed, suspending anyway:', e.message); }
  const s = await ate(['suspend', 'actor', actor, '-a', atespace, '--mode', 'sync']);
  log('suspend', s.ok ? 'ok' : `failed: ${s.stderr.trim()}`);
  if (!s.ok) process.exit(1);
})().catch((e) => { log('wake error', e.message); process.exit(1); });
