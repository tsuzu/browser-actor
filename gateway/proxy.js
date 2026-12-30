'use strict';
// Thin mTLS reverse proxy: oauth2-proxy (Pocket ID) -> this -> atenet-router
// -> browser actor (viewer server on actor port 80).
// The router only admits allowlisted SPIFFE identities and resumes the
// suspended actor on demand; we present our pod certificate and pin the
// target actor with the ate-target-actor header (overwriting any client one).
const http = require('http');
const https = require('https');
const tls = require('tls');
const fs = require('fs');

const PORT = parseInt(process.env.PORT || '8080', 10);
const ROUTER_HOST = process.env.ROUTER_HOST || 'atenet-router.ate-system.svc';
const ROUTER_PORT = parseInt(process.env.ROUTER_PORT || '443', 10);
const TARGET = process.env.ATE_TARGET_ACTOR || 'browser/main';
const CERT_FILE = process.env.CERT_FILE || '/run/router-client/credential-bundle.pem';
const CA_FILE = process.env.CA_FILE || '/run/router-client/router-ca.pem';
const IDLE_SUSPEND_MS = parseInt(process.env.IDLE_SUSPEND_MS || '1800000', 10); // 30 min
const ATE_API = process.env.ATE_API || ''; // e.g. https://api.ate-system.svc (gRPC; suspend via sidecar hook)
const SUSPEND_HOOK = process.env.SUSPEND_HOOK || ''; // local URL to POST when idle

let lastActivity = Date.now();
const log = (...a) => console.log(new Date().toISOString(), ...a);

// Reload cert/CA on every connection: kubelet rotates the projected bundle.
function tlsOpts() {
  const bundle = fs.readFileSync(CERT_FILE);
  return {
    host: ROUTER_HOST, port: ROUTER_PORT, servername: ROUTER_HOST,
    cert: bundle, key: bundle, ca: fs.readFileSync(CA_FILE),
  };
}

// Viewer UI is served from the gateway so UI updates don't require a new
// actor image/template (which would lose the browser profile). Everything
// else (WS, CDP passthrough) is proxied to the actor.
const path = require('path');
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
function serveStatic(req, res) {
  const url = new URL(req.url, 'http://x');
  let file = null;
  if (url.pathname === '/') file = 'viewer.html';
  else {
    const m = url.pathname.match(/^\/static\/([\w.-]+)$/);
    if (m) file = m[1];
  }
  if (!file) return false;
  fs.readFile(path.join(__dirname, 'public', file), (err, data) => {
    if (err) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'content-type': MIME[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
    res.end(data);
  });
  return true;
}

// Extension menu API: enumerate installed extensions via CDP (through our
// own proxy port, so the router mTLS hop is reused) and open an extension
// page (popup/options) as a new tab. The viewer has no browser toolbar, so
// this is how extension UIs are reached.
function cdpSession(wsPath, internal) {
  return new Promise((resolve, reject) => {
    const ws = internal
      ? new WebSocket(`ws://127.0.0.1:${PORT}${wsPath}`, { headers: { 'x-browser-internal': '1' } })
      : new WebSocket(`ws://127.0.0.1:${PORT}${wsPath}`);
    let id = 0; const pend = new Map();
    ws.onmessage = (e) => { const m = JSON.parse(e.data); if (m.id && pend.has(m.id)) { pend.get(m.id)(m); pend.delete(m.id); } };
    ws.onerror = (e) => reject(new Error('cdp ws error'));
    ws.onopen = () => resolve({
      send: (method, params = {}) => new Promise((r) => { const i = ++id; pend.set(i, r); ws.send(JSON.stringify({ id: i, method, params })); }),
      close: () => ws.close(),
    });
  });
}
async function actorJson(p, internal) {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`,
    internal ? { headers: { 'x-browser-internal': '1' } } : undefined);
  if (!r.ok) throw new Error(`actor ${p} -> ${r.status}`);
  return r.json();
}
// Internal (loopback + header) traffic is the gateway's own housekeeping
// (tab auto-close): it must not count as user activity, or the hourly
// wake job would see fresh activity and never suspend. Public traffic
// arrives via oauth2-proxy from another pod, never loopback.
function isInternal(req) {
  const addr = req.socket && req.socket.remoteAddress;
  return (addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1')
    && req.headers['x-browser-internal'] === '1';
}
async function listExtensions() {
  const targets = await actorJson('/json/list');
  const seen = new Map();
  for (const t of targets) {
    const m = t.url.match(/^chrome-extension:\/\/([a-p]{32})\//);
    if (m && t.webSocketDebuggerUrl && !seen.has(m[1])) seen.set(m[1], t);
  }
  const out = [];
  for (const [extId, t] of seen) {
    let info = { id: extId, name: extId, popup: null, options: null };
    try {
      const s = await cdpSession(new URL(t.webSocketDebuggerUrl).pathname);
      const expr = `(() => { try { const mf = chrome.runtime.getManifest(); let name = mf.name || '';
        const mm = name.match(/^__MSG_(.+)__$/); if (mm) name = chrome.i18n.getMessage(mm[1]) || name;
        return JSON.stringify({ name, popup: (mf.action && mf.action.default_popup) || null,
          options: mf.options_page || (mf.options_ui && mf.options_ui.page) || null }); } catch (e) { return null; } })()`;
      const r = await s.send('Runtime.evaluate', { expression: expr, returnByValue: true });
      const v = r.result && r.result.result && r.result.result.value;
      if (v) info = { id: extId, ...JSON.parse(v) };
      s.close();
    } catch (e) { log('extension manifest error', extId, e.message); }
    out.push(info);
  }
  // Component extensions (Gemini in Chrome etc.) have no popup/options.
  return out.filter((e) => e.popup || e.options);
}
async function openExtensionPage(url) {
  if (!/^chrome-extension:\/\/[a-p]{32}\//.test(url)) throw new Error('bad extension url');
  const ver = await actorJson('/json/version');
  const s = await cdpSession(new URL(ver.webSocketDebuggerUrl).pathname);
  const r = await s.send('Target.createTarget', { url });
  s.close();
  if (r.error) throw new Error(JSON.stringify(r.error));
  return r.result;
}
async function handleApi(req, res) {
  const url = new URL(req.url, 'http://x');
  if (url.pathname === '/api/activity' && req.method === 'GET') {
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify({ lastActivity }));
    return true;
  }
  // Tab auto-close (see tabs.js). Called by the wake CronJob during the
  // hourly keepalive window via the cluster-internal service; does not
  // update lastActivity. ?dryRun=1 reports candidates without closing.
  if (url.pathname === '/api/tabs/close-stale' && req.method === 'POST') {
    try {
      const { closeStaleTabs } = require('./tabs');
      const summary = await closeStaleTabs({
        listTargets: () => actorJson('/json/list', true),
        closeTarget: async (id) => {
          const r = await fetch(`http://127.0.0.1:${PORT}/json/close/${id}`,
            { headers: { 'x-browser-internal': '1' } });
          if (!r.ok) throw new Error(`close -> ${r.status}`);
        },
        cdpSession: (p) => cdpSession(p, true),
      }, { dryRun: url.searchParams.get('dryRun') === '1' });
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify(summary));
    } catch (e) {
      log('tab-close error', e.message);
      res.writeHead(502, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: e.message }));
    }
    return true;
  }
  if (url.pathname === '/api/extensions' && req.method === 'GET') {
    lastActivity = Date.now();
    try {
      const exts = await listExtensions();
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify(exts));
    } catch (e) { log('listExtensions error', e.message); res.writeHead(502); res.end('bad gateway'); }
    return true;
  }
  if (url.pathname === '/api/extensions/open' && req.method === 'POST') {
    lastActivity = Date.now();
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', async () => {
      try {
        const { url: extUrl } = JSON.parse(body || '{}');
        await openExtensionPage(String(extUrl || ''));
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true}');
      } catch (e) { log('openExtension error', e.message); res.writeHead(400); res.end('bad request'); }
    });
    return true;
  }
  return false;
}

// Pre-resume: the router auto-resumes on request but cancels the restore
// when its 30s request timeout fires, so a slow snapshot download on a cold
// worker never completes and the viewer reconnects forever. Resume through
// the ate API (sidecar hook) before proxying instead.
const RESUME_HOOK = process.env.RESUME_HOOK || (SUSPEND_HOOK ? SUSPEND_HOOK.replace(/\/suspend$/, '/resume') : '');
let resumePromise = null;
let lastResumeOk = 0;
// Returns true when the actor is (believed) RUNNING. The resume hook also
// reverts a CRASHED actor to its latest snapshot, so a user access is
// itself a recovery trigger. On failure the caller answers 503 instead of
// proxying into the router, whose 404 for a crashed actor is what used to
// poison pooled upstream connections (see relayUpgrade).
async function ensureResumed() {
  if (!RESUME_HOOK) return true;
  if (Date.now() - lastResumeOk < 30000) return true;
  if (!resumePromise) {
    resumePromise = (async () => {
      const t0 = Date.now();
      try {
        const r = await fetch(RESUME_HOOK, { method: 'POST', signal: AbortSignal.timeout(290000) });
        log('pre-resume ->', r.status, `${Date.now() - t0}ms`);
        if (r.ok) lastResumeOk = Date.now();
        return r.ok;
      } catch (e) { log('pre-resume error', e.message); return false; }
    })().finally(() => { resumePromise = null; });
  }
  return resumePromise;
}

const server = http.createServer(async (req, res) => {
  if (req.url === '/healthz') { res.writeHead(200); return res.end('ok'); }
  if (serveStatic(req, res)) return;
  if (await handleApi(req, res)) return;
  if (!(await ensureResumed())) {
    res.writeHead(503, { 'content-type': 'text/plain', 'connection': 'close', 'retry-after': '5' });
    return res.end('actor not running; recovery in progress');
  }
  if (!isInternal(req)) lastActivity = Date.now();
  const headers = { ...req.headers, 'ate-target-actor': TARGET, host: ROUTER_HOST };
  delete headers['x-forwarded-for'];
  const up = https.request(
    { ...tlsOpts(), method: req.method, path: req.url, headers },
    (upRes) => { res.writeHead(upRes.statusCode, upRes.headers); upRes.pipe(res); },
  );
  up.on('error', (e) => { log('upstream error', e.message); if (!res.headersSent) res.writeHead(502); res.end('bad gateway'); });
  req.pipe(up);
});

// Relay an upgrade exchange with the router.
//
// The 101 case is a raw tunnel. Anything else (e.g. the router's 404 while
// the actor is crashed) MUST terminate the client connection after the
// response body: this socket has been detached from Node's HTTP parser by
// the 'upgrade' event, so if it stays open, the client (oauth2-proxy's Go
// transport) returns it to its connection pool as a healthy keep-alive
// connection. The next request reused on it is then piped raw to the
// router WITHOUT our ate-target-actor header injection, the router 404s
// it again, and every later viewer reconnect inherits the poisoned
// connection — the viewer loops on "reconnecting" even after the actor
// recovers, until the gateway pod restarts (observed 2026-12-19/20).
// So: buffer a non-101 response, rewrite it to Connection: close, send
// it, and end both sockets.
const UPGRADE_HEAD_TIMEOUT_MS = 30000;
const MAX_NON101_BYTES = 1024 * 1024;
function relayUpgrade(up, socket, onActivity) {
  let buf = Buffer.alloc(0);
  let decided = false;
  const timer = setTimeout(() => {
    if (!decided) { log('ws upgrade: upstream response timeout'); socket.destroy(); up.destroy(); }
  }, UPGRADE_HEAD_TIMEOUT_MS);
  timer.unref && timer.unref();

  function fail() { clearTimeout(timer); socket.destroy(); up.destroy(); }

  up.on('data', function onData(chunk) {
    if (decided) return;
    buf = Buffer.concat([buf, chunk]);
    if (buf.length > MAX_NON101_BYTES) { log('ws upgrade: non-101 response too large'); return fail(); }
    const headEnd = buf.indexOf('\r\n\r\n');
    if (headEnd === -1) return;
    const headText = buf.subarray(0, headEnd).toString('latin1');
    const status = parseInt((headText.split('\r\n')[0] || '').split(' ')[1], 10);
    if (status === 101) {
      decided = true;
      clearTimeout(timer);
      up.removeListener('data', onData);
      socket.write(buf);
      up.pipe(socket);
      socket.pipe(up);
      if (onActivity) socket.on('data', onActivity);
      return;
    }
    // Non-101: wait for the complete body before answering, so we can
    // close cleanly after it instead of truncating or hanging.
    const body = buf.subarray(headEnd + 4);
    const clMatch = headText.match(/^content-length:\s*(\d+)\s*$/im);
    const chunked = /^transfer-encoding:.*chunked/im.test(headText);
    let complete = false;
    if (clMatch) complete = body.length >= parseInt(clMatch[1], 10);
    else if (chunked) complete = /(?:^|\r\n)0\r\n\r\n$/.test(body.toString('latin1'));
    else complete = true; // no body framing: treat what we have as the body
    if (!complete) return;
    decided = true;
    clearTimeout(timer);
    up.removeListener('data', onData);
    log('ws upgrade: upstream answered', status, '; closing client connection');
    const lines = headText.split('\r\n').filter((l) => !/^connection:/i.test(l));
    lines.push('connection: close');
    socket.end(Buffer.concat([Buffer.from(lines.join('\r\n') + '\r\n\r\n', 'latin1'), body]));
    up.destroy();
  });
  up.on('end', () => { if (!decided) { decided = true; clearTimeout(timer); socket.end(buf); } });
  up.on('error', (e) => { log('ws upstream error', e.message); fail(); });
  socket.on('error', fail);
}

server.on('upgrade', async (req, socket, head) => {
  const internal = isInternal(req);
  if (!internal) lastActivity = Date.now();
  if (!(await ensureResumed())) {
    socket.end('HTTP/1.1 503 Service Unavailable\r\nconnection: close\r\ncontent-length: 0\r\nretry-after: 5\r\n\r\n');
    return;
  }
  const up = tls.connect(tlsOpts(), () => {
    const headers = { ...req.headers, 'ate-target-actor': TARGET, host: ROUTER_HOST };
    let raw = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (const [k, v] of Object.entries(headers)) raw += `${k}: ${v}\r\n`;
    raw += '\r\n';
    up.write(raw);
    if (head && head.length) up.write(head);
  });
  relayUpgrade(up, socket, internal ? null : () => { lastActivity = Date.now(); });
});

// Idle suspend: ask the suspend hook (kubectl-ate sidecar) to checkpoint the
// actor so the unlocked browser state moves to the snapshot store and the
// worker is freed. Resume is automatic on the next request via the router.
let suspending = false;
let suspendedAt = 0;
setInterval(async () => {
  if (!SUSPEND_HOOK || suspending) return;
  if (Date.now() - lastActivity < IDLE_SUSPEND_MS) return;
  if (suspendedAt > lastActivity) return; // already suspended; wait for activity
  suspending = true;
  try {
    const r = await fetch(SUSPEND_HOOK, { method: 'POST' });
    log('idle suspend hook ->', r.status);
    if (r.ok) { suspendedAt = Date.now(); lastResumeOk = 0; }
  } catch (e) { log('idle suspend hook error', e.message); }
  suspending = false;
}, 60000).unref();

if (require.main === module) {
  server.listen(PORT, '0.0.0.0', () => log(`gateway proxy on ${PORT} -> ${TARGET} via ${ROUTER_HOST}:${ROUTER_PORT}`));
}

module.exports = { relayUpgrade };
