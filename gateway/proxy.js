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

const server = http.createServer((req, res) => {
  if (req.url === '/healthz') { res.writeHead(200); return res.end('ok'); }
  if (serveStatic(req, res)) return;
  lastActivity = Date.now();
  const headers = { ...req.headers, 'ate-target-actor': TARGET, host: ROUTER_HOST };
  delete headers['x-forwarded-for'];
  const up = https.request(
    { ...tlsOpts(), method: req.method, path: req.url, headers },
    (upRes) => { res.writeHead(upRes.statusCode, upRes.headers); upRes.pipe(res); },
  );
  up.on('error', (e) => { log('upstream error', e.message); if (!res.headersSent) res.writeHead(502); res.end('bad gateway'); });
  req.pipe(up);
});

server.on('upgrade', (req, socket, head) => {
  lastActivity = Date.now();
  const up = tls.connect(tlsOpts(), () => {
    const headers = { ...req.headers, 'ate-target-actor': TARGET, host: ROUTER_HOST };
    let raw = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (const [k, v] of Object.entries(headers)) raw += `${k}: ${v}\r\n`;
    raw += '\r\n';
    up.write(raw);
    if (head && head.length) up.write(head);
    up.pipe(socket); socket.pipe(up);
  });
  const done = () => { socket.destroy(); up.destroy(); };
  up.on('error', (e) => { log('ws upstream error', e.message); done(); });
  socket.on('error', done);
  socket.on('data', () => { lastActivity = Date.now(); });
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
    if (r.ok) suspendedAt = Date.now(); // next request resumes via router
  } catch (e) { log('idle suspend hook error', e.message); }
  suspending = false;
}, 60000).unref();

server.listen(PORT, '0.0.0.0', () => log(`gateway proxy on ${PORT} -> ${TARGET} via ${ROUTER_HOST}:${ROUTER_PORT}`));
