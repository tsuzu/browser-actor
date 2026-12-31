'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { classifyProbe, startUrl, shouldRedirect, GUARD_MS } = require('../public/reauth');

test('probe classification: expired oauth2-proxy session is unauthenticated', () => {
  // fetch redirect:'manual' turns the 302 to Pocket ID into opaqueredirect.
  assert.equal(classifyProbe({ type: 'opaqueredirect', status: 0 }), 'unauthenticated');
  assert.equal(classifyProbe({ type: 'basic', status: 401 }), 'unauthenticated');
  assert.equal(classifyProbe({ type: 'basic', status: 403 }), 'unauthenticated');
});

test('probe classification: live session and transient failures do not redirect', () => {
  assert.equal(classifyProbe({ type: 'basic', status: 200 }), 'authenticated');
  assert.equal(classifyProbe({ type: 'basic', status: 503 }), 'unknown');
  assert.equal(classifyProbe({ type: 'basic', status: 404 }), 'unknown');
  assert.equal(classifyProbe(null), 'unknown');
});

test('startUrl preserves path, search and #t=<tab> hash via rd', () => {
  const url = startUrl({ pathname: '/', search: '?dpr=1.5', hash: '#t=ABC123' });
  assert.equal(url, '/oauth2/start?rd=' + encodeURIComponent('/?dpr=1.5#t=ABC123'));
  assert.equal(decodeURIComponent(url.split('rd=')[1]), '/?dpr=1.5#t=ABC123');
  assert.equal(startUrl({ pathname: '/', search: '', hash: '' }), '/oauth2/start?rd=%2F');
});

test('redirect guard prevents a tight re-auth loop but eventually retries', () => {
  const t0 = 1_000_000;
  assert.equal(shouldRedirect(t0, 0), true);
  assert.equal(shouldRedirect(t0 + 1000, t0), false);
  assert.equal(shouldRedirect(t0 + GUARD_MS - 1, t0), false);
  assert.equal(shouldRedirect(t0 + GUARD_MS, t0), true);
});

test('gateway and actor viewer copies stay in sync for re-auth recovery', () => {
  const root = path.join(__dirname, '..', '..');
  const gw = fs.readFileSync(path.join(root, 'gateway/public/reauth.js'), 'utf8');
  const actor = fs.readFileSync(path.join(root, 'public/reauth.js'), 'utf8');
  assert.equal(gw, actor);
  for (const p of ['gateway/public/viewer.js', 'public/viewer.js']) {
    const src = fs.readFileSync(path.join(root, p), 'utf8');
    assert.match(src, /probeAuth\(\)/, p);
    assert.match(src, /redirect: 'manual'/, p);
    assert.match(src, /Reauth\.startUrl\(location\)/, p);
  }
  for (const p of ['gateway/public/viewer.html', 'public/viewer.html']) {
    assert.match(fs.readFileSync(path.join(root, p), 'utf8'), /\/static\/reauth\.js/, p);
  }
});
