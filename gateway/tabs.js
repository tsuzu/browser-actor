'use strict';
// Automatic closing of long-unused tabs, to keep the actor sandbox under
// its memory limit (2026-12-31 01:20 JST: ate worker killed the sandbox
// at 6.47GB over the 6Gi limit, reverting mid-task; working set was
// ~5.9GB with only 13 tabs, chronically ~97% of limit).
//
// How "unused" is judged: CDP /json/list exposes no last-accessed time
// and every tab reports visibilityState=visible in this headful setup,
// so the gateway tracks tabs itself. A tab counts as used when it first
// appears or when its URL/title changes (navigation, SPA route change,
// title updates such as unread counts). A tab with no observed change
// for TAB_CLOSE_AFTER_MS (default 24h) is closed. State lives in the
// gateway process memory: a gateway restart reseeds every tab as
// just-used, which only delays closing (fail-safe direction).
//
// The check runs from the hourly wake CronJob while the actor is
// already resumed for the 1Password keepalive, so it causes no extra
// resume. Internal CDP traffic carries x-browser-internal from loopback
// and does not count as user activity (see proxy.js), so the wake
// job's suspend decision is unaffected.
//
// Never closed: non-page targets, chrome:// / chrome-extension:// /
// about: / devtools: pages (extension popups incl. 1Password), the
// most recently changed tab (best available proxy for the foreground
// tab), tabs with unsaved form input (value differs from default), and
// anything that would take the tab count below TAB_KEEP_MIN. A safety
// cap (TAB_MAX) closes oldest-unchanged tabs beyond it even before the
// age threshold, with the same exclusions.
//
// blob: / data: / view-source: are NOT exempt: they are web-origin
// content (e.g. Webull document tabs). Exempting them let 48 dead
// blob tabs accumulate and, because the cap counted exempt tabs while
// candidates were non-exempt only, real tabs got closed in their place
// (2027-01-02). A blob: tab whose title is the blob URL itself is a
// failed load (session restore after cold boot: blob URLs do not
// survive it, so restored tabs are error pages with nothing in them);
// those are immediate candidates, bypassing age/cap/keep-min, after a
// DOM probe confirms the error page. The cap counts non-exempt tabs
// only, so exempt tabs never create pressure on real ones.
const CLOSE_AFTER_MS = parseInt(process.env.TAB_CLOSE_AFTER_MS || String(24 * 3600 * 1000), 10);
const KEEP_MIN = parseInt(process.env.TAB_KEEP_MIN || '5', 10);
const TAB_MAX = parseInt(process.env.TAB_MAX || '25', 10);
const log = (...a) => console.log(new Date().toISOString(), ...a);

// tabId -> { url, title, lastChange }
const seen = new Map();

function cleanUrl(u) {
  try { const x = new URL(u); return x.origin + x.pathname; } catch { return String(u).slice(0, 80); }
}

function isExempt(url) {
  return /^(chrome|chrome-extension|about|devtools):/i.test(url || '');
}

// Failed-load signature for a blob: tab: Chrome titles the error page
// with the URL itself. A live blob document (PDF viewer etc.) carries
// a document title or an empty one. Suspected-dead tabs are confirmed
// by DOM probe before closing (see closeStaleTabs); a tab probed alive
// is marked notDead in state and treated as a normal tab until its
// URL/title changes.
function isSuspectedDead(target, entry) {
  return /^blob:/i.test(target.url || '') && target.title === target.url && !(entry && entry.notDead);
}

// Pure decision step, exported for tests. Mutates `state` (the seen map)
// to record observations, returns { candidates, tabs } where candidates
// are page targets eligible for closing, oldest-unchanged first.
function decide(targets, state, now, opts = {}) {
  const closeAfterMs = opts.closeAfterMs ?? CLOSE_AFTER_MS;
  const keepMin = opts.keepMin ?? KEEP_MIN;
  const tabMax = opts.tabMax ?? TAB_MAX;
  const pages = targets.filter((t) => t.type === 'page' && t.id);
  const present = new Set(pages.map((t) => t.id));
  for (const id of [...state.keys()]) if (!present.has(id)) state.delete(id);
  for (const t of pages) {
    const prev = state.get(t.id);
    if (!prev || prev.url !== t.url || prev.title !== t.title) {
      state.set(t.id, { url: t.url, title: t.title, lastChange: now });
    }
  }
  const dead = pages
    .filter((t) => !isExempt(t.url) && isSuspectedDead(t, state.get(t.id)))
    .map((t) => ({ target: t, ageMs: now - state.get(t.id).lastChange, dead: true }));
  const deadIds = new Set(dead.map((e) => e.target.id));
  // Most recently changed tab is the foreground proxy: never close it.
  // Dead tabs do not count: closing them is the point, and one of them
  // being "newest" must not shield it or expose a real tab.
  let newestId = null; let newestAt = -1;
  for (const t of pages.filter((p) => !isExempt(p.url) && !deadIds.has(p.id))) {
    const at = state.get(t.id).lastChange;
    if (at > newestAt) { newestAt = at; newestId = t.id; }
  }
  const eligible = pages
    .filter((t) => t.id !== newestId && !isExempt(t.url) && !deadIds.has(t.id))
    .map((t) => ({ target: t, ageMs: now - state.get(t.id).lastChange }))
    .sort((a, b) => b.ageMs - a.ageMs);
  // Cap pressure comes from non-exempt tabs only (dead ones excluded:
  // they are already leaving). Exempt tabs must not push real tabs out.
  const counted = pages.filter((p) => !isExempt(p.url) && !deadIds.has(p.id)).length;
  const overCap = Math.max(0, counted - tabMax);
  const candidates = [...dead];
  let normal = 0;
  for (const e of eligible) {
    // Keep-min guards normal closures against the post-close total;
    // dead closures bypass it (an error page is not a tab worth keeping).
    if (pages.length - dead.length - normal <= keepMin) break;
    if (e.ageMs >= closeAfterMs || normal < overCap) { candidates.push(e); normal++; }
  }
  return { candidates, tabs: pages.length };
}

// Unsaved-input probe: any input/textarea whose current value differs
// from its default. Search boxes prefilled by the page have value ==
// defaultValue, so they do not block closing. Errors/timeouts count as
// dirty (fail-safe: keep the tab).
async function hasUnsavedInput(cdpSession, target) {
  if (!target.webSocketDebuggerUrl) return true;
  let s;
  try {
    s = await cdpSession(new URL(target.webSocketDebuggerUrl).pathname);
    const expr = `[...document.querySelectorAll('input,textarea')].some(e =>
      e.type !== 'hidden' && e.type !== 'password' &&
      typeof e.value === 'string' && e.value !== (e.defaultValue || ''))`;
    const r = await Promise.race([
      s.send('Runtime.evaluate', { expression: expr, returnByValue: true }),
      new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 5000)),
    ]);
    const v = r.result && r.result.result && r.result.result.value;
    return v !== false;
  } catch {
    return true;
  } finally {
    if (s) s.close();
  }
}

// Error-page confirmation for suspected-dead blob tabs. Returns true
// only when the DOM is Chrome's neterror page; false when a live
// document answered; null on probe error/timeout (fail-safe: keep and
// retry next run, without marking the tab alive).
async function probeErrorPage(cdpSession, target) {
  if (!target.webSocketDebuggerUrl) return null;
  let s;
  try {
    s = await cdpSession(new URL(target.webSocketDebuggerUrl).pathname);
    const expr = `!!document.querySelector('#main-frame-error, .main-frame-error')`;
    const r = await Promise.race([
      s.send('Runtime.evaluate', { expression: expr, returnByValue: true }),
      new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 5000)),
    ]);
    const v = r.result && r.result.result && r.result.result.value;
    return typeof v === 'boolean' ? v : null;
  } catch {
    return null;
  } finally {
    if (s) s.close();
  }
}

// deps: { listTargets, closeTarget, cdpSession } — injected by proxy.js
// (internal CDP) and by tests. Returns a summary object; also logs one
// line per closed tab (title + origin/path only, no query strings).
async function closeStaleTabs(deps, opts = {}) {
  const now = opts.now || Date.now();
  const state = opts.state || seen;
  const targets = await deps.listTargets();
  const { candidates, tabs } = decide(targets, state, now, opts);
  const closed = [];
  const kept = [];
  for (const { target, ageMs, dead } of candidates) {
    if (opts.dryRun) { kept.push({ id: target.id, reason: 'dry-run' }); continue; }
    if (dead) {
      const err = await probeErrorPage(deps.cdpSession, target);
      if (err === false) {
        // Live document that merely titles itself with its URL: mark
        // alive so it is judged as a normal tab from now on.
        const entry = state.get(target.id) || { url: target.url, title: target.title, lastChange: now };
        state.set(target.id, { ...entry, notDead: true });
        kept.push({ id: target.id, reason: 'blob-alive' });
        continue;
      }
      if (err === null) {
        kept.push({ id: target.id, reason: 'dead-probe-failed' });
        continue;
      }
      // Confirmed error page: no unsaved-input probe, nothing to save.
    } else if (await hasUnsavedInput(deps.cdpSession, target)) {
      // Treat as used now so we do not re-probe it every hour.
      state.set(target.id, { url: target.url, title: target.title, lastChange: now });
      kept.push({ id: target.id, reason: 'unsaved-input' });
      continue;
    }
    try {
      await deps.closeTarget(target.id);
      state.delete(target.id);
      closed.push({ title: (target.title || '').slice(0, 80), url: cleanUrl(target.url), ageHours: Math.round(ageMs / 360000) / 10 });
      log('tab-close: closed', JSON.stringify(closed[closed.length - 1]));
    } catch (e) {
      kept.push({ id: target.id, reason: `close-failed: ${e.message}` });
    }
  }
  const summary = {
    tabsBefore: tabs,
    tabsAfter: tabs - closed.length,
    candidates: candidates.length,
    closed,
    kept: kept.length,
    dryRun: !!opts.dryRun,
  };
  log('tab-close:', JSON.stringify({ ...summary, closed: closed.length }));
  return summary;
}

module.exports = { decide, closeStaleTabs, isExempt, isSuspectedDead, cleanUrl, CLOSE_AFTER_MS, KEEP_MIN, TAB_MAX };
