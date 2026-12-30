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
  return /^(chrome|chrome-extension|about|devtools|view-source|data|blob):/i.test(url || '');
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
  if (pages.length <= keepMin) return { candidates: [], tabs: pages.length };
  // Most recently changed tab is the foreground proxy: never close it.
  let newestId = null; let newestAt = -1;
  for (const t of pages.filter((p) => !isExempt(p.url))) {
    const at = state.get(t.id).lastChange;
    if (at > newestAt) { newestAt = at; newestId = t.id; }
  }
  const eligible = pages
    .filter((t) => t.id !== newestId && !isExempt(t.url))
    .map((t) => ({ target: t, ageMs: now - state.get(t.id).lastChange }))
    .sort((a, b) => b.ageMs - a.ageMs);
  const overCap = Math.max(0, pages.length - tabMax);
  const candidates = [];
  for (const e of eligible) {
    if (pages.length - candidates.length <= keepMin) break;
    if (e.ageMs >= closeAfterMs || candidates.length < overCap) candidates.push(e);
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
  for (const { target, ageMs } of candidates) {
    if (opts.dryRun) { kept.push({ id: target.id, reason: 'dry-run' }); continue; }
    if (await hasUnsavedInput(deps.cdpSession, target)) {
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

module.exports = { decide, closeStaleTabs, isExempt, cleanUrl, CLOSE_AFTER_MS, KEEP_MIN, TAB_MAX };
