'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const { decide, closeStaleTabs } = require('../tabs');

const H = 3600 * 1000;
const page = (id, url, title = id) => ({ id, type: 'page', url, title, webSocketDebuggerUrl: `ws://x/devtools/page/${id}` });
const opts = { closeAfterMs: 24 * H, keepMin: 2, tabMax: 25 };

test('first observation seeds everything, closes nothing', () => {
  const state = new Map();
  const tabs = [page('a', 'https://a.example/'), page('b', 'https://b.example/'), page('c', 'https://c.example/')];
  const { candidates } = decide(tabs, state, 1000, opts);
  assert.equal(candidates.length, 0);
  assert.equal(state.size, 3);
});

test('unchanged tab older than threshold is a candidate; changed tab is not', () => {
  const state = new Map();
  const t0 = 0;
  decide([page('a', 'https://a.example/'), page('b', 'https://b.example/'), page('c', 'https://c.example/')], state, t0, opts);
  // 25h later: b navigated (title change), a and c untouched.
  const { candidates } = decide(
    [page('a', 'https://a.example/'), page('b', 'https://b.example/', 'b2'), page('c', 'https://c.example/')],
    state, 25 * H, opts);
  // keepMin=2, so only the single oldest (a or c) may close; b is newest.
  assert.equal(candidates.length, 1);
  assert.notEqual(candidates[0].target.id, 'b');
});

test('exempt schemes and newest tab are never candidates', () => {
  const state = new Map();
  const tabs = [
    page('ext', 'chrome-extension://aagbjpmhfnebmaefglhefbkmadoogonj/popup.html'),
    page('int', 'chrome://signin/'),
    page('old', 'https://old.example/'),
    page('new', 'https://new.example/'),
  ];
  decide(tabs, state, 0, { ...opts, keepMin: 1 });
  const { candidates } = decide(tabs, state, 72 * H, { ...opts, keepMin: 1 });
  const ids = candidates.map((c) => c.target.id);
  assert.ok(!ids.includes('ext') && !ids.includes('int'));
  assert.equal(ids.length, 1); // only one of old/new; the other is newest-proxy
});

test('cap closes oldest beyond TAB_MAX even before threshold', () => {
  const state = new Map();
  const tabs = Array.from({ length: 6 }, (_, i) => page(`t${i}`, `https://t${i}.example/`));
  decide(tabs, state, 0, { closeAfterMs: 24 * H, keepMin: 2, tabMax: 4 });
  // Stagger lastChange: t0 oldest ... t5 newest.
  tabs.forEach((t, i) => state.get(t.id).lastChange = i * H);
  const { candidates } = decide(tabs, state, 6 * H, { closeAfterMs: 24 * H, keepMin: 2, tabMax: 4 });
  assert.deepEqual(candidates.map((c) => c.target.id), ['t0', 't1']);
});

test('closeStaleTabs closes candidates, keeps unsaved-input tabs', async () => {
  const state = new Map();
  const tabs = [page('a', 'https://a.example/x?token=secret'), page('b', 'https://b.example/'), page('c', 'https://c.example/')];
  decide(tabs, state, 0, { ...opts, keepMin: 1 });
  state.get('a').lastChange = 0;
  state.get('b').lastChange = 0;
  state.get('c').lastChange = 25 * H; // newest
  const closedIds = [];
  const summary = await closeStaleTabs({
    listTargets: async () => tabs,
    closeTarget: async (id) => { closedIds.push(id); },
    // a has unsaved input, b does not
    cdpSession: async (path) => ({
      send: async () => ({ result: { result: { value: path.endsWith('/a') } } }),
      close: () => {},
    }),
  }, { now: 25 * H, state, ...opts, keepMin: 1 });
  assert.deepEqual(closedIds, ['b']);
  assert.equal(summary.tabsBefore, 3);
  assert.equal(summary.tabsAfter, 2);
  assert.equal(summary.kept, 1);
  // a was re-stamped as used so it is not re-probed next hour
  assert.equal(state.get('a').lastChange, 25 * H);
});

test('stale blob tab is a candidate (blob is not exempt)', () => {
  const state = new Map();
  const blobUrl = 'blob:https://www.webull.co.jp/11111111-2222-3333-4444-555555555555';
  const tabs = [
    page('doc', blobUrl, '取引報告書'),
    page('a', 'https://a.example/'),
    page('b', 'https://b.example/'),
  ];
  decide(tabs, state, 0, { ...opts, keepMin: 1 });
  state.get('a').lastChange = 25 * H;
  state.get('b').lastChange = 25 * H; // newest proxy among a/b
  const { candidates } = decide(tabs, state, 25 * H, { ...opts, keepMin: 1 });
  assert.deepEqual(candidates.map((c) => c.target.id), ['doc']);
});

test('live blob tabs count toward the cap', () => {
  const state = new Map();
  const tabs = [
    ...Array.from({ length: 4 }, (_, i) =>
      page(`blob${i}`, `blob:https://www.webull.co.jp/id-${i}`, `書類${i}`)),
    page('a', 'https://a.example/'),
    page('b', 'https://b.example/'),
  ];
  const o = { closeAfterMs: 24 * H, keepMin: 1, tabMax: 4 };
  decide(tabs, state, 0, o);
  tabs.forEach((t, i) => state.get(t.id).lastChange = i * H); // blob0 oldest
  const { candidates } = decide(tabs, state, 6 * H, o);
  // 6 counted tabs, cap 4: two oldest (live blobs) close before threshold.
  assert.deepEqual(candidates.map((c) => c.target.id), ['blob0', 'blob1']);
});

test('exempt tabs create no cap pressure on real tabs', () => {
  const state = new Map();
  const tabs = [
    ...Array.from({ length: 10 }, (_, i) =>
      page(`ext${i}`, `chrome-extension://aagbjpmhfnebmaefglhefbkmadoogonj/p${i}.html`)),
    page('a', 'https://a.example/'),
    page('b', 'https://b.example/'),
  ];
  const o = { closeAfterMs: 24 * H, keepMin: 1, tabMax: 4 };
  decide(tabs, state, 0, o);
  const { candidates } = decide(tabs, state, 6 * H, o);
  assert.equal(candidates.length, 0);
});

test('dead blob error pages are immediate candidates and spare real tabs', () => {
  const state = new Map();
  const deadTabs = Array.from({ length: 48 }, (_, i) => {
    const url = `blob:https://www.webull.co.jp/dead-${i}`;
    return page(`dead${i}`, url, url); // title == URL: failed load
  });
  const tabs = [
    ...deadTabs,
    page('ext', 'chrome-extension://aagbjpmhfnebmaefglhefbkmadoogonj/popup.html'),
    page('ali', 'https://www.aliexpress.com/order'),
    page('rak', 'https://www.rakuten-sec.co.jp/session_error'),
  ];
  const o = { closeAfterMs: 24 * H, keepMin: 5, tabMax: 25 };
  decide(tabs, state, 0, o);
  // One hour later: nothing is stale, counted tabs are only the 2 real
  // ones, so the only candidates are the 48 dead blobs.
  const { candidates } = decide(tabs, state, 1 * H, o);
  assert.equal(candidates.length, 48);
  assert.ok(candidates.every((c) => c.dead));
});

test('keep-min 5 is respected for normal closures', () => {
  const state = new Map();
  const tabs = Array.from({ length: 8 }, (_, i) => page(`t${i}`, `https://t${i}.example/`));
  const o = { closeAfterMs: 24 * H, keepMin: 5, tabMax: 25 };
  decide(tabs, state, 0, o);
  tabs.forEach((t, i) => state.get(t.id).lastChange = i * H);
  const { candidates } = decide(tabs, state, 100 * H, o);
  assert.equal(candidates.length, 3); // 8 - 3 = 5 kept
});

test('closeStaleTabs closes confirmed error-page blobs, keeps live ones', async () => {
  const state = new Map();
  const deadUrl = 'blob:https://www.webull.co.jp/dead';
  const liveUrl = 'blob:https://www.webull.co.jp/live';
  const tabs = [
    page('dead', deadUrl, deadUrl),
    page('live', liveUrl, liveUrl), // titles itself with URL but is alive
    page('a', 'https://a.example/'),
    page('b', 'https://b.example/'),
  ];
  const o = { closeAfterMs: 24 * H, keepMin: 1, tabMax: 25 };
  decide(tabs, state, 0, o);
  const closedIds = [];
  const summary = await closeStaleTabs({
    listTargets: async () => tabs,
    closeTarget: async (id) => { closedIds.push(id); },
    cdpSession: async (path) => ({
      send: async () => ({ result: { result: { value: path.endsWith('/dead') } } }),
      close: () => {},
    }),
  }, { now: 1 * H, state, ...o });
  assert.deepEqual(closedIds, ['dead']);
  assert.equal(summary.kept, 1);
  // Live blob is marked notDead: next decide no longer flags it.
  assert.equal(state.get('live').notDead, true);
  const { candidates } = decide(tabs.filter((t) => t.id !== 'dead'), state, 2 * H, o);
  assert.equal(candidates.length, 0);
});

test('dry run closes nothing', async () => {
  const state = new Map();
  const tabs = [page('a', 'https://a.example/'), page('b', 'https://b.example/'), page('c', 'https://c.example/')];
  decide(tabs, state, 0, { ...opts, keepMin: 1 });
  state.get('c').lastChange = 25 * H;
  let closes = 0;
  const summary = await closeStaleTabs({
    listTargets: async () => tabs,
    closeTarget: async () => { closes++; },
    cdpSession: async () => { throw new Error('should not probe in dry run'); },
  }, { now: 25 * H, state, dryRun: true, ...opts, keepMin: 1 });
  assert.equal(closes, 0);
  assert.equal(summary.candidates, 2);
});
