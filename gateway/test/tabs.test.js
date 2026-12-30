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
