'use strict';
// CDP-based AI agent browser — single Node process:
//  - HTTP + WS on 0.0.0.0:80 (viewer at /, test page at /testpage)
//  - launches Xvfb (3840x2160 virtual monitor) and headful Chromium on it
//    with --remote-debugging-port=9222 (bound to 127.0.0.1). Headful (not
//    --headless) so sites see a normal window/screen/focus profile instead
//    of headless tells; the viewer still only sees the page via screencast.
//  - viewer channel: screencast frames + input + resize over one WebSocket
//  - agent channel (/agent/ws): pending-dialog/auth/file-chooser/WebAuthn
//    events and responses without screencast or human-presence side effects
//  - CDP passthrough (/json/*, /devtools/* and /cdp/<token>/...) for agent clients

const http = require('http');
const fs = require('fs');
const path = require('path');
const net = require('net');
const { spawn } = require('child_process');
const crypto = require('crypto');
const WebSocket = require('ws');
const hardening = require('./hardening');
const { WebSocketServer } = WebSocket;
const { chromium } = require('playwright-core');

const PORT = parseInt(process.env.PORT || '80', 10);
const HOST = process.env.HOST || '0.0.0.0';
const CDP_PORT = parseInt(process.env.CDP_PORT || '9222', 10);
// Optional defense-in-depth token. In production the actor is only reachable
// through atenet-router (allowlisted gateway identity) behind Pocket ID, so
// no token is set; if POC_TOKEN is set it is enforced as before.
const TOKEN = process.env.POC_TOKEN || '';
const PUBLIC_DIR = path.join(__dirname, 'public');
const PROFILE_DIR = process.env.CHROME_PROFILE || '/data/profile';
const EXT_DIR = process.env.EXT_DIR || '/opt/ext/1password';
const START_URL = process.env.START_URL || 'about:blank';
const JPEG_QUALITY = parseInt(process.env.JPEG_QUALITY || '70', 10);
const STATE_DIR = process.env.STATE_DIR || '/data/state';
const STATE_FILE = path.join(STATE_DIR, 'tabs.json');
// Browser-UI hardening (see hardening.js): permission/print/dialog/
// file-chooser/download handling so invisible browser UI can never
// freeze a page or silently swallow an action. WebAuthn is left to
// 1Password, with only a pending watchdog (viewer cancel + timeout)
// around explicit ceremonies. Kill switch: BROWSER_HARDENING=off
// (template change = cold boot).
const HARDENING = process.env.BROWSER_HARDENING !== 'off';
const GUARD_BINDING = '__bh_' + crypto.randomBytes(8).toString('hex');
const DOWNLOAD_DIR = process.env.DOWNLOAD_DIR || '/data/downloads';
const UPLOAD_TMP_DIR = path.join(path.dirname(STATE_DIR), 'tmp-uploads');
const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
const envMs = (name, fallback) => {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0 ? n : fallback;
};
// Explicit WebAuthn watchdog timings. The pending banner appears only
// if the ceremony is still running after the show delay (quick 1Password
// completions stay silent); the timeout aborts a ceremony whose prompt
// is stuck in invisible browser UI. With no responder connected nobody can
// answer a prompt, so the bound is shorter.
const WEBAUTHN_SHOW_MS = envMs('WEBAUTHN_PENDING_SHOW_MS', 1500);
const WEBAUTHN_TIMEOUT_MS = envMs('WEBAUTHN_PENDING_TIMEOUT_MS', 120000);
const WEBAUTHN_NO_VIEWER_TIMEOUT_MS = envMs('WEBAUTHN_NO_VIEWER_TIMEOUT_MS', 30000);
// Virtual monitor the headful window lives on (physical px). Pages must
// report this monitor as screen.width/height no matter what size the
// viewer window is, like a real 4K display; the browser window itself is
// smaller (viewer-sized). screen.* are CSS px, so at deviceScaleFactor 2
// the same monitor reports 1920x1080 (4K at 200% scaling) — see
// applyViewport.
const SCREEN = { width: 3840, height: 2160 };
// Layout viewport cap in CSS px (matches the viewer's own clamp). This is
// deliberately NOT derived from SCREEN: a portrait phone viewer at 50%
// scale asks for e.g. 804x1360 CSS px at dpr 2, whose height exceeds the
// virtual monitor's CSS height (2160/2 - chrome UI = 992). Capping the
// viewport to the monitor truncated only the height, so the canvas filled
// the width but left a black band below (observed 2027-01-01, badge
// 804x992 @50%). The metrics override can size the layout viewport beyond
// the window/monitor; only the window bounds stay within the Xvfb size.
const MAX_VIEWPORT = 4096;
// Screencast frame cap in physical px per dimension. Without it a tall
// viewport at dpr 2 (Fit on a portrait phone: 1280x2280 CSS) would encode
// 2560x4560 JPEGs. Capping maxWidth/maxHeight scales the frame down
// (aspect preserved, metadata still reports CSS deviceWidth/Height, so
// canvas layout and pointer mapping are unaffected) while 804x1360@dpr2
// (1608x2720) and desktop 3840-wide frames pass through untouched.
const MAX_FRAME_DIM = 3840;
const DISPLAY_NUM = 99;
const DISPLAY = `:${DISPLAY_NUM}`;

const log = (...a) => console.log(new Date().toISOString(), ...a);

// ---------------------------------------------------------------- token gate
function tokenOk(req, url) {
  if (!TOKEN) return true;
  const q = url.searchParams.get('token');
  const h = req.headers['x-poc-token'];
  const auth = (req.headers['authorization'] || '').replace(/^Bearer\s+/i, '');
  return q === TOKEN || h === TOKEN || auth === TOKEN;
}

// ---------------------------------------------------------------- Xvfb + Chromium
let xvfbProc = null;
let chromeProc = null;
// Height of the headful browser chrome (tab strip + toolbar, plus the
// bookmarks bar when shown): outerHeight - innerHeight. Measured from the
// live window in applyViewport(); this is only the pre-measurement guess
// (and the initial --window-size offset).
let chromeUiHeight = 143; // measured on a fresh profile 2026-12-23

function xSocketConnectable() {
  return new Promise((resolve) => {
    const sock = net.connect(`/tmp/.X11-unix/X${DISPLAY_NUM}`);
    sock.once('connect', () => { sock.destroy(); resolve(true); });
    sock.once('error', () => resolve(false));
  });
}

// Start the virtual X server Chrome will be headful on. Both processes live
// in the actor, so a memory-fidelity snapshot/resume restores them together.
// On a cold boot there may be a stale lock/socket from a previous life of
// the rootfs: if nothing answers on the socket, clear them and spawn; if a
// server does answer (previous incarnation still running), reuse it.
async function launchDisplay() {
  if (await xSocketConnectable()) {
    log('reusing existing X server on', DISPLAY);
    return;
  }
  for (const f of [`/tmp/.X${DISPLAY_NUM}-lock`, `/tmp/.X11-unix/X${DISPLAY_NUM}`]) {
    try { fs.unlinkSync(f); } catch {}
  }
  try { fs.mkdirSync('/tmp/.X11-unix', { recursive: true, mode: 0o1777 }); } catch {}
  const exe = process.env.XVFB_PATH || 'Xvfb';
  const args = [DISPLAY, '-screen', '0', `${SCREEN.width}x${SCREEN.height}x24`,
    '-nolisten', 'tcp', '-ac', '-noreset'];
  log('launching Xvfb', exe, args.join(' '));
  xvfbProc = spawn(exe, args, { stdio: ['ignore', 'ignore', 'pipe'] });
  let stderrTail = '';
  xvfbProc.stderr.on('data', (d) => {
    stderrTail = (stderrTail + d.toString()).slice(-2000);
    process.stderr.write('[xvfb] ' + d.toString());
  });
  xvfbProc.on('exit', (code) => {
    if (shuttingDown) return; // expected (we killed it)
    // Without the display Chrome is dead or about to be; treat like a
    // Chrome exit so the actor restarts clean instead of limping.
    shuttingDown = true;
    try { saveStateNow(); } catch {}
    log('Xvfb exited', code, stderrTail.trim().split('\n').pop() || '');
    process.exit(1);
  });
  for (let i = 0; i < 200; i++) {
    if (xvfbProc.exitCode !== null) throw new Error(`Xvfb exited early (${xvfbProc.exitCode}): ${stderrTail.trim()}`);
    if (await xSocketConnectable()) { log('Xvfb up on', DISPLAY); return; }
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error('Xvfb socket did not come up');
}

// One-time language migration (2026-12-23, verified in a disposable pod
// with the prod v6 image): --lang=ja-JP alone does nothing on Linux —
// Chrome takes its UI/Intl locale from the environment (LANG), and
// navigator.languages / Accept-Language from the profile's
// intl.selected_languages, which the existing profile froze at
// "en-US,en" on first run. Setting only intl.accept_languages is
// overwritten from selected_languages at startup; both must be seeded.
// The marker makes this a one-time migration: if the user later changes
// preferred languages in Settings, later cold boots must not fight it.
// The ja_JP env in launchChromium() covers UI/Intl locale every boot.
const LANGUAGE_MARKER = path.join(STATE_DIR, 'language-seeded-v1');
const ACCEPT_LANGUAGES = 'ja-JP,ja,en-US,en';
function seedLanguagePrefs() {
  try {
    if (fs.existsSync(LANGUAGE_MARKER)) return;
    const prefPath = path.join(PROFILE_DIR, 'Default', 'Preferences');
    let prefs = {};
    if (fs.existsSync(prefPath)) {
      // Never clobber a profile we cannot parse; retry next cold boot.
      prefs = JSON.parse(fs.readFileSync(prefPath, 'utf8'));
    }
    prefs.intl = {
      ...(prefs.intl || {}),
      accept_languages: ACCEPT_LANGUAGES,
      selected_languages: ACCEPT_LANGUAGES,
    };
    fs.mkdirSync(path.dirname(prefPath), { recursive: true });
    const tmp = prefPath + '.tmp-language-seed';
    fs.writeFileSync(tmp, JSON.stringify(prefs));
    fs.renameSync(tmp, prefPath);
    fs.mkdirSync(STATE_DIR, { recursive: true });
    fs.writeFileSync(LANGUAGE_MARKER, new Date().toISOString() + '\n');
    log('seeded language prefs:', ACCEPT_LANGUAGES);
  } catch (e) {
    // Language is a fingerprint nicety; never block boot on it.
    log('language seed failed (continuing):', e.message);
  }
}


// Hardening prefs, merged into the profile before every cold boot (see
// hardening.js). Chrome's own password manager / autofill / translate
// bubbles render in browser UI the viewer cannot see; 1Password is the
// credential store here, so they are turned off rather than left to pop
// up invisibly. Downloads must never prompt for a location, and popups /
// multiple downloads are allowed so their permission prompts cannot
// block a flow (popups become tabs the viewer follows). Notification /
// geolocation / camera / mic default to blocked as a belt to the
// per-origin Browser.setPermission denial in the hardening manager.
// Only these keys are forced; everything else in the profile is left
// alone, and an unparseable profile is never clobbered.
function seedHardeningPrefs() {
  if (!HARDENING) return;
  try {
    fs.mkdirSync(DOWNLOAD_DIR, { recursive: true });
    const prefPath = path.join(PROFILE_DIR, 'Default', 'Preferences');
    let prefs = {};
    if (fs.existsSync(prefPath)) prefs = JSON.parse(fs.readFileSync(prefPath, 'utf8'));
    prefs.credentials_enable_service = false;
    prefs.profile = {
      ...(prefs.profile || {}),
      password_manager_enabled: false,
      default_content_setting_values: {
        ...((prefs.profile || {}).default_content_setting_values || {}),
        notifications: 2,
        geolocation: 2,
        media_stream_camera: 2,
        media_stream_mic: 2,
        midi_sysex: 2,
        sensors: 2,
        automatic_downloads: 1,
        popups: 1,
      },
    };
    prefs.autofill = { ...(prefs.autofill || {}), profile_enabled: false, credit_card_enabled: false };
    prefs.download = { ...(prefs.download || {}), prompt_for_download: false, default_directory: DOWNLOAD_DIR };
    prefs.translate = { ...(prefs.translate || {}), enabled: false };
    fs.mkdirSync(path.dirname(prefPath), { recursive: true });
    const tmp = prefPath + '.tmp-hardening-seed';
    fs.writeFileSync(tmp, JSON.stringify(prefs));
    fs.renameSync(tmp, prefPath);
    log('seeded hardening prefs (password manager/autofill/translate off, downloads ->', DOWNLOAD_DIR + ')');
  } catch (e) {
    log('hardening prefs seed failed (continuing):', e.message);
  }
}

function launchChromium(haveSavedTabs) {
  const exe = process.env.CHROME_PATH || '/opt/google/chrome/chrome';
  const args = [
    `--remote-debugging-port=${CDP_PORT}`,
    '--remote-debugging-address=127.0.0.1',
    `--user-data-dir=${PROFILE_DIR}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--no-sandbox',
    '--disable-dev-shm-usage',
    // WebGL via Mesa llvmpipe (software GL) instead of --disable-gpu,
    // which left WebGL contexts null — a bot-detection tell. Measured
    // 2026-12-23 (disposable pod, prod v6 image, Xvfb headful):
    // ANGLE GL + --ignore-gpu-blocklist (software GL is blocklisted
    // without it: "WebGL1 blocklisted") yields WebGL1/2 with renderer
    // "ANGLE (Mesa/X.org, llvmpipe (LLVM 15.0.6 256 bits), OpenGL 4.5)"
    // — what a GPU-less Linux desktop/VM reports. The alternative,
    // --disable-gpu --enable-unsafe-swiftshader, also works but reports
    // "SwiftShader Device (Subzero)", the classic headless/automation
    // string detectors key on; it is the fallback if Mesa GL fails
    // under gVisor (unverified there — pod test only, no /dev/dri in
    // either). LIBGL_ALWAYS_SOFTWARE pins llvmpipe deterministically.
    // Cost: animated WebGL screencast ~17fps vs ~34fps SwiftShader;
    // heavy-shader throughput is comparable (~0.3s/frame both).
    '--use-gl=angle',
    '--use-angle=gl',
    '--ignore-gpu-blocklist',
    // Keep the cookie/password encryption store the headless profile was
    // created with; headful would otherwise probe for a desktop keyring
    // (none here) and could strand existing cookies.
    '--password-store=basic',
    '--disable-session-crashed-bubble',
    '--window-position=0,0',
    `--window-size=1280,${800 + chromeUiHeight}`,
    '--lang=ja-JP',
    // Branded Chrome ignores --load-extension (since 137). This flag
    // enables CDP Extensions.loadUnpacked, which loadExtension() calls
    // after startup. The flag is visible in chrome://policy's flag list
    // but not to web content.
    '--enable-unsafe-extension-debugging',
    // First run: open START_URL. With saved tabs: let Chromium restore its own last session (keeps each tab's
    // back/forward history); the server then reconciles those pages with state/tabs.json by URL (see restoreTabs).
    ...(haveSavedTabs ? ['--restore-last-session'] : [START_URL]),
  ];
  log('launching chromium (headful on', DISPLAY + ')', exe);
  chromeProc = spawn(exe, args, {
    stdio: ['ignore', 'ignore', 'pipe'],
    env: {
      ...process.env,
      DISPLAY,
      // UI/Intl locale: on Linux Chrome reads this, not --lang (the
      // flag below is kept but measured ineffective alone). The image
      // has no generated ja_JP glibc locale; Chrome's bundled ICU
      // parses the env value itself (verified: Intl locale "ja").
      LANG: 'ja_JP.UTF-8',
      LANGUAGE: 'ja',
      LC_ALL: 'ja_JP.UTF-8',
      LIBGL_ALWAYS_SOFTWARE: '1',
    },
  });
  chromeProc.stderr.on('data', (d) => {
    const s = d.toString();
    if (/DevTools listening|FATAL/.test(s)) process.stderr.write('[chrome] ' + s);
  });
  chromeProc.on('exit', (code) => {
    if (shuttingDown) return; // expected (we killed it)
    shuttingDown = true; // pages "close" because the browser died -> must NOT be persisted as closed tabs
    log('chromium exited', code);
    process.exit(1);
  });
}

// Load the 1Password extension into branded Chrome via CDP.
// Extensions.loadUnpacked (with --enable-unsafe-extension-debugging)
// works over the normal --remote-debugging-port WebSocket; no
// --remote-debugging-pipe needed (both verified 2026-12-23, and pipe+
// port can coexist if ever wanted). The registration is session-only:
// it does not persist in the profile, so this must run on every cold
// boot. Extension data (sign-in, settings) does persist in the profile
// under the path-derived ID, so re-loading restores the signed-in state.
// A memory-fidelity snapshot/resume keeps the running Chrome, so no
// reload is needed there.
// Managed-policy force-install (ExtensionInstallForcelist) was rejected:
// the store ID would orphan the existing profile data (re-sign-in +
// settings redo), the browser shows "managed by your organization",
// the extension service worker refuses DevTools attach ("Not allowed",
// breaking the gateway extension menu), and opening the popup as a tab
// via CDP makes the tab vanish (fresh-profile test) — the viewer's
// unlock flow depends on that tab.
async function loadExtension(ver) {
  if (!fs.existsSync(path.join(EXT_DIR, 'manifest.json'))) {
    log('no extension at', EXT_DIR, '- skipping loadUnpacked');
    return;
  }
  for (let attempt = 1; attempt <= 5; attempt++) {
    try {
      const id = await new Promise((resolve, reject) => {
        const ws = new WebSocket(ver.webSocketDebuggerUrl);
        const timer = setTimeout(() => { ws.terminate(); reject(new Error('loadUnpacked timeout')); }, 10000);
        ws.on('open', () => ws.send(JSON.stringify({
          id: 1, method: 'Extensions.loadUnpacked', params: { path: EXT_DIR },
        })));
        ws.on('message', (data) => {
          const m = JSON.parse(data.toString());
          if (m.id !== 1) return;
          clearTimeout(timer);
          ws.close();
          if (m.error) reject(new Error(JSON.stringify(m.error)));
          else resolve(m.result && m.result.id);
        });
        ws.on('error', (e) => { clearTimeout(timer); reject(e); });
      });
      log('extension loaded via loadUnpacked:', id);
      return;
    } catch (e) {
      log(`loadUnpacked attempt ${attempt} failed:`, e.message);
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  // Browser stays usable without 1Password; failing the whole actor
  // would loop cold boots. This is loud in the log instead.
  log('ERROR: extension failed to load; continuing without 1Password');
}

async function waitForCdp() {
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${CDP_PORT}/json/version`);
      if (r.ok) return r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('Chromium CDP endpoint did not come up');
}

// ---------------------------------------------------------------- viewer state
const viewers = new Set(); // human viewer ws clients (screencast + input)
const agents = new Set(); // agent event-channel ws clients (no screencast)
// A "responder" can answer pending browser-UI events: a human viewer or
// an agent subscribed to /agent/ws. A bare CDP connection does not count
// (Playwright auto-dismisses dialogs/auth when it has no handlers).
const responderCount = () => viewers.size + agents.size;
let browser, context;
let current = null; // { page, session }
let screencastOn = false;
let viewport = { width: 1280, height: 800, dpr: 1 };
let lastHumanInput = 0;
let agentConns = 0;
let pendingAck = null; // { sessionId, timer }
const navHooked = new WeakSet();

function broadcast(obj) {
  const s = JSON.stringify(obj);
  for (const v of viewers) if (v.readyState === 1) v.send(s);
  for (const a of agents) if (a.readyState === 1) a.send(s);
}

function status() {
  return {
    type: 'status',
    url: current ? current.page.url() : '',
    pages: context ? context.pages().length : 0,
    agents: agentConns,
    viewers: viewers.size,
    agentResponders: agents.size,
    humanActive: Date.now() - lastHumanInput < 5000,
    viewport,
    nav: navState,
  };
}

// ---------------------------------------------------------------- history (Back / Forward)
// Source of truth is the shared page's CDP navigation history, so the state is right no matter who navigated
// (human, agent, link, history.pushState, #hash).
let navState = { canBack: false, canForward: false, index: 0, length: 0 };
async function refreshNav() {
  if (!current) return;
  const session = current.session;
  try {
    const { currentIndex, entries } = await session.send('Page.getNavigationHistory');
    if (!current || current.session !== session) return;
    const next = { canBack: currentIndex > 0, canForward: currentIndex < entries.length - 1, index: currentIndex, length: entries.length };
    const changed = JSON.stringify(next) !== JSON.stringify(navState);
    navState = next;
    if (changed) broadcast(status());
  } catch {}
}
async function goHistory(delta) {
  const { currentIndex, entries } = await current.session.send('Page.getNavigationHistory');
  const target = entries[currentIndex + delta];
  if (!target) return refreshNav();
  await current.session.send('Page.navigateToHistoryEntry', { entryId: target.id });
  setTimeout(refreshNav, 50); // events below also refresh; this covers bfcache restores that fire late
}
setInterval(() => broadcast(status()), 2000).unref();

// ---------------------------------------------------------------- tab registry
// Every page in the shared context gets a server-assigned id ("t1", "t2", …) that is stable for the page's lifetime
// (never reused while the server runs). The list {id,title,url,active} is pushed to all viewers whenever it changes.
const pageIds = new WeakMap();
const titleCache = new WeakMap();
let nextTabId = 1; // = nextSeq; monotonic, persisted, never reused (also across restarts and for closed tabs)
let shuttingDown = false, restoring = false;
function tabId(p) {
  let id = pageIds.get(p);
  if (!id) { id = 't' + nextTabId++; pageIds.set(p, id); scheduleSave(); }
  return id;
}
const seqOf = (id) => parseInt(String(id).slice(1), 10) || 0;

// ---------------------------------------------------------------- persistent registry: state/tabs.json
// { nextSeq, activeId, tabs: [{id, url, title}] } — written atomically (tmp + rename) on every change.
function loadState() {
  try {
    const st = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    const tabs = Array.isArray(st.tabs) ? st.tabs.filter((t) => /^t\d+$/.test(t.id) && typeof t.url === 'string') : [];
    const maxSeq = tabs.reduce((m, t) => Math.max(m, seqOf(t.id)), 0);
    return { nextSeq: Math.max(Number(st.nextSeq) || 1, maxSeq + 1), activeId: st.activeId || null, tabs };
  } catch (e) {
    if (e.code !== 'ENOENT') log('state: unreadable', STATE_FILE, e.message, '-> first-run behaviour');
    return null;
  }
}
function snapshotState() {
  const tabs = livePages()
    .filter((p) => pageIds.has(p))
    .map((p) => ({ id: pageIds.get(p), url: p.url(), title: titleCache.get(p) || '' }))
    .sort((a, b) => seqOf(a.id) - seqOf(b.id));
  const activeId = current && pageIds.has(current.page) ? pageIds.get(current.page) : (tabs.length ? tabs[tabs.length - 1].id : null);
  return { nextSeq: nextTabId, activeId, tabs };
}
let lastSavedJson = '';
function saveStateNow() {
  if (restoring || !context) return;
  const j = JSON.stringify(snapshotState(), null, 2);
  if (j === lastSavedJson) return;
  fs.mkdirSync(STATE_DIR, { recursive: true });
  const tmp = `${STATE_FILE}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, j + '\n');
  fs.renameSync(tmp, STATE_FILE); // atomic replace on POSIX
  lastSavedJson = j;
}
let saveTimer = null;
function scheduleSave() {
  if (shuttingDown || restoring) return;
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    // A page "close" caused by the browser going away is not a user closing a tab: don't persist it.
    if (shuttingDown || !browser || !browser.isConnected()) return;
    try { saveStateNow(); } catch (e) { log('state save error', e.message); }
  }, 25);
}
const livePages = () => (context ? context.pages().filter((p) => !p.isClosed()) : []);
const pageById = (id) => livePages().find((p) => pageIds.get(p) === id) || null;
// Playwright enables Emulation.setFocusEmulationEnabled on every main
// frame (crPage FrameSession._initialize) and, as of 1.66.1, that call
// is NOT gated by connectOverCDP's noDefaults — measured 2026-12-31:
// with noDefaults alone all background tabs stayed visible/focused
// with 61fps rAF. Disabling it ourselves restores desktop behaviour:
// background tabs lose focus and rAF/timers throttle (visibilityState
// may still read "visible" under Xvfb, but rAF dropped to ~1.5fps in
// measurement). Playwright re-enables it on navigation, so re-disable
// on every main-frame navigation. The active tab stays naturally
// visible/focused without emulation.
async function disableFocusEmulation(p) {
  try {
    const s = await context.newCDPSession(p);
    await s.send('Emulation.setFocusEmulationEnabled', { enabled: false });
    await s.detach().catch(() => {});
  } catch {}
}
function registerPage(p, savedId) {
  if (p.__registered) return;
  p.__registered = true;
  if (savedId) pageIds.set(p, savedId);
  tabId(p);
  disableFocusEmulation(p);
  p.on('close', () => { if (shuttingDown) return; onPageClosed(p); pushTabs(); scheduleSave(); });
  if (HARDENING) {
    // Registering a dialog listener disables Playwright's silent
    // auto-dismiss; onDialog always settles (viewer answer, safe
    // default with no responder, or timeout) so pages never freeze.
    p.on('dialog', (d) => onDialog(p, d));
    p.on('filechooser', (fc) => onFileChooser(p, fc));
    p.on('download', (dl) => onDownload(p, dl));
    p.on('close', () => resolveWebAuthnForPage(p));
    p.on('framenavigated', (f) => denyPermissionsForUrl(f.url()));
    setupAuthInterception(p);
  }
  p.on('framenavigated', (f) => { if (f === p.mainFrame()) { disableFocusEmulation(p); pushTabs(); } });
  p.on('domcontentloaded', () => pushTabs());
  p.on('load', () => pushTabs());
}
async function tabList() {
  const out = [];
  // ordered by seq = creation order, stable across restarts
  for (const p of livePages().filter((x) => pageIds.has(x)).sort((a, b) => seqOf(pageIds.get(a)) - seqOf(pageIds.get(b)))) {
    let title = titleCache.get(p) || '';
    try {
      title = await Promise.race([p.title(), new Promise((r) => setTimeout(() => r(title), 500))]);
      titleCache.set(p, title);
    } catch {}
    out.push({ id: tabId(p), title, url: p.url(), active: !!current && current.page === p });
  }
  return out;
}
let tabsTimer = null, lastTabsJson = '';
function pushTabs() { clearTimeout(tabsTimer); tabsTimer = setTimeout(() => sendTabs().catch(() => {}), 30); }
async function sendTabs() {
  const tabs = await tabList();
  const j = JSON.stringify(tabs);
  if (j === lastTabsJson) return; // only on change (periodic refresh below catches JS title changes)
  lastTabsJson = j;
  broadcast({ type: 'tabs', tabs });
  scheduleSave(); // open / close / navigate / title / active change -> persist
}
setInterval(pushTabs, 2000).unref();

// ---------------------------------------------------------------- hardening manager
// Viewer-visible handling for everything Chrome would otherwise show as
// invisible browser UI (see hardening.js for the measured v9 behaviour).
// Pending modals (JS dialog / Basic auth / file chooser) are broadcast to
// viewers and agent responders and answered over either WebSocket; with
// no responder connected they resolve immediately to the safe default
// (dismiss / cancel) instead of freezing the page, and a timeout does
// the same if a connected responder never answers. First response wins.
const pendingDialogs = new Map(); // id -> {dialog, page, payload, timer}
const pendingAuth = new Map(); // id -> {session, requestId, payload, timer}
const pendingChoosers = new Map(); // id -> {chooser, page, payload, timer, upload}
const pendingWebAuthn = new Map(); // id -> {id, page, frame, host, operation, hints, startedAt, shown, showTimer, timeoutTimer, cancelling}
const downloads = new Map(); // id -> {id, filename, size, created, file}
const deniedOrigins = new Set();
const noticeThrottle = new Map();
const authAttempts = new Map(); // page+origin -> {count, at}
let browserCdpSession = null;
const newId = () => crypto.randomBytes(8).toString('hex');

function notice(message, level = 'warn') {
  log('notice:', message);
  broadcast({ type: 'notice', level, message });
}
function throttledNotice(key, message) {
  const now = Date.now();
  if (now - (noticeThrottle.get(key) || 0) < 10000) return;
  if (noticeThrottle.size > 200) noticeThrottle.clear();
  noticeThrottle.set(key, now);
  notice(message);
}
function hostOf(url) {
  try { return new URL(url).hostname; } catch { return ''; }
}

// Per-origin permission denial. Browser.setPermission needs an explicit
// origin (without one it silently does nothing — measured 2027-01-02),
// so every frame navigation denies the hardening list for that origin.
// The denial persists in the profile as a content setting; it can be
// undone per-site in chrome://settings if ever needed.
async function denyPermissionsForUrl(url) {
  if (!HARDENING || !browser) return;
  let origin;
  try {
    const u = new URL(url);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
    origin = u.origin;
  } catch { return; }
  if (deniedOrigins.has(origin)) return;
  deniedOrigins.add(origin);
  try {
    if (!browserCdpSession) browserCdpSession = await browser.newBrowserCDPSession();
    for (const name of hardening.DENY_PERMISSIONS) {
      await browserCdpSession.send('Browser.setPermission', {
        permission: { name }, setting: 'denied', origin,
      }).catch((e) => log('setPermission failed', name, origin, e.message));
    }
  } catch (e) {
    deniedOrigins.delete(origin); // retry on a later navigation
    browserCdpSession = null;
    log('permission denial failed for', origin, e.message);
  }
}

// --- JS dialogs -----------------------------------------------------------
function settleDialog(id, accept, promptText, why) {
  const entry = pendingDialogs.get(id);
  if (!entry) return;
  pendingDialogs.delete(id);
  clearTimeout(entry.timer);
  const { dialog } = entry;
  const done = accept
    ? dialog.accept(promptText == null ? undefined : String(promptText).slice(0, 10000))
    : dialog.dismiss();
  Promise.resolve(done).catch(() => {});
  log('dialog', entry.payload.kind, accept ? 'accepted' : 'dismissed', why || '');
  broadcast({ type: 'dialogResolved', id });
}
function onDialog(page, dialog) {
  const kind = dialog.type(); // alert | confirm | prompt | beforeunload
  const id = newId();
  const payload = {
    type: 'dialog', id, kind,
    message: String(dialog.message() || '').slice(0, 2000),
    defaultValue: String(dialog.defaultValue() || '').slice(0, 500),
    host: hostOf(page.url()), tabId: pageIds.get(page) || null,
  };
  if (!responderCount()) {
    // Nobody can answer: safe default now, never freeze the page.
    // beforeunload accepts so navigation/close is not trapped.
    const accept = kind === 'beforeunload';
    Promise.resolve(accept ? dialog.accept() : dialog.dismiss()).catch(() => {});
    log('dialog', kind, accept ? 'accepted' : 'dismissed', '(no responder)');
    return;
  }
  const timer = setTimeout(() => {
    settleDialog(id, kind === 'beforeunload', undefined, '(timeout)');
    throttledNotice('dialog-timeout', 'ダイアログへの応答がなかったため自動で閉じました');
  }, 60000);
  pendingDialogs.set(id, { dialog, page, payload, timer });
  broadcast(payload);
}

// --- Basic / proxy auth (CDP Fetch, Document requests only) --------------
// Playwright auto-cancels auth dialogs (ERR_INVALID_AUTH_CREDENTIALS),
// making Basic-auth sites unusable. Intercepting only Document requests
// keeps subresources (and their cache behaviour) untouched while letting
// the viewer supply credentials. Passwords are never logged.
// A dialog/auth prompt can be settled by someone else (an agent's
// Playwright connection auto-dismisses dialogs and cancels auth when it
// has no handlers). When that happens the viewer modal must close too,
// not sit stale until timeout.
function settleDialogExternal(page) {
  for (const [id, e] of [...pendingDialogs]) {
    if (e.page !== page) continue;
    pendingDialogs.delete(id);
    clearTimeout(e.timer);
    log('dialog', e.payload.kind, 'closed externally');
    broadcast({ type: 'dialogResolved', id });
  }
}
function settleAuthExternal(page, frameId) {
  for (const [id, e] of [...pendingAuth]) {
    if (e.page !== page || (frameId && e.frameId && e.frameId !== frameId)) continue;
    pendingAuth.delete(id);
    clearTimeout(e.timer);
    log('auth settled externally');
    broadcast({ type: 'authResolved', id });
  }
}
async function setupAuthInterception(page) {
  if (!HARDENING) return;
  let session;
  try {
    session = await context.newCDPSession(page);
    session.on('Page.javascriptDialogClosed', () => settleDialogExternal(page));
    session.on('Page.lifecycleEvent', (ev) => {
      if (ev.name === 'load') settleAuthExternal(page, ev.frameId);
    });
    await session.send('Page.enable').catch(() => {});
    await session.send('Page.setLifecycleEventsEnabled', { enabled: true }).catch(() => {});
    session.on('Fetch.requestPaused', (ev) => {
      session.send('Fetch.continueRequest', { requestId: ev.requestId }).catch(() => {});
    });
    session.on('Fetch.authRequired', (ev) => onAuthRequired(page, session, ev));
    await session.send('Fetch.enable', {
      handleAuthRequests: true,
      patterns: [{ urlPattern: '*', resourceType: 'Document', requestStage: 'Request' }],
    });
    page.once('close', () => { session.detach().catch(() => {}); });
  } catch (e) {
    log('auth interception setup failed:', e.message);
    if (session) session.detach().catch(() => {});
  }
}
function settleAuth(id, credentials, why) {
  const entry = pendingAuth.get(id);
  if (!entry) return;
  pendingAuth.delete(id);
  clearTimeout(entry.timer);
  const authChallengeResponse = credentials
    ? { response: 'ProvideCredentials', username: credentials.username, password: credentials.password }
    : { response: 'CancelAuth' };
  entry.session.send('Fetch.continueWithAuth', { requestId: entry.requestId, authChallengeResponse })
    .catch(() => {});
  log('auth', credentials ? 'credentials supplied' : 'cancelled', why || '');
  broadcast({ type: 'authResolved', id });
}
function onAuthRequired(page, session, ev) {
  const challenge = ev.authChallenge || {};
  const origin = challenge.origin || '';
  const key = (pageIds.get(page) || '') + '|' + origin;
  const prev = authAttempts.get(key);
  const count = prev && Date.now() - prev.at < 120000 ? prev.count + 1 : 1;
  authAttempts.set(key, { count, at: Date.now() });
  if (!responderCount() || count > 3) {
    session.send('Fetch.continueWithAuth', {
      requestId: ev.requestId, authChallengeResponse: { response: 'CancelAuth' },
    }).catch(() => {});
    log('auth cancelled', !responderCount() ? '(no responder)' : '(too many attempts)', origin);
    if (count > 3) throttledNotice('auth-attempts', `Basic認証の試行回数が上限に達したため中止しました（${hostOf(origin)}）`);
    return;
  }
  const id = newId();
  const payload = {
    type: 'auth', id, origin, host: hostOf(origin),
    realm: String(challenge.realm || '').slice(0, 200),
    scheme: String(challenge.scheme || 'basic'),
    attempt: count, tabId: pageIds.get(page) || null,
  };
  const timer = setTimeout(() => settleAuth(id, null, '(timeout)'), 120000);
  pendingAuth.set(id, { session, requestId: ev.requestId, payload, timer, page, frameId: ev.frameId });
  broadcast(payload);
}

// --- File chooser (viewer uploads the chosen file) ------------------------
function settleChooser(id, files, why) {
  const entry = pendingChoosers.get(id);
  if (!entry) return;
  pendingChoosers.delete(id);
  clearTimeout(entry.timer);
  Promise.resolve(entry.chooser.setFiles(files || [])).catch(() => {});
  log('filechooser', files && files.length ? `set ${files.length} file(s)` : 'cancelled', why || '');
  broadcast({ type: 'fileChooserResolved', id });
  if (entry.upload && entry.upload.dir) {
    const dir = entry.upload.dir;
    // Chrome reads the files asynchronously; clean up well after.
    setTimeout(() => fs.rm(dir, { recursive: true, force: true }, () => {}), 60000).unref();
  }
}
function onFileChooser(page, chooser) {
  const id = newId();
  const payload = {
    type: 'fileChooser', id, multiple: !!chooser.isMultiple(),
    host: hostOf(page.url()), tabId: pageIds.get(page) || null,
  };
  if (!responderCount()) {
    Promise.resolve(chooser.setFiles([])).catch(() => {});
    log('filechooser cancelled (no responder)');
    return;
  }
  const timer = setTimeout(() => {
    settleChooser(id, [], '(timeout)');
    throttledNotice('chooser-timeout', 'ファイル選択への応答がなかったためキャンセルしました');
  }, 180000);
  pendingChoosers.set(id, { chooser, page, payload, timer, upload: null });
  broadcast(payload);
}
function handleFileUpload(ws, msg) {
  const entry = pendingChoosers.get(String(msg.id || ''));
  if (!entry) return;
  if (msg.type === 'fileChooserCancel') return settleChooser(msg.id, [], '(viewer)');
  if (msg.type === 'fileUploadStart') {
    const files = Array.isArray(msg.files) ? msg.files.slice(0, 20) : [];
    const total = files.reduce((a, f) => a + (Number(f.size) || 0), 0);
    if (!files.length || total > MAX_UPLOAD_BYTES || (!entry.payload.multiple && files.length > 1)) {
      notice(`アップロードを受け付けられませんでした（上限 ${Math.round(MAX_UPLOAD_BYTES / 1048576)}MB）`);
      return settleChooser(msg.id, [], '(rejected upload)');
    }
    const dir = path.join(UPLOAD_TMP_DIR, msg.id);
    fs.mkdirSync(dir, { recursive: true });
    const seen = new Set();
    entry.upload = {
      dir, received: 0,
      files: files.map((f) => {
        let name = hardening.sanitizeFilename(f.name, 'upload');
        while (seen.has(name)) name = '_' + name;
        seen.add(name);
        return { name, size: Number(f.size) || 0, file: path.join(dir, name) };
      }),
    };
    for (const f of entry.upload.files) fs.writeFileSync(f.file, '');
    if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'fileUploadReady', id: msg.id }));
    return;
  }
  if (!entry.upload) return;
  if (msg.type === 'fileUploadChunk') {
    const f = entry.upload.files[Number(msg.index)];
    if (!f || typeof msg.data !== 'string' || msg.data.length > 1024 * 1024) return;
    const buf = Buffer.from(msg.data, 'base64');
    entry.upload.received += buf.length;
    if (entry.upload.received > MAX_UPLOAD_BYTES) return settleChooser(msg.id, [], '(upload too large)');
    fs.appendFileSync(f.file, buf);
    return;
  }
  if (msg.type === 'fileUploadEnd') {
    const ok = entry.upload.files.every((f) => {
      try { return fs.statSync(f.file).size === f.size; } catch { return false; }
    });
    if (!ok) {
      notice('アップロードが不完全だったためファイル選択をキャンセルしました');
      return settleChooser(msg.id, [], '(incomplete upload)');
    }
    return settleChooser(msg.id, entry.upload.files.map((f) => f.file), '(viewer upload)');
  }
}

// --- WebAuthn pending watchdog ---------------------------------------------
// Explicit passkey ceremonies pass through to 1Password untouched; the
// guard only reports start/end and holds an AbortController. If a
// ceremony is still pending after WEBAUTHN_SHOW_MS the viewer gets a
// non-blocking banner with a cancel button (a modal would block clicks
// on a visible 1Password prompt). A timeout aborts ceremonies stuck in
// invisible browser UI. Conditional mediation is never reported here.
function webauthnPayload(entry) {
  return {
    type: 'webauthnPending', id: entry.id, host: entry.host,
    operation: entry.operation, hints: entry.hints,
    startedAt: entry.startedAt, tabId: pageIds.get(entry.page) || null,
  };
}
function resolveWebAuthn(id, why) {
  const entry = pendingWebAuthn.get(id);
  if (!entry) return;
  pendingWebAuthn.delete(id);
  clearTimeout(entry.showTimer);
  clearTimeout(entry.timeoutTimer);
  if (entry.shown) broadcast({ type: 'webauthnResolved', id });
  log('webauthn', entry.operation, 'settled', why || '', entry.host || '');
}
function resolveWebAuthnForPage(page) {
  for (const [id, e] of [...pendingWebAuthn]) {
    if (e.page === page) resolveWebAuthn(id, '(page closed)');
  }
}
async function cancelWebAuthn(id, why) {
  const entry = pendingWebAuthn.get(id);
  if (!entry || entry.cancelling) return;
  entry.cancelling = true;
  clearTimeout(entry.timeoutTimer);
  log('webauthn', entry.operation, 'cancelling', why || '', entry.host || '');
  try {
    await entry.frame.evaluate(({ name, requestId }) => {
      const f = window[name];
      return typeof f === 'function' ? f(requestId) : false;
    }, { name: GUARD_BINDING + '_cancel', requestId: id });
  } catch (e) {
    log('webauthn cancel evaluate failed:', e.message);
  }
  if (why === '(timeout)') {
    throttledNotice('webauthn-timeout|' + entry.host,
      `パスキー${entry.operation === 'create' ? '登録' : '認証'}が完了しなかったためキャンセルしました（${entry.host}）`);
  }
  // The guard's webauthn-end normally resolves the entry; if the abort
  // did not settle the promise (provider ignored the signal), still
  // clear the banner instead of leaving it up forever.
  setTimeout(() => resolveWebAuthn(id, why + ' (no end event)'), 3000).unref();
}
function scheduleWebAuthnTimeout(entry) {
  clearTimeout(entry.timeoutTimer);
  const limit = responderCount() ? WEBAUTHN_TIMEOUT_MS : WEBAUTHN_NO_VIEWER_TIMEOUT_MS;
  const remaining = Math.max(0, limit - (Date.now() - entry.startedAt));
  entry.timeoutTimer = setTimeout(() => cancelWebAuthn(entry.id, '(timeout)'), remaining);
  entry.timeoutTimer.unref();
}
function onWebAuthnStart(source, payload) {
  const id = String((payload && payload.id) || '');
  const operation = payload && payload.operation;
  if (!/^[0-9a-f]{16}$/.test(id) || (operation !== 'get' && operation !== 'create')) return;
  if (pendingWebAuthn.has(id) || pendingWebAuthn.size >= 20) return;
  const entry = {
    id,
    page: source.page,
    frame: source.frame,
    host: String((payload && payload.host) || '').slice(0, 200),
    operation,
    hints: Array.isArray(payload.hints)
      ? payload.hints.filter((h) => typeof h === 'string').slice(0, 4) : [],
    startedAt: Date.now(),
    shown: false,
    cancelling: false,
    showTimer: null,
    timeoutTimer: null,
  };
  entry.showTimer = setTimeout(() => {
    entry.shown = true;
    broadcast(webauthnPayload(entry));
  }, WEBAUTHN_SHOW_MS);
  entry.showTimer.unref();
  pendingWebAuthn.set(id, entry);
  scheduleWebAuthnTimeout(entry);
  log('webauthn', operation, 'pending', entry.host || '',
    entry.hints.length ? 'hints=' + entry.hints.join(',') : '');
}

// --- Downloads -------------------------------------------------------------
function registerDownload(filename, file, size) {
  const id = path.basename(file).split('__')[0];
  const entry = { id, filename, size, created: Date.now(), file };
  downloads.set(id, entry);
  broadcast({ type: 'download', id, filename, size });
  pruneDownloads();
  return entry;
}
async function onDownload(page, download) {
  const filename = hardening.sanitizeFilename(download.suggestedFilename());
  const id = newId();
  const dest = path.join(DOWNLOAD_DIR, `${id}__${filename}`);
  try {
    fs.mkdirSync(DOWNLOAD_DIR, { recursive: true });
    await download.saveAs(dest);
    const failure = await download.failure().catch(() => null);
    if (failure) throw new Error(String(failure));
    const size = fs.statSync(dest).size;
    log('download saved', filename, size, 'bytes from', hostOf(page.url()));
    registerDownload(filename, dest, size);
  } catch (e) {
    log('download failed', filename, e.message);
    notice(`ダウンロードに失敗しました: ${filename}`);
    fs.rm(dest, { force: true }, () => {});
  }
}
function scanDownloads() {
  try {
    fs.mkdirSync(DOWNLOAD_DIR, { recursive: true });
    for (const name of fs.readdirSync(DOWNLOAD_DIR)) {
      const m = /^([0-9a-f]{16})__(.+)$/.exec(name);
      if (!m) continue;
      const file = path.join(DOWNLOAD_DIR, name);
      try {
        const st = fs.statSync(file);
        if (st.isFile()) downloads.set(m[1], { id: m[1], filename: m[2], size: st.size, created: st.mtimeMs, file });
      } catch {}
    }
  } catch (e) { log('download scan failed:', e.message); }
}
const orphanSeen = new Map(); // filename -> {size, at}
function adoptOrphanDownloads() {
  if (!HARDENING) return;
  let names;
  try { names = fs.readdirSync(DOWNLOAD_DIR); } catch { return; }
  for (const name of names) {
    if (/^[0-9a-f]{16}__/.test(name) || name.startsWith('.')
      || /\.(crdownload|tmp|part)$/i.test(name)) continue;
    const file = path.join(DOWNLOAD_DIR, name);
    let st;
    try { st = fs.statSync(file); } catch { continue; }
    if (!st.isFile()) continue;
    const prev = orphanSeen.get(name);
    if (!prev || prev.size !== st.size) {
      orphanSeen.set(name, { size: st.size, at: Date.now() });
      continue;
    }
    if (Date.now() - prev.at < 2000) continue; // still settling
    orphanSeen.delete(name);
    const filename = hardening.sanitizeFilename(name);
    const dest = path.join(DOWNLOAD_DIR, `${newId()}__${filename}`);
    try {
      fs.renameSync(file, dest);
      log('download adopted from directory', filename, st.size, 'bytes');
      registerDownload(filename, dest, st.size);
    } catch (e) { log('download adopt failed', name, e.message); }
  }
}
function pruneDownloads() {
  const WEEK = 7 * 24 * 3600 * 1000;
  const MAX_TOTAL = 2 * 1024 * 1024 * 1024;
  const entries = [...downloads.values()].sort((a, b) => a.created - b.created);
  let total = entries.reduce((a, e) => a + e.size, 0);
  for (const e of entries) {
    if (Date.now() - e.created > WEEK || total > MAX_TOTAL) {
      downloads.delete(e.id);
      total -= e.size;
      fs.rm(e.file, { force: true }, () => {});
    }
  }
}

// --- Print / save-page as viewer downloads --------------------------------
const printingPages = new WeakSet();
async function printPageToDownload(page) {
  if (!page || page.isClosed() || printingPages.has(page)) return;
  printingPages.add(page);
  let session = null;
  try {
    session = await context.newCDPSession(page);
    const { data } = await session.send('Page.printToPDF', {
      printBackground: true, preferCSSPageSize: true, transferMode: 'ReturnAsBase64',
    });
    const buf = Buffer.from(data, 'base64');
    let title = '';
    try { title = await page.title(); } catch {}
    const filename = hardening.sanitizeFilename(title || hostOf(page.url()) || 'page', 'page')
      .replace(/\.pdf$/i, '') + '.pdf';
    fs.mkdirSync(DOWNLOAD_DIR, { recursive: true });
    const dest = path.join(DOWNLOAD_DIR, `${newId()}__${filename}`);
    fs.writeFileSync(dest, buf);
    log('print PDF created', filename, buf.length, 'bytes');
    registerDownload(filename, dest, buf.length);
  } catch (e) {
    log('print PDF failed:', e.message);
    notice('印刷用PDFの作成に失敗しました');
  } finally {
    printingPages.delete(page);
    if (session) session.detach().catch(() => {});
  }
}
async function savePageToDownload(page) {
  if (!page || page.isClosed()) return;
  let session = null;
  try {
    session = await context.newCDPSession(page);
    const { data } = await session.send('Page.captureSnapshot', { format: 'mhtml' });
    const buf = Buffer.from(data, 'utf8');
    let title = '';
    try { title = await page.title(); } catch {}
    const filename = hardening.sanitizeFilename(title || hostOf(page.url()) || 'page', 'page')
      .replace(/\.mht(ml)?$/i, '') + '.mhtml';
    fs.mkdirSync(DOWNLOAD_DIR, { recursive: true });
    const dest = path.join(DOWNLOAD_DIR, `${newId()}__${filename}`);
    fs.writeFileSync(dest, buf);
    log('page snapshot saved', filename, buf.length, 'bytes');
    registerDownload(filename, dest, buf.length);
  } catch (e) {
    log('save page failed:', e.message);
    notice('ページ保存に失敗しました');
  } finally {
    if (session) session.detach().catch(() => {});
  }
}

// Guard binding: blocked-API notices, window.print() rerouting and
// WebAuthn pending state.
async function onGuardNotify(source, payload) {
  const kind = payload && payload.kind;
  const host = String((payload && payload.host) || '');
  const detail = String((payload && payload.detail) || '');
  if (kind === 'print') return printPageToDownload(source.page);
  if (kind === 'webauthn-start') return onWebAuthnStart(source, payload);
  if (kind === 'webauthn-end') {
    return resolveWebAuthn(String((payload && payload.id) || ''),
      '(' + String((payload && payload.outcome) || 'settled') + ')');
  }
  const make = hardening.BLOCK_MESSAGES[kind];
  if (make) throttledNotice(kind + '|' + host, make(host, detail));
  log('guard blocked', kind, 'on', host || '(no host)');
}

async function setupHardening() {
  if (!HARDENING) { log('hardening disabled (BROWSER_HARDENING=off)'); return; }
  scanDownloads();
  pruneDownloads();
  setInterval(adoptOrphanDownloads, 3000).unref();
  try {
    fs.watch(DOWNLOAD_DIR, () => setTimeout(adoptOrphanDownloads, 500).unref());
  } catch {}
  const script = hardening.guardScript({ bindingName: GUARD_BINDING });
  try {
    await context.exposeBinding(GUARD_BINDING, onGuardNotify);
  } catch (e) { log('guard binding failed:', e.message); }
  try {
    await context.addInitScript(script);
  } catch (e) { log('guard init script failed:', e.message); }
  // Pages Chromium already restored do not get the init script; inject
  // into them directly (idempotent) and deny their origins' permissions.
  for (const p of context.pages()) {
    denyPermissionsForUrl(p.url());
    p.evaluate(script).catch(() => {});
  }
  log('hardening on; webauthn left to 1Password (pending watchdog on)');
}

// When the last responder (viewer or agent) goes away, pending modals
// would freeze their pages until timeout; settle them to the safe
// default after a grace period that covers a quick reconnect.
let responderGoneTimer = null;
function onRespondersChanged() {
  if (responderCount()) {
    clearTimeout(responderGoneTimer);
    // A responder arriving extends pending WebAuthn ceremonies from the
    // no-responder bound to the normal timeout.
    for (const entry of pendingWebAuthn.values()) scheduleWebAuthnTimeout(entry);
    return;
  }
  clearTimeout(responderGoneTimer);
  responderGoneTimer = setTimeout(() => {
    if (responderCount()) return;
    for (const [id, e] of [...pendingDialogs]) {
      settleDialog(id, e.payload.kind === 'beforeunload', undefined, '(responder gone)');
    }
    for (const id of [...pendingAuth.keys()]) settleAuth(id, null, '(responder gone)');
    for (const id of [...pendingChoosers.keys()]) settleChooser(id, [], '(responder gone)');
    for (const id of [...pendingWebAuthn.keys()]) cancelWebAuthn(id, '(responder gone)');
  }, 10000);
  responderGoneTimer.unref();
}

// attachTo is serialized: a tab switch, follow-newest and close-fallback can never interleave.
let attachChain = Promise.resolve();
function attachTo(page) {
  attachChain = attachChain.then(() => doAttach(page)).catch((e) => log('attach error', e.message));
  return attachChain;
}
async function doAttach(page) {
  if (page.isClosed()) return;
  if (current && current.page === page) return;
  const prev = current;
  current = null;
  screencastOn = false;
  if (prev) {
    try { await prev.session.send('Page.stopScreencast'); } catch {}
    try { await prev.session.detach(); } catch {}
  }
  const session = await context.newCDPSession(page);
  current = { page, session };
  if (!navHooked.has(page)) {
    navHooked.add(page);
    page.on('framenavigated', (f) => { if (f === page.mainFrame() && current && current.page === page) broadcast(status()); });
  }
  log('viewer attached to page', page.url());
  session.on('Page.screencastFrame', onFrame);
  session.on('Page.frameNavigated', (ev) => { if (!ev.frame.parentId) { refreshNav(); broadcast(status()); } });
  session.on('Page.navigatedWithinDocument', () => { refreshNav(); broadcast(status()); });
  await session.send('Page.enable');
  await refreshNav();
  await applyViewport();
  // Background tabs throttle painting -> bring the viewed one to front so frames keep coming.
  await session.send('Page.bringToFront').catch(() => {});
  if (viewers.size) await startScreencast();
  broadcast(status());
  pushTabs();
}

function onFrame(ev) {
  if (!viewers.size) {
    current && current.session.send('Page.screencastFrameAck', { sessionId: ev.sessionId }).catch(() => {});
    return;
  }
  const header = Buffer.from(JSON.stringify({ sessionId: ev.sessionId, metadata: ev.metadata }));
  const len = Buffer.alloc(4);
  len.writeUInt32BE(header.length);
  const msg = Buffer.concat([len, header, Buffer.from(ev.data, 'base64')]);
  for (const v of viewers) if (v.readyState === 1) v.send(msg);
  // Safety net: if no viewer acks within 1s (e.g. disconnected mid-frame), ack anyway.
  if (pendingAck) clearTimeout(pendingAck.timer);
  pendingAck = { sessionId: ev.sessionId, timer: setTimeout(() => ackFrame(ev.sessionId), 1000) };
}

function ackFrame(sessionId) {
  if (!pendingAck || pendingAck.sessionId !== sessionId) return; // already acked
  clearTimeout(pendingAck.timer);
  pendingAck = null;
  if (current) current.session.send('Page.screencastFrameAck', { sessionId }).catch(() => {});
}

async function startScreencast() {
  if (!current) return;
  const { width, height, dpr } = viewport;
  await current.session.send('Page.startScreencast', {
    format: 'jpeg',
    quality: JPEG_QUALITY,
    maxWidth: Math.min(MAX_FRAME_DIM, Math.round(width * dpr)),
    maxHeight: Math.min(MAX_FRAME_DIM, Math.round(height * dpr)),
    everyNthFrame: 1,
  });
  screencastOn = true;
}

async function stopScreencast() {
  screencastOn = false;
  if (current) await current.session.send('Page.stopScreencast').catch(() => {});
}

async function applyViewport() {
  if (!current) return;
  const { width, height, dpr } = viewport;
  const s = current.session;
  // Measure the headful browser-chrome height from the live window so the
  // outer bounds we set leave outerHeight = innerHeight + chrome UI, like
  // a real window. Before the first override this is the true UI height;
  // afterwards outer-inner reproduces the offset we last applied, so the
  // value is stable. Implausible readings (0 under some overrides) are
  // ignored and the previous value kept.
  try {
    const r = await Promise.race([
      s.send('Runtime.evaluate', { returnByValue: true, expression: 'window.outerHeight - window.innerHeight' }),
      new Promise((resolve) => setTimeout(() => resolve(null), 500)),
    ]);
    const ui = r && r.result && r.result.value;
    if (typeof ui === 'number' && ui >= 30 && ui <= 200) chromeUiHeight = Math.round(ui);
  } catch {}
  // Real resize: change the window bounds (best effort) and override device metrics so
  // the page's layout viewport (window.innerWidth/innerHeight) becomes exactly the client size.
  // Bounds are the OUTER window size, so height includes the browser chrome;
  // the window sits at the top-left of the virtual monitor and never
  // exceeds it.
  try {
    const { windowId } = await s.send('Browser.getWindowForTarget');
    await s.send('Browser.setWindowBounds', { windowId, bounds: { windowState: 'normal' } }).catch(() => {});
    await s.send('Browser.setWindowBounds', { windowId, bounds: {
      left: 0, top: 0,
      width: Math.min(width, SCREEN.width),
      height: Math.min(height + chromeUiHeight, SCREEN.height),
    } });
  } catch (e) { log('setWindowBounds failed (continuing):', e.message); }
  // Screen metrics report the virtual monitor, not the viewer-sized
  // window: screen == inner was a headless/automation tell. screenWidth
  // is in CSS px (verified on the test actor: passing 3840 at dpr 2
  // reports screen.width 3840, i.e. an 8K panel), so divide the physical
  // monitor size by the scale factor. A viewport taller/wider than the
  // monitor's CSS size (portrait phone at 50%/Fit) would report
  // inner > screen, which no real window does, so the reported screen
  // grows to at least the outer window size in that case.
  await s.send('Emulation.setDeviceMetricsOverride', {
    width, height, deviceScaleFactor: dpr, mobile: false,
    screenWidth: Math.max(Math.round(SCREEN.width / dpr), width),
    screenHeight: Math.max(Math.round(SCREEN.height / dpr), height + chromeUiHeight),
    positionX: 0, positionY: 0,
  });
}

let resizeChain = Promise.resolve();
function requestResize(w, h, dpr) {
  dpr = Math.max(1, Math.min(3, Number(dpr) || 1));
  // Cap only at a sane CSS size (see MAX_VIEWPORT): the layout viewport
  // may exceed the virtual monitor's CSS size, e.g. 804x1360 at dpr 2
  // from a portrait phone at 50% scale. Window bounds are capped to the
  // Xvfb size separately in applyViewport.
  w = Math.max(200, Math.min(MAX_VIEWPORT, Math.round(w)));
  h = Math.max(150, Math.min(MAX_VIEWPORT, Math.round(h)));
  resizeChain = resizeChain.then(async () => {
    if (viewport.width === w && viewport.height === h && viewport.dpr === dpr) return;
    viewport = { width: w, height: h, dpr };
    log('resize ->', w, 'x', h, '@', dpr);
    const wasOn = screencastOn;
    if (wasOn) await stopScreencast();
    await applyViewport();
    if (wasOn || viewers.size) await startScreencast();
    // Keep a focused text field visible after the viewport shrinks (e.g. iOS soft keyboard opened).
    current && current.session.send('Runtime.evaluate', { expression:
      `(() => { const a = document.activeElement; if (a && (a.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName))) a.scrollIntoView({ block: 'nearest' }); })()` }).catch(() => {});
    broadcast(status());
  }).catch((e) => log('resize error', e.message));
}

// ---------------------------------------------------------------- responder messages
// Shared by the human viewer and the agent event channel: answering
// pending browser-UI events, plus print/save (optionally by tabId).
// Returns true when the message was a responder message.
async function handleResponderMessage(ws, msg, who) {
  if (msg.type === 'dialogResponse') {
    settleDialog(String(msg.id || ''), !!msg.accept, msg.promptText, who);
    return true;
  }
  if (msg.type === 'authResponse') {
    const creds = msg.cancel ? null : {
      username: String(msg.username || '').slice(0, 500),
      password: String(msg.password || '').slice(0, 500),
    };
    settleAuth(String(msg.id || ''), creds, who);
    return true;
  }
  if (msg.type === 'fileChooserCancel' || msg.type.startsWith('fileUpload')) {
    handleFileUpload(ws, msg);
    return true;
  }
  if (msg.type === 'webauthnCancel') {
    await cancelWebAuthn(String(msg.id || ''), who);
    return true;
  }
  if (msg.type === 'print' || msg.type === 'savePage') {
    const page = (msg.tabId && pageById(String(msg.tabId))) || (current && current.page);
    if (page) {
      if (msg.type === 'print') await printPageToDownload(page);
      else await savePageToDownload(page);
    }
    return true;
  }
  return false;
}

// ---------------------------------------------------------------- input from viewer
async function handleViewerMessage(ws, msg) {
  if (msg.type === 'ack') return ackFrame(msg.sessionId);
  if (msg.type === 'resize') return requestResize(msg.width, msg.height, msg.dpr);
  if (await handleResponderMessage(ws, msg, '(viewer)')) return;
  if (!current) return;
  const s = current.session;
  switch (msg.type) {
    case 'mouse':
      lastHumanInput = Date.now();
      return s.send('Input.dispatchMouseEvent', msg.event);
    case 'key': {
      lastHumanInput = Date.now();
      const e = msg.event;
      await s.send('Input.dispatchKeyEvent', e);
      // Copy/cut (Ctrl or ⌘ + C/X) -> send the remote selection back so the viewer can put it on the local clipboard.
      if (e.type !== 'keyUp' && (e.modifiers & 6) && /^[cx]$/i.test(e.key)) {
        const r = await s.send('Runtime.evaluate', { returnByValue: true, expression:
          `(() => { const a = document.activeElement; if (a && typeof a.selectionStart === 'number' && a.type !== 'password') return a.value.slice(a.selectionStart, a.selectionEnd); return String(getSelection()); })()` }).catch(() => null);
        const text = r && r.result && r.result.value;
        if (text && ws.readyState === 1) ws.send(JSON.stringify({ type: 'clipboard', text }));
      }
      return;
    }
    case 'text':
      lastHumanInput = Date.now();
      if (msg.text) return s.send('Input.insertText', { text: msg.text });
      return;
    case 'switchTab': {
      const p = pageById(String(msg.id || ''));
      if (p) await attachTo(p);
      lastTabsJson = ''; // always answer with the list, so a viewer that asked for an unknown id corrects its URL
      return pushTabs();
    }
    case 'closeTab': {
      const p = pageById(String(msg.id || ''));
      if (p) await p.close().catch((e) => log('close error', e.message)); // 'close' handler does fallback + push
      return;
    }
    case 'navigate': {
      let u = String(msg.url || '').trim();
      if (!u) return;
      if (!/^[a-z]+:/i.test(u)) u = 'https://' + u;
      return s.send('Page.navigate', { url: u });
    }
    case 'history':
      if (msg.dir === 'back') return goHistory(-1);
      if (msg.dir === 'forward') return goHistory(+1);
      return s.send('Page.reload', {});
  }
}

// ---------------------------------------------------------------- CDP passthrough
// Rewrites Chromium's ws://127.0.0.1:9222/... URLs so they point back at this proxy.
function rewriteCdpJson(body, req, prefix) {
  const host = req.headers.host || `127.0.0.1:${PORT}`;
  return body
    .replace(new RegExp(`ws://(127\\.0\\.0\\.1|localhost):${CDP_PORT}/`, 'g'), `ws://${host}${prefix}/`)
    .replace(new RegExp(`ws=(127\\.0\\.0\\.1|localhost):${CDP_PORT}/`, 'g'), `ws=${host}${prefix}/`);
}

function proxyCdpHttp(req, res, upstreamPath, prefix) {
  const up = http.request({
    host: '127.0.0.1', port: CDP_PORT, method: req.method, path: upstreamPath,
    headers: { host: `127.0.0.1:${CDP_PORT}` },
  }, (ur) => {
    const chunks = [];
    ur.on('data', (c) => chunks.push(c));
    ur.on('end', () => {
      let body = Buffer.concat(chunks).toString('utf8');
      if (/json/.test(ur.headers['content-type'] || '')) body = rewriteCdpJson(body, req, prefix);
      res.writeHead(ur.statusCode, { 'content-type': ur.headers['content-type'] || 'application/json' });
      res.end(body);
    });
  });
  up.on('error', (e) => { res.writeHead(502); res.end('cdp upstream error: ' + e.message); });
  req.pipe(up);
}

function proxyCdpUpgrade(req, socket, head, upstreamPath) {
  const up = net.connect(CDP_PORT, '127.0.0.1', () => {
    // Re-issue the upgrade request with a localhost Host and no Origin (Chromium's origin check).
    const lines = [`GET ${upstreamPath} HTTP/1.1`];
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      const k = req.rawHeaders[i], lk = k.toLowerCase();
      if (lk === 'host' || lk === 'origin' || lk === 'x-poc-token' || lk === 'authorization') continue;
      lines.push(`${k}: ${req.rawHeaders[i + 1]}`);
    }
    lines.push(`Host: 127.0.0.1:${CDP_PORT}`);
    up.write(lines.join('\r\n') + '\r\n\r\n');
    if (head && head.length) up.write(head);
    up.pipe(socket);
    socket.pipe(up);
    agentConns++;
    broadcast(status());
  });
  let counted = false;
  up.once('connect', () => { counted = true; });
  const done = () => {
    if (counted) { counted = false; agentConns--; broadcast(status()); }
    socket.destroy(); up.destroy();
  };
  up.on('error', done); socket.on('error', done);
  up.on('close', done); socket.on('close', done);
}

// Maps an incoming path to an upstream CDP path, or null if not a CDP path.
// Accepted forms: /cdp/<token>/json/..., /cdp/<token>/devtools/... (token in path),
// or /json/..., /devtools/... with token in ?token=, X-Poc-Token or Authorization: Bearer.
function cdpRoute(req, url) {
  const m = url.pathname.match(/^\/cdp\/([^/]+)(\/(?:json|devtools)(?:\/.*)?)$/);
  if (m) {
    if (decodeURIComponent(m[1]) !== TOKEN) return { denied: true };
    return { upstream: m[2] + stripToken(url.search), prefix: `/cdp/${m[1]}` };
  }
  if (/^\/(json|devtools)(\/|$)/.test(url.pathname)) {
    if (!tokenOk(req, url)) return { denied: true };
    return { upstream: url.pathname + stripToken(url.search), prefix: '' };
  }
  return null;
}
function stripToken(search) {
  const sp = new URLSearchParams(search);
  sp.delete('token');
  const s = sp.toString();
  return s ? '?' + s : '';
}

// ---------------------------------------------------------------- HTTP server
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml' };
function serveFile(res, file, extraHeaders = {}) {
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, { 'content-type': MIME[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store', ...extraHeaders });
    res.end(data);
  });
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  const cdp = cdpRoute(req, url);
  if (cdp) {
    if (cdp.denied) { res.writeHead(401); return res.end('bad token'); }
    return proxyCdpHttp(req, res, cdp.upstream, cdp.prefix);
  }
  const dlm = url.pathname.match(/^\/download\/([0-9a-f]{16})$/);
  if (dlm) {
    if (!tokenOk(req, url)) { res.writeHead(401); return res.end('bad token'); }
    const entry = downloads.get(dlm[1]);
    if (!entry || !fs.existsSync(entry.file)) { res.writeHead(404); return res.end('not found'); }
    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-length': entry.size,
      'content-disposition': `attachment; filename*=UTF-8''${encodeURIComponent(entry.filename)}`,
      'cache-control': 'no-store',
    });
    return fs.createReadStream(entry.file).pipe(res);
  }
  if (url.pathname === '/testpage-auth') {
    // Basic-auth probe target for /testpage (test/test). Behind the
    // gateway's Pocket ID gate in production, like the rest of the actor.
    const expect = 'Basic ' + Buffer.from('test:test').toString('base64');
    if (req.headers.authorization !== expect) {
      res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="browser-hardening-test"', 'cache-control': 'no-store' });
      return res.end('auth required');
    }
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' });
    return res.end('basic auth ok');
  }
  if (url.pathname === '/testpage') return serveFile(res, path.join(PUBLIC_DIR, 'testpage.html'));
  if (url.pathname === '/testpage2') return serveFile(res, path.join(PUBLIC_DIR, 'testpage2.html'));
  if (url.pathname === '/healthz' || url.pathname === '/readyz') { res.writeHead(200); return res.end('ok'); }
  if (url.pathname === '/') {
    if (!tokenOk(req, url)) { res.writeHead(401, { 'content-type': 'text/plain' }); return res.end('token required: /?token=...'); }
    return serveFile(res, path.join(PUBLIC_DIR, 'viewer.html'), { 'referrer-policy': 'no-referrer' });
  }
  // Static viewer assets (no secrets in them) — /static/<file>
  const sm = url.pathname.match(/^\/static\/([\w.-]+)$/);
  if (sm) return serveFile(res, path.join(PUBLIC_DIR, sm[1]));
  res.writeHead(404); res.end('not found');
});

const wss = new WebSocketServer({ noServer: true, perMessageDeflate: false });
server.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url, 'http://x');
  const cdp = cdpRoute(req, url);
  if (cdp) {
    if (cdp.denied) { socket.end('HTTP/1.1 401 Unauthorized\r\n\r\n'); return; }
    return proxyCdpUpgrade(req, socket, head, cdp.upstream);
  }
  if (url.pathname === '/ws' || url.pathname === '/agent/ws') {
    if (!tokenOk(req, url)) { socket.end('HTTP/1.1 401 Unauthorized\r\n\r\n'); return; }
    const handler = url.pathname === '/agent/ws' ? onAgent : onViewer;
    return wss.handleUpgrade(req, socket, head, (ws) => handler(ws));
  }
  socket.destroy();
});

// Replay everything a (re)connecting responder needs: pending events,
// recent downloads, status and tabs.
function replayPending(ws) {
  for (const e of pendingDialogs.values()) ws.send(JSON.stringify(e.payload));
  for (const e of pendingAuth.values()) ws.send(JSON.stringify(e.payload));
  for (const e of pendingChoosers.values()) ws.send(JSON.stringify(e.payload));
  for (const e of pendingWebAuthn.values()) {
    if (e.shown) ws.send(JSON.stringify(webauthnPayload(e)));
  }
  for (const e of [...downloads.values()].sort((a, b) => b.created - a.created).slice(0, 5)) {
    if (Date.now() - e.created < 24 * 3600 * 1000) {
      ws.send(JSON.stringify({ type: 'download', id: e.id, filename: e.filename, size: e.size, existing: true }));
    }
  }
  ws.send(JSON.stringify(status()));
  tabList().then((tabs) => ws.readyState === 1 && ws.send(JSON.stringify({ type: 'tabs', tabs }))).catch(() => {});
}

function onViewer(ws) {
  viewers.add(ws);
  onRespondersChanged();
  log('viewer connected, total', viewers.size);
  replayPending(ws);
  refreshNav().then(() => ws.readyState === 1 && ws.send(JSON.stringify(status())));
  if (!screencastOn && current) startScreencast().catch((e) => log('screencast error', e.message));
  ws.on('message', (data, isBinary) => {
    if (isBinary) return;
    let msg;
    try { msg = JSON.parse(data.toString()); } catch { return; }
    Promise.resolve(handleViewerMessage(ws, msg)).catch((e) => log('input error', msg.type, e.message));
  });
  ws.on('close', () => {
    viewers.delete(ws);
    onRespondersChanged();
    log('viewer disconnected, total', viewers.size);
    if (!viewers.size) stopScreencast();
  });
}

// Agent event channel: same pending-event protocol as the viewer, but
// no screencast frames, no viewport/human-presence side effects, and no
// input injection (agents drive pages over CDP). Connecting counts as a
// responder, so pending events wait for an answer instead of settling
// to the safe default; first response (human or agent) wins.
function onAgent(ws) {
  agents.add(ws);
  onRespondersChanged();
  log('agent connected, total', agents.size);
  replayPending(ws);
  ws.on('message', (data, isBinary) => {
    if (isBinary) return;
    let msg;
    try { msg = JSON.parse(data.toString()); } catch { return; }
    Promise.resolve(handleResponderMessage(ws, msg, '(agent)'))
      .catch((e) => log('agent input error', msg.type, e.message));
  });
  ws.on('close', () => {
    agents.delete(ws);
    onRespondersChanged();
    log('agent disconnected, total', agents.size);
  });
}

// ---------------------------------------------------------------- main
async function main() {
  await new Promise((r) => server.listen(PORT, HOST, r));
  log(`listening on http://${HOST}:${PORT}`);
  const saved = loadState();
  if (saved) nextTabId = saved.nextSeq;
  log(saved ? `state: ${saved.tabs.length} saved tabs, nextSeq=${saved.nextSeq}, active=${saved.activeId}` : 'state: none (first run)');
  await launchDisplay();
  seedLanguagePrefs(); // before Chrome opens the profile; one-time, see above
  seedHardeningPrefs(); // ditto; merged every cold boot, see hardening.js
  launchChromium(!!(saved && saved.tabs.length));
  const ver = await waitForCdp();
  log('chromium up:', ver.Browser);
  // Before Playwright connects / tabs are reconciled, so restored tabs
  // get the extension's content scripts.
  await loadExtension(ver);
  // noDefaults: keep Playwright from overriding the existing
  // context's download/media defaults. Focus emulation is handled
  // separately in registerPage() — Playwright 1.66.1 enables it on
  // every main frame regardless of noDefaults, which kept all
  // background tabs visible/focused with unthrottled rAF/timers
  // (37 renderers, ~5.5GB working set, OOM-killed at the 6Gi limit
  // 2026-12-31).
  browser = await chromium.connectOverCDP(`http://127.0.0.1:${CDP_PORT}`, { noDefaults: true });
  browser.on('disconnected', () => { shuttingDown = true; });
  context = browser.contexts()[0];
  await setupHardening(); // before restoreTabs so restored pages get the guard
  // Follow pages: the viewer shows the most recently opened page; when it closes, fall back.
  context.on('page', (p) => {
    if (restoring) return; // restoreTabs() registers its own pages with their saved ids
    registerPage(p);
    attachTo(p); // follow-newest
    pushTabs();
  });
  if (saved && saved.tabs.length) {
    await restoreTabs(saved);
  } else {
    for (const p of context.pages()) registerPage(p);
    const page = context.pages()[0] || (await context.newPage());
    await attachTo(page);
    saveStateNow();
  }
  log('ready. viewer: http://<host>:' + PORT + '/?token=<POC_TOKEN>');
}

// Restore saved tabs with their SAME ids. Pages Chromium already restored from its profile are matched by URL first
// (exact, then ignoring #hash / trailing slash); remaining saved tabs reuse unmatched pages (navigated) or get a new
// page. Unmatched leftover pages (e.g. a tab closed in our registry that Chromium still remembers) are closed, so
// closed tabs never resurrect. Then the saved active tab becomes the view.
async function restoreTabs(saved) {
  restoring = true;
  try {
    const norm = (u) => { try { const x = new URL(u); x.hash = ''; return x.href.replace(/\/$/, ''); } catch { return u; } };
    // give Chromium's session restore a moment to create its pages
    let prev = -1;
    for (let i = 0; i < 15 && context.pages().length !== prev; i++) { prev = context.pages().length; await new Promise((r) => setTimeout(r, 200)); }
    const existing = context.pages().filter((p) => !p.isClosed());
    const claimed = new Map(); // saved id -> page
    const used = new Set();
    for (const pass of [(a, b) => a === b, (a, b) => norm(a) === norm(b)]) {
      for (const t of saved.tabs) {
        if (claimed.has(t.id)) continue;
        const p = existing.find((x) => !used.has(x) && pass(x.url(), t.url));
        if (p) { claimed.set(t.id, p); used.add(p); }
      }
    }
    const spare = existing.filter((p) => !used.has(p));
    const matched = claimed.size;
    let reused = 0, opened = 0;
    for (const t of saved.tabs) {
      if (claimed.has(t.id)) continue;
      let p = spare.shift();
      if (p) reused++; else { p = await context.newPage(); opened++; }
      claimed.set(t.id, p);
      await p.goto(t.url, { waitUntil: 'commit', timeout: 15000 }).catch((e) => log('restore: navigation failed', t.id, e.message));
    }
    for (const p of spare) await p.close().catch(() => {}); // not in the registry -> must not resurrect
    nextTabId = Math.max(nextTabId, saved.nextSeq);
    for (const t of saved.tabs) { const p = claimed.get(t.id); registerPage(p, t.id); if (t.title) titleCache.set(p, t.title); }
    log(`restore: ${saved.tabs.length} tabs (${matched} matched Chromium-restored pages by URL, ${reused} reused, ${opened} opened, ${spare.length} extra closed), nextSeq=${nextTabId}`);
    const active = claimed.get(saved.activeId) || claimed.get(saved.tabs[saved.tabs.length - 1].id);
    restoring = false;
    await attachTo(active);
  } finally {
    restoring = false;
  }
  saveStateNow();
  pushTabs();
}

function onPageClosed(p) {
  if (shuttingDown || !current || current.page !== p) return;
  current = null;
  screencastOn = false;
  const rest = context.pages().filter((x) => x !== p && !x.isClosed());
  if (rest.length) attachTo(rest[rest.length - 1]);
  else context.newPage().catch(() => {}); // 'page' event attaches it
}

// Graceful stop (run.sh stop sends SIGTERM): persist the registry FIRST, then stop Chromium and wait for it to exit
// (so the profile lock and port 9222 are free for the next start). Page "close" events fired while Chromium goes
// down are ignored (shuttingDown), so the saved tabs survive the restart.
function shutdown(sig) {
  if (shuttingDown) return;
  try { saveStateNow(); } catch (e) { log('state save error', e.message); }
  shuttingDown = true;
  log(`${sig}: state saved, stopping chromium`);
  const done = () => {
    // Chrome first (it owns the profile), then its display.
    if (xvfbProc && xvfbProc.exitCode === null) xvfbProc.kill('SIGTERM');
    process.exit(0);
  };
  if (!chromeProc || chromeProc.exitCode !== null) return done();
  chromeProc.once('exit', done);
  chromeProc.kill('SIGTERM');
  setTimeout(() => { try { chromeProc.kill('SIGKILL'); } catch {} done(); }, 5000).unref();
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
main().catch((e) => {
  console.error(e);
  chromeProc && chromeProc.kill();
  xvfbProc && xvfbProc.kill();
  process.exit(1);
});
