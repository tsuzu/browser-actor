'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const vm = require('node:vm');
const hardening = require('../hardening');

test('sanitizeFilename strips paths and control chars', () => {
  assert.strictEqual(hardening.sanitizeFilename('../../etc/passwd'), 'passwd');
  assert.strictEqual(hardening.sanitizeFilename('a/b\\c.txt'), 'c.txt');
  assert.strictEqual(hardening.sanitizeFilename('...hidden'), 'hidden');
  assert.strictEqual(hardening.sanitizeFilename(''), 'download');
  assert.strictEqual(hardening.sanitizeFilename(null, 'page'), 'page');
});

// Run the guard script in a fake page and exercise it.
function makePage(hostname, impl = {}) {
  const calls = { notify: [], origGet: 0, origCreate: 0, origOpen: [], getOptions: [], createOptions: [] };
  const listeners = {};
  const window = {
    location: { hostname },
    document: null,
    addEventListener: () => {},
    dispatchEvent: () => true,
    open: (url) => { calls.origOpen.push(url); return { url }; },
    __bh_test: (payload) => { calls.notify.push(payload); return Promise.resolve(); },
  };
  window.window = window;
  const document = {
    addEventListener: (type, fn) => { listeners[type] = fn; },
  };
  window.document = document;
  const navigator = {
    credentials: {
      get: async (options) => {
        calls.origGet++; calls.getOptions.push(options);
        return impl.get ? impl.get(options) : 'credential';
      },
      create: async (options) => {
        calls.origCreate++; calls.createOptions.push(options);
        return impl.create ? impl.create(options) : 'created';
      },
    },
    mediaDevices: { getDisplayMedia: async () => 'stream' },
    bluetooth: { requestDevice: async () => 'device' },
    usb: { requestDevice: async () => 'device' },
    serial: { requestPort: async () => 'port' },
    hid: { requestDevice: async () => [] },
  };
  if (impl.lockCredentials) {
    // Simulate the extension's restored-tab lock: non-configurable
    // getter/setter that ignores assignment (measured 2027-01-02).
    for (const name of ['get', 'create']) {
      const orig = navigator.credentials[name];
      Object.defineProperty(navigator.credentials, name, {
        configurable: false, enumerable: true,
        get: () => orig, set: () => {},
      });
    }
  }
  window.navigator = navigator;
  window.PublicKeyCredential = function () {};
  window.PublicKeyCredential.isConditionalMediationAvailable = async () => true;
  window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
  window.Notification = function () {};
  Object.defineProperty(window.Notification, 'permission', { get: () => 'default', configurable: true });
  window.Notification.requestPermission = async () => 'granted';
  window.Element = function () {};
  window.Element.prototype.requestPointerLock = function () { return Promise.resolve(); };
  window.Event = class Event { constructor(type) { this.type = type; } };
  const sandbox = {
    window, document, navigator, location: window.location,
    PublicKeyCredential: window.PublicKeyCredential,
    Notification: window.Notification,
    Element: window.Element,
    Event: window.Event,
    DOMException: class DOMException extends Error {
      constructor(message, name) { super(message); this.name = name; }
    },
    console,
    AbortController,
    AbortSignal,
    crypto: require('node:crypto').webcrypto,
    setInterval: () => 0,
    clearInterval: () => {},
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  const script = hardening.guardScript({ bindingName: '__bh_test' });
  vm.runInContext(script, sandbox);
  // Second run must be a no-op (idempotent for restored pages).
  vm.runInContext(script, sandbox);
  return { window, navigator, calls, listeners };
}

test('guard passes all WebAuthn through to the passkey provider', async () => {
  const { navigator, calls, window } = makePage('appleid.apple.com');
  const getOptions = [
    { publicKey: { challenge: new Uint8Array(1), hints: ['hybrid'] } },
    { publicKey: { challenge: new Uint8Array(1) } },
    { mediation: 'conditional', publicKey: { challenge: new Uint8Array(1) } },
  ];
  for (const options of getOptions) {
    assert.strictEqual(await navigator.credentials.get(options), 'credential');
  }
  assert.strictEqual(await navigator.credentials.create({
    publicKey: {
      challenge: new Uint8Array(1),
      hints: ['hybrid'],
      authenticatorSelection: { authenticatorAttachment: 'cross-platform' },
    },
  }), 'created');
  assert.strictEqual(calls.origGet, 3);
  assert.strictEqual(calls.origCreate, 1);
  // Explicit ceremonies are watched (start/end), conditional mediation
  // is passed through completely untouched.
  assert.deepStrictEqual(calls.notify.map((n) => n.kind), [
    'webauthn-start', 'webauthn-end',
    'webauthn-start', 'webauthn-end',
    'webauthn-start', 'webauthn-end',
  ]);
  assert.ok(calls.getOptions[0].signal instanceof AbortSignal);
  assert.strictEqual(calls.getOptions[2], getOptions[2]);
  assert.ok(calls.createOptions[0].signal instanceof AbortSignal);
  assert.strictEqual(await window.PublicKeyCredential.isConditionalMediationAvailable(), true);
  assert.strictEqual(await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(), true);
});

test('guard watchdog can abort a pending explicit WebAuthn ceremony', async () => {
  const { navigator, calls, window } = makePage('example.com', {
    get: (options) => new Promise((_, reject) => {
      options.signal.addEventListener('abort', () => {
        const e = new Error('aborted'); e.name = 'AbortError'; reject(e);
      });
    }),
  });
  const pending = navigator.credentials.get({
    publicKey: { challenge: new Uint8Array(1), hints: ['hybrid'] },
  });
  const start = calls.notify.find((n) => n.kind === 'webauthn-start');
  assert.ok(start && /^[0-9a-f]{16}$/.test(start.id));
  assert.deepStrictEqual(start.hints, ['hybrid']);
  assert.strictEqual(window.__bh_test_cancel(start.id), true);
  await assert.rejects(pending, (e) => e.name === 'AbortError');
  const end = calls.notify.find((n) => n.kind === 'webauthn-end');
  assert.strictEqual(end.outcome, 'aborted');
  assert.strictEqual(window.__bh_test_cancel(start.id), false);
});

test('guard watchdog preserves a site-supplied abort signal', async () => {
  const { navigator } = makePage('example.com', {
    get: (options) => new Promise((_, reject) => {
      options.signal.addEventListener('abort', () => {
        const e = new Error('aborted'); e.name = 'AbortError'; reject(e);
      });
    }),
  });
  const site = new AbortController();
  const pending = navigator.credentials.get({
    publicKey: { challenge: new Uint8Array(1) },
    signal: site.signal,
  });
  site.abort();
  await assert.rejects(pending, (e) => e.name === 'AbortError');
});

test('guard watchdog works when credential methods are locked (restored tab)', async () => {
  const { navigator, calls, window } = makePage('example.com', {
    lockCredentials: true,
    get: (options) => new Promise((_, reject) => {
      options.signal.addEventListener('abort', () => {
        const e = new Error('aborted'); e.name = 'AbortError'; reject(e);
      });
    }),
  });
  const pending = navigator.credentials.get({
    publicKey: { challenge: new Uint8Array(1), hints: ['hybrid'] },
  });
  const start = calls.notify.find((n) => n.kind === 'webauthn-start');
  assert.ok(start, 'watchdog saw the ceremony through the proxy fallback');
  assert.strictEqual(window.__bh_test_cancel(start.id), true);
  await assert.rejects(pending, (e) => e.name === 'AbortError');
});

test('guard still rejects non-WebAuthn credential prompts', async () => {
  const { navigator, calls } = makePage('example.com');
  await assert.rejects(
    navigator.credentials.get({ identity: { providers: [] } }),
    (e) => e.name === 'NotAllowedError');
  await assert.rejects(
    navigator.credentials.get({ otp: { transport: ['sms'] } }),
    (e) => e.name === 'NotAllowedError');
  await assert.rejects(
    navigator.credentials.get({ digital: { providers: [] } }),
    (e) => e.name === 'NotAllowedError');
  await assert.rejects(
    navigator.credentials.create({ digital: { providers: [] } }),
    (e) => e.name === 'NotAllowedError');
  assert.strictEqual(calls.origGet, 0);
  assert.strictEqual(calls.origCreate, 0);
  assert.deepStrictEqual(calls.notify.map((n) => n.kind),
    ['fedcm', 'webotp', 'digital-credential', 'digital-credential']);
});

test('guard reroutes print and blocks pickers/devices/notification', async () => {
  const { window, navigator, calls } = makePage('example.com');
  window.print();
  assert.deepStrictEqual(calls.notify.map((n) => n.kind), ['print']);
  await assert.rejects(navigator.mediaDevices.getDisplayMedia(), (e) => e.name === 'NotAllowedError');
  await assert.rejects(navigator.bluetooth.requestDevice({}), (e) => e.name === 'NotFoundError');
  await assert.rejects(navigator.usb.requestDevice({}), (e) => e.name === 'NotFoundError');
  assert.strictEqual(window.Notification.permission, 'denied');
  assert.strictEqual(await window.Notification.requestPermission(), 'denied');
  assert.strictEqual(await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(), true);
});

test('guard blocks external-protocol clicks and window.open', () => {
  const { window, calls, listeners } = makePage('example.com');
  let prevented = false;
  const anchor = { getAttribute: () => 'mailto:someone@example.com' };
  listeners.click({
    target: { closest: () => anchor },
    preventDefault: () => { prevented = true; },
    stopPropagation: () => {},
  });
  assert.ok(prevented);
  assert.strictEqual(calls.notify.at(-1).kind, 'external-protocol');
  assert.strictEqual(window.open('probeapp://open'), null);
  assert.deepStrictEqual(window.open('https://example.com/'), { url: 'https://example.com/' });
  assert.deepStrictEqual(calls.origOpen, ['https://example.com/']);
});
