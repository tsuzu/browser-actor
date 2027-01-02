'use strict';
// Browser-UI hardening for the shared headful Chrome.
//
// The viewer only sees the page (screencast) and injects input via CDP.
// Anything Chrome renders as browser UI — permission prompts, print
// preview, file pickers, Basic-auth dialogs, download shelf — is
// invisible and unclickable there, and several of them leave the page
// (or its promise) pending forever. WebAuthn is never rejected or
// capability-masked: 1Password is the passkey provider in this browser,
// including hybrid and conditional-mediation flows. Explicit ceremonies
// only get a pending watchdog (viewer notice + abort) so an invisible
// prompt cannot leave the site waiting forever. Measured on browser-v9 in a
// disposable pod (2027-01-02): window.print() freezes the page outright;
// WebAuthn hybrid/conditional, Notification, geolocation, getDisplayMedia,
// MIDI, USB and clipboard-read leave promises pending; JS dialogs are
// auto-dismissed silently (confirm=false); file choosers are cancelled
// silently; Basic auth fails with ERR_INVALID_AUTH_CREDENTIALS; downloads
// land in the actor's ~/Downloads where the viewer cannot reach them.
//
// Strategy, in three layers (server.js wires them up):
//  1. This init-script guard: reject the non-WebAuthn APIs whose UI
//     cannot be shown (FedCM, WebOTP, digital credentials, display
//     capture, device pickers, File System Access pickers, payment
//     sheet, external-protocol navigations) so sites fall back
//     immediately instead of hanging, and reroute window.print to a
//     server-side PDF download. Every block notifies the viewer.
//  2. CDP/Playwright handlers in server.js for the things that CAN be
//     shown in the viewer: JS dialogs, Basic auth (Fetch, Document
//     requests only), file chooser (viewer uploads the file), downloads
//     (saved under /data and offered back to the viewer), and per-origin
//     permission denial via Browser.setPermission.
//  3. Profile prefs seeded before launch (Chrome password manager /
//     autofill / translate bubbles off — 1Password is the credential
//     store here — downloads never prompt, popups and multiple downloads
//     allowed so their prompts never block).

// Permission descriptors denied per origin via Browser.setPermission.
// Names are the web PermissionDescriptor names; verified accepted by
// Chrome 159 (2027-01-02). display-capture is accepted but does not stop
// getDisplayMedia (measured), so the guard below also rejects it.
// Deliberately NOT denied: clipboard-write (copy buttons must work),
// protected-media/DRM, wake lock, background sync/fetch.
const DENY_PERMISSIONS = [
  'notifications', 'geolocation', 'camera', 'microphone', 'clipboard-read',
  'display-capture', 'local-fonts', 'window-management', 'storage-access',
  'accelerometer', 'gyroscope', 'magnetometer', 'ambient-light-sensor',
  'payment-handler', 'idle-detection', 'captured-surface-control',
  'keyboard-lock', 'pointer-lock', 'midi', 'nfc', 'persistent-storage',
  'speaker-selection',
];

function sanitizeFilename(name, fallback = 'download') {
  const base = String(name || '').split(/[\\/]/).pop().trim()
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/^\.+/, '')
    .slice(0, 180);
  return base || fallback;
}

// Init script injected into every frame (context.addInitScript) and
// evaluated once into already-restored pages. Idempotent. `bindingName`
// is a per-boot random Playwright binding the guard uses to notify the
// server (blocked-API notices, print requests, WebAuthn pending state);
// a page that discovers and calls it can only trigger a viewer toast or
// a PDF of itself being offered to the viewer, so the exposure is
// acceptable. The companion `<binding>_cancel` function lets the server
// abort a watched WebAuthn ceremony by id.
function guardScript({ bindingName }) {
  const config = JSON.stringify({ bindingName });
  return `(() => {
  'use strict';
  if (window.__browserHardening) return;
  Object.defineProperty(window, '__browserHardening', { value: 1 });
  const CFG = ${config};
  const host = location.hostname.toLowerCase();
  const notify = (kind, detail, extra) => {
    try {
      const f = window[CFG.bindingName];
      if (typeof f === 'function') {
        const r = f({ kind, detail: String(detail == null ? '' : detail).slice(0, 200), host, ...(extra || {}) });
        if (r && r.catch) r.catch(() => {});
        return r;
      }
    } catch {}
    return undefined;
  };
  const reject = (name) => Promise.reject(new DOMException(
    'Blocked: this browser cannot show the required system dialog', name));

  // --- Credential prompts -------------------------------------------------
  // Public-key credentials are never rejected or capability-masked here:
  // 1Password handles passkeys in this browser. Explicit ceremonies get
  // an AbortController watchdog so the viewer can cancel one whose
  // prompt landed in invisible browser UI; conditional mediation is
  // left completely alone because it is supposed to stay pending until
  // the user picks an autofill suggestion. Only non-WebAuthn credential
  // types whose browser UI cannot be shown are rejected.
  let reassertCredentials = () => {};
  if (navigator.credentials) {
    const creds = navigator.credentials;
    const pendingWebAuthn = new Map();
    const cancelName = CFG.bindingName + '_cancel';
    const cancelWebAuthn = (id) => {
      const controller = pendingWebAuthn.get(String(id || ''));
      if (!controller) return false;
      controller.abort();
      return true;
    };
    try {
      Object.defineProperty(window, cancelName, { value: cancelWebAuthn });
    } catch {
      try { window[cancelName] = cancelWebAuthn; } catch {}
    }
    const newRequestId = () => {
      try {
        const bytes = new Uint8Array(8);
        crypto.getRandomValues(bytes);
        return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
      } catch {
        return Math.floor(Math.random() * 0xffffffffffff).toString(16).padStart(12, '0')
          + Math.floor(Math.random() * 0xffff).toString(16).padStart(4, '0');
      }
    };
    const watchWebAuthn = (operation, options, orig) => {
      if (!options || !options.publicKey || options.mediation === 'conditional'
        || options.__bhWatched || typeof AbortController === 'undefined') {
        return orig(options);
      }
      const controller = new AbortController();
      let signal = controller.signal;
      const siteSignal = options.signal;
      if (siteSignal) {
        if (siteSignal.aborted) controller.abort(siteSignal.reason);
        else if (typeof AbortSignal !== 'undefined' && AbortSignal.any) {
          signal = AbortSignal.any([siteSignal, controller.signal]);
        } else if (siteSignal.addEventListener) {
          siteSignal.addEventListener('abort', () => controller.abort(siteSignal.reason), { once: true });
        }
      }
      const id = newRequestId();
      const hints = Array.isArray(options.publicKey.hints)
        ? options.publicKey.hints.filter((h) => typeof h === 'string').slice(0, 4) : [];
      const next = { ...options, signal };
      try { Object.defineProperty(next, '__bhWatched', { value: 1 }); } catch {}
      pendingWebAuthn.set(id, controller);
      notify('webauthn-start', '', { id, operation, hints });
      let result;
      try {
        result = orig(next);
      } catch (e) {
        pendingWebAuthn.delete(id);
        notify('webauthn-end', '', { id, outcome: 'rejected' });
        throw e;
      }
      return Promise.resolve(result).then(
        (value) => {
          pendingWebAuthn.delete(id);
          notify('webauthn-end', '', { id, outcome: 'resolved' });
          return value;
        },
        (e) => {
          pendingWebAuthn.delete(id);
          notify('webauthn-end', '', {
            id, outcome: controller.signal.aborted ? 'aborted' : 'rejected',
          });
          throw e;
        });
    };
    const wrapGet = (origGet) => {
      const f = (options) => {
        const o = options || {};
        if (!o.publicKey) {
          if (o.identity) { notify('fedcm'); return reject('NotAllowedError'); }
          if (o.otp) { notify('webotp'); return reject('NotAllowedError'); }
          if (o.digital) { notify('digital-credential'); return reject('NotAllowedError'); }
          return origGet(options);
        }
        return watchWebAuthn('get', options, origGet);
      };
      f.__bh = 1;
      return f;
    };
    const wrapCreate = (origCreate) => {
      const f = (options) => {
        const o = options || {};
        if (!o.publicKey) {
          if (o.digital) {
            notify('digital-credential');
            return reject('NotAllowedError');
          }
          return origCreate(options);
        }
        return watchWebAuthn('create', options, origCreate);
      };
      f.__bh = 1;
      return f;
    };
    const installMethod = (name, wrap) => {
      try {
        if (creds[name].__bh) return true;
        creds[name] = wrap(creds[name].bind(creds));
        if (creds[name].__bh) return true;
      } catch {}
      // Some extension-injected methods sit behind a getter/setter that
      // ignores plain assignment (restored tabs); try defining the
      // wrapper as an own property instead.
      try {
        Object.defineProperty(creds, name, {
          value: wrap(creds[name].bind(creds)), configurable: true, writable: true,
        });
        return !!creds[name].__bh;
      } catch { return false; }
    };
    // Restored tabs: the extension may already have locked
    // credentials.get/create behind a non-configurable getter/setter
    // that ignores assignment (measured 2027-01-02), so the wrapper
    // cannot be installed on the object itself. Fall back to replacing
    // navigator.credentials with a Proxy whose get/create are the
    // wrappers, delegating to whatever method the original object has
    // at call time. (Code that captured the original object reference
    // before the guard ran still bypasses this until it re-reads
    // navigator.credentials or the page navigates.)
    let proxyInstalled = false;
    const installProxy = () => {
      if (proxyInstalled || typeof Proxy === 'undefined') return;
      const target = creds;
      const wrappedGet = wrapGet((options) => target.get(options));
      const wrappedCreate = wrapCreate((options) => target.create(options));
      const proxy = new Proxy(target, {
        get(t, prop) {
          if (prop === 'get') return wrappedGet;
          if (prop === 'create') return wrappedCreate;
          const value = Reflect.get(t, prop, t);
          return typeof value === 'function' ? value.bind(t) : value;
        },
      });
      try {
        Object.defineProperty(navigator, 'credentials', {
          value: proxy, configurable: true,
        });
        proxyInstalled = navigator.credentials === proxy;
      } catch {}
    };
    const installCredentials = () => {
      const getOk = installMethod('get', wrapGet);
      const createOk = installMethod('create', wrapCreate);
      if (!getOk || !createOk) installProxy();
    };
    installCredentials();
    // Extensions can replace credential methods after the init script;
    // re-assert the wrapper around whatever provider is underneath.
    // Public-key calls still pass through; the wrapper only watches.
    reassertCredentials = installCredentials;
  }

  // --- Print: native preview freezes the page and is invisible ----------
  // Reroute to a server-generated PDF offered as a viewer download.
  window.print = () => {
    try { window.dispatchEvent(new Event('beforeprint')); } catch {}
    const done = () => { try { window.dispatchEvent(new Event('afterprint')); } catch {} };
    const r = notify('print');
    if (r && r.then) r.then(done, done); else done();
  };

  // --- Pickers / sheets with invisible browser UI ------------------------
  const block = (obj, method, kind, errName) => {
    if (!obj || typeof obj[method] !== 'function') return;
    obj[method] = function () { notify(kind); return reject(errName || 'NotAllowedError'); };
  };
  block(navigator.mediaDevices, 'getDisplayMedia', 'display-media');
  block(window, 'showOpenFilePicker', 'file-picker', 'AbortError');
  block(window, 'showSaveFilePicker', 'file-picker', 'AbortError');
  block(window, 'showDirectoryPicker', 'file-picker', 'AbortError');
  block(navigator.bluetooth, 'requestDevice', 'bluetooth', 'NotFoundError');
  block(navigator.usb, 'requestDevice', 'usb', 'NotFoundError');
  block(navigator.serial, 'requestPort', 'serial', 'NotFoundError');
  block(navigator.hid, 'requestDevice', 'hid', 'NotFoundError');
  if (window.PaymentRequest && PaymentRequest.prototype) {
    PaymentRequest.prototype.show = function () { notify('payment-sheet'); return reject('AbortError'); };
  }
  if (window.documentPictureInPicture) {
    block(documentPictureInPicture, 'requestWindow', 'document-pip');
  }
  if (window.EyeDropper && EyeDropper.prototype) {
    EyeDropper.prototype.open = function () { notify('eyedropper'); return reject('AbortError'); };
  }
  if (window.IdleDetector) {
    IdleDetector.requestPermission = async () => 'denied';
  }
  // Notifications can never be delivered to the viewer; report denied
  // consistently instead of leaving requestPermission() pending.
  if (window.Notification) {
    try {
      Object.defineProperty(Notification, 'permission', { get: () => 'denied' });
    } catch {}
    Notification.requestPermission = async () => 'denied';
  }
  // Pointer lock would capture the (absolute-coordinate) viewer mouse.
  if (window.Element && Element.prototype.requestPointerLock) {
    Element.prototype.requestPointerLock = function () {
      notify('pointer-lock');
      return reject('NotAllowedError');
    };
  }

  // --- External-protocol navigations --------------------------------------
  // mailto:/tel:/app schemes show an "open external app" dialog the
  // viewer cannot see; block and tell the viewer what was attempted.
  const SAFE_SCHEMES = ['http', 'https', 'about', 'blob', 'data', 'javascript', 'file', 'chrome', 'chrome-extension', 'devtools', 'view-source'];
  const externalScheme = (url) => {
    const m = /^\\s*([a-z][a-z0-9+.-]*):/i.exec(String(url || ''));
    if (!m) return null;
    const scheme = m[1].toLowerCase();
    return SAFE_SCHEMES.includes(scheme) ? null : scheme;
  };
  document.addEventListener('click', (e) => {
    const a = e.target && e.target.closest && e.target.closest('a[href]');
    if (!a) return;
    const href = a.getAttribute('href') || '';
    if (!externalScheme(href)) return;
    e.preventDefault();
    e.stopPropagation();
    notify('external-protocol', href);
  }, true);
  const origOpen = window.open.bind(window);
  window.open = (url, ...rest) => {
    if (url && externalScheme(url)) { notify('external-protocol', url); return null; }
    return origOpen(url, ...rest);
  };
  // Extension injection can replace credential methods after load, so
  // re-assert the non-WebAuthn credential blocks for a full minute and
  // on visibility/focus changes. Each pass is a few property checks.
  let reasserts = 0;
  const reassertTimer = setInterval(() => {
    try { reassertCredentials(); } catch {}
    if (++reasserts >= 120) clearInterval(reassertTimer);
  }, 500);
  document.addEventListener('visibilitychange', () => { try { reassertCredentials(); } catch {} });
  window.addEventListener('focus', () => { try { reassertCredentials(); } catch {} });
})();`;
}

// Human-readable viewer notices for guard blocks, keyed by kind.
const BLOCK_MESSAGES = {
  'fedcm': () => 'FedCM（ブラウザ経由のサインイン）をブロックしました',
  'webotp': () => 'WebOTP（SMSコード自動入力）をブロックしました',
  'digital-credential': () => 'デジタルクレデンシャル提示をブロックしました',
  'display-media': () => '画面共有ピッカーは表示できないためブロックしました',
  'file-picker': () => 'ファイルピッカーは表示できません。通常のファイル選択（<input type=file>）を使ってください',
  'bluetooth': () => 'Bluetoothデバイス選択は表示できないためブロックしました',
  'usb': () => 'USBデバイス選択は表示できないためブロックしました',
  'serial': () => 'シリアルポート選択は表示できないためブロックしました',
  'hid': () => 'HIDデバイス選択は表示できないためブロックしました',
  'payment-sheet': () => 'ブラウザの支払いシートは表示できないためブロックしました。カード入力欄を使ってください',
  'document-pip': () => 'Document Picture-in-Picture をブロックしました',
  'eyedropper': () => 'スポイト（EyeDropper）をブロックしました',
  'pointer-lock': () => 'ポインタロックをブロックしました',
  'external-protocol': (host, detail) => `外部アプリ起動をブロックしました: ${detail}`,
};

module.exports = {
  DENY_PERMISSIONS,
  sanitizeFilename,
  guardScript,
  BLOCK_MESSAGES,
};
