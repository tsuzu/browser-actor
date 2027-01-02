// Viewer: renders CDP screencast frames to a canvas, forwards pointer/keyboard/IME input,
// and keeps the remote viewport sized to this client. Vanilla JS, no build step.
(() => {
  'use strict';
  const { modifiersOf, toCdp, isSpecial, normKey, MOD } = window.KeyMap;
  const params = new URLSearchParams(location.search);
  const TOKEN = params.get('token') || '';
  const CMD_AS_CTRL = params.get('cmdAsCtrl') === '1'; // optional: map Cmd(⌘) to Ctrl for Linux shortcuts
  const MAX_DPR = Number(params.get('dpr')) || 2;
  // Per-client feature detection (no UA branching for behaviour where a standard API exists):
  //  - APPLE: macOS / iOS / iPadOS clients get Mac editing semantics for ⌘/⌥ shortcuts (CDP `commands`).
  //  - TOUCH_UI: any coarse pointer (iPhone/iPad) -> show the on-screen special-key row with the keyboard.
  const APPLE = params.has('mac') ? params.get('mac') === '1'
    : /Mac|iPhone|iPad|iPod/.test((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent);
  const TOUCH_UI = matchMedia('(any-pointer: coarse)').matches || navigator.maxTouchPoints > 1;
  const $ = (id) => document.getElementById(id);
  // Scale: how large remote CSS pixels appear on this client. Remote CSS viewport = floor(client stage size / scale).
  // 'fit' = remote viewport width fixed at FIT_WIDTH (desktop layout), scale = stage width / FIT_WIDTH.
  const FIT_WIDTH = Number(params.get('fitWidth')) || 1280;
  const SCALE_KEY = 'agentViewer.scale';
  const SCALES = ['fit', '0.5', '0.75', '1', '1.25', '1.5', '2'];
  let scaleSetting = (() => { try { const v = localStorage.getItem(SCALE_KEY); return SCALES.includes(v) ? v : '1'; } catch { return '1'; } })();
  let scale = 1; // effective scale currently applied
  const app = $('app'), stage = $('stage'), canvas = $('screen'), ctx = canvas.getContext('2d');
  // If re-auth dropped the #t=<tab> fragment (rd should preserve it; belt and
  // braces), restore it before initialHashTab is parsed below.
  try {
    const savedHash = sessionStorage.getItem('agentViewer.reauthHash');
    if (savedHash && !location.hash) history.replaceState(history.state, '', location.pathname + location.search + savedHash);
    if (savedHash) sessionStorage.removeItem('agentViewer.reauthHash');
  } catch {}
  const ime = $('ime'), overlay = $('overlay'), keysRow = $('keys');

  // ------------------------------------------------------------------ connection
  let ws = null, retry = 0, meta = null, status = {};
  function connect() {
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    ws = new WebSocket(`${proto}//${location.host}/ws?token=${encodeURIComponent(TOKEN)}`);
    ws.binaryType = 'arraybuffer';
    ws.onopen = () => {
      retry = 0; $('conn').classList.add('ok'); lastSent = null; scheduleResize(0);
      try { sessionStorage.removeItem(REAUTH_KEY); } catch {}
      // Per-tab URL: on first load, ask for the tab named in #t=<id> (unknown id -> server keeps the current view).
      if (initialHashTab && !hashRequestSent) {
        hashRequestSent = 'pending';
        send({ type: 'switchTab', id: initialHashTab });
        setTimeout(() => { if (hashRequestSent === 'pending') { hashRequestSent = true; syncHash(); } }, 2000);
      }
    };
    ws.onclose = () => {
      $('conn').classList.remove('ok');
      overlay.textContent = 'disconnected — reconnecting…'; overlay.classList.remove('hidden');
      setTimeout(connect, Math.min(5000, 300 * 2 ** retry++));
      probeAuth();
    };
    ws.onmessage = (ev) => {
      if (typeof ev.data === 'string') {
        const m = JSON.parse(ev.data);
        if (m.type === 'clipboard') return onRemoteClipboard(m.text);
        if (m.type === 'tabs') return onTabs(m.tabs);
        if (m.type === 'dialog' || m.type === 'auth' || m.type === 'fileChooser') return enqueueModal(m);
        if (m.type === 'dialogResolved' || m.type === 'authResolved' || m.type === 'fileChooserResolved') return resolveModal(m.id);
        if (m.type === 'fileUploadReady') { const r = uploadReadyWaiters.get(m.id); if (r) r(); return; }
        if (m.type === 'download') return onDownloadNotice(m);
        if (m.type === 'webauthnPending') return onWebAuthnPending(m);
        if (m.type === 'webauthnResolved') return resolveWebAuthnToast(m.id);
        if (m.type === 'notice') return showToast(m.message);
        return onStatus(m);
      }
      onFrame(ev.data);
    };
  }
  function send(obj) { if (ws && ws.readyState === 1) ws.send(JSON.stringify(obj)); }
  // Session-expiry self-recovery (see reauth.js): a 302 on the /ws handshake is
  // invisible to WebSocket JS, so probe a gateway-static path (auth-checked by
  // oauth2-proxy, never resumes the actor). Unauthenticated -> top-level
  // re-auth preserving #t=<tab>; network/5xx -> plain backoff reconnect.
  const REAUTH_KEY = 'agentViewer.reauthAt';
  const REAUTH_HASH_KEY = 'agentViewer.reauthHash';
  let probing = false;
  async function probeAuth() {
    if (probing || !window.Reauth) return;
    probing = true;
    try {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 5000);
      let res;
      try {
        res = await fetch('/static/keymap.js', { redirect: 'manual', cache: 'no-store', signal: ctl.signal });
      } finally { clearTimeout(timer); }
      if (window.Reauth.classifyProbe(res) !== 'unauthenticated') return;
      let last = 0;
      try { last = Number(sessionStorage.getItem(REAUTH_KEY)) || 0; } catch {}
      if (!window.Reauth.shouldRedirect(Date.now(), last)) {
        overlay.textContent = 'session expired — sign-in pending…'; overlay.classList.remove('hidden');
        return; // guard: no redirect loop; probing continues, recovers if signed in elsewhere
      }
      try {
        sessionStorage.setItem(REAUTH_KEY, String(Date.now()));
        if (location.hash) sessionStorage.setItem(REAUTH_HASH_KEY, location.hash);
      } catch {}
      overlay.textContent = 'session expired — redirecting to sign in…'; overlay.classList.remove('hidden');
      location.assign(window.Reauth.startUrl(location));
    } catch {
      // network error / abort: not evidence of logout; backoff reconnect stands
    } finally { probing = false; }
  }


  // ------------------------------------------------------------------ frames
  // Binary frame: [u32 headerLen][header JSON {sessionId, metadata}][jpeg bytes]
  async function onFrame(buf) {
    const dv = new DataView(buf);
    const hlen = dv.getUint32(0);
    const header = JSON.parse(new TextDecoder().decode(new Uint8Array(buf, 4, hlen)));
    const blob = new Blob([new Uint8Array(buf, 4 + hlen)], { type: 'image/jpeg' });
    try {
      const bmp = await createImageBitmap(blob);
      if (canvas.width !== bmp.width || canvas.height !== bmp.height) { canvas.width = bmp.width; canvas.height = bmp.height; }
      ctx.drawImage(bmp, 0, 0);
      bmp.close && bmp.close();
      meta = header.metadata;
      layoutCanvas();
      overlay.classList.add('hidden');
    } finally {
      send({ type: 'ack', sessionId: header.sessionId }); // ack EVERY frame or the screencast stalls
    }
  }

  // Remote copy/cut -> local clipboard. Works in Chrome (focused document); Safari usually rejects writeText
  // outside a user gesture, in which case the text is simply not copied (see README limitations).
  let copyHintShown = false;
  function onRemoteClipboard(text) {
    if (!text) return;
    const fail = () => {
      if (copyHintShown) return;
      copyHintShown = true;
      showHint(!window.isSecureContext
        ? 'Copied in the remote page, but your clipboard can’t be written: this viewer is on plain HTTP (not a secure context). Use HTTPS or localhost for copy-back.'
        : 'Copied in the remote page, but this browser blocked writing to your clipboard.');
    };
    if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).catch(fail);
    else fail();
  }

  // ------------------------------------------------------------------ non-blocking hint
  let hintTimer = null;
  function showHint(msg, ms = 7000) {
    const h = $('hint');
    h.textContent = msg;
    h.hidden = false;
    clearTimeout(hintTimer);
    hintTimer = setTimeout(() => { h.hidden = true; }, ms);
  }
  function hideHint() { clearTimeout(hintTimer); $('hint').hidden = true; }

  // ------------------------------------------------------------------ tabs (+ per-tab URL fragment #t=<id>)
  const tabsEl = $('tabs');
  let tabs = [], activeTab = null;
  function parseHashTab() { const m = /(?:^#|&)t=([^&]+)/.exec(location.hash); return m ? decodeURIComponent(m[1]) : null; }
  const initialHashTab = parseHashTab();
  let hashRequestSent = false;
  function syncHash() {
    // Keep the viewer's own URL pointing at the visible tab (no reload, no history entry, no hashchange event).
    if (activeTab && parseHashTab() !== activeTab) {
      history.replaceState(history.state, '', location.pathname + location.search + '#t=' + encodeURIComponent(activeTab));
    }
  }
  function shortUrl(u) {
    try { const x = new URL(u); return /^https?:$/.test(x.protocol) ? x.host + (x.pathname === '/' ? '' : x.pathname) : u; } catch { return u || ''; }
  }
  function onTabs(list) {
    tabs = Array.isArray(list) ? list : [];
    const a = tabs.find((t) => t.active);
    const changed = !!a && a.id !== activeTab;
    activeTab = a ? a.id : null;
    renderTabs(changed);
    // While the initial #t= request is in flight, don't overwrite the fragment with the old view. The request is
    // settled once the requested tab is active, or the list shows the id doesn't exist (-> current behaviour).
    if (hashRequestSent === 'pending') {
      if (activeTab === initialHashTab || (tabs.length && !tabs.some((t) => t.id === initialHashTab))) hashRequestSent = true;
      else return;
    }
    syncHash();
  }
  function renderTabs(scrollToActive) {
    const keep = tabsEl.scrollLeft;
    tabsEl.textContent = '';
    for (const t of tabs) {
      const chip = document.createElement('div');
      chip.className = 'tab' + (t.active ? ' active' : '');
      chip.setAttribute('role', 'tab');
      chip.setAttribute('aria-selected', String(!!t.active));
      chip.dataset.id = t.id;
      chip.title = `${t.title || '(untitled)'}\n${t.url}`;
      const text = document.createElement('span'); text.className = 't-text';
      const ti = document.createElement('span'); ti.className = 't-title'; ti.textContent = t.title || shortUrl(t.url) || 'New tab';
      const ur = document.createElement('span'); ur.className = 't-url'; ur.textContent = shortUrl(t.url);
      text.append(ti, ur);
      const x = document.createElement('button'); x.className = 't-close'; x.type = 'button'; x.textContent = '×';
      x.setAttribute('aria-label', 'Close tab ' + (t.title || t.url));
      chip.append(text, x);
      tabsEl.append(chip);
    }
    tabsEl.scrollLeft = keep;
    if (scrollToActive) {
      // manual scroll math (scrollIntoView could also scroll overflow:hidden ancestors)
      const c = tabsEl.querySelector('.tab.active');
      if (c) {
        const l = c.offsetLeft - tabsEl.offsetLeft, r = l + c.offsetWidth;
        if (l < tabsEl.scrollLeft) tabsEl.scrollLeft = l - 4;
        else if (r > tabsEl.scrollLeft + tabsEl.clientWidth) tabsEl.scrollLeft = r - tabsEl.clientWidth + 4;
      }
    }
  }
  function tabAction(target) {
    const chip = target.closest && target.closest('.tab');
    if (!chip) return;
    const id = chip.dataset.id;
    if (target.closest('.t-close')) send({ type: 'closeTab', id });
    else if (id !== activeTab) send({ type: 'switchTab', id });
  }
  {
    // Touch: act on touchend unless the finger scrolled the strip; preventDefault keeps focus in the IME field.
    let sx = 0, moved = false;
    tabsEl.addEventListener('touchstart', (e) => { moved = false; sx = e.touches[0].clientX; }, { passive: true });
    tabsEl.addEventListener('touchmove', (e) => { if (Math.abs(e.touches[0].clientX - sx) > 8) moved = true; }, { passive: true });
    tabsEl.addEventListener('touchend', (e) => { if (!moved) { e.preventDefault(); tabAction(e.target); } }, { passive: false });
    tabsEl.addEventListener('mousedown', (e) => e.preventDefault());
    tabsEl.addEventListener('click', (e) => tabAction(e.target)); // mouse (touch click is suppressed above)
  }
  window.addEventListener('hashchange', () => {
    const id = parseHashTab();
    if (id && id !== activeTab && tabs.some((t) => t.id === id)) send({ type: 'switchTab', id });
    else syncHash(); // unknown / removed id -> keep the URL truthful
  });

  function onStatus(s) {
    if (s.type !== 'status') return;
    status = s;
    $('url').textContent = s.url || '—';
    if (s.viewport) $('size').textContent = `${s.viewport.width}×${s.viewport.height}` + (scale !== 1 ? ` @${Math.round(scale * 100)}%` : '');
    if (s.nav) { $('back').disabled = !s.nav.canBack; $('fwd').disabled = !s.nav.canForward; }
    const m = $('mode');
    m.className = 'badge ' + (s.humanActive ? 'human' : s.agents ? 'agent' : '');
    m.textContent = (s.humanActive ? 'human' : s.agents ? 'agent' : 'idle') + (s.agents ? ` ·A${s.agents}` : '');
  }

  // ------------------------------------------------------------------ resize (real remote resize)
  let resizeTimer = null, lastSent = null;
  function layoutToVisualViewport() {
    // iOS: the soft keyboard shrinks visualViewport but not the layout viewport; size the app to what is visible.
    const vv = window.visualViewport;
    // Only trust visualViewport when not pinch-zoomed (scale 1). On iOS the soft keyboard shrinks vv.height at scale 1;
    // on desktop Chrome a trackpad pinch-zoom changes vv.scale and must NOT shrink the stage.
    if (vv && Math.abs(vv.scale - 1) < 0.01) {
      app.style.height = Math.round(vv.height) + 'px';
      app.style.transform = `translateY(${Math.round(vv.offsetTop)}px)`;
    } else {
      app.style.height = ''; app.style.transform = '';
    }
  }
  function scheduleResize(delay = 200) {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(sendResize, delay);
  }
  // Draw the frame at (remote CSS viewport x scale) client CSS px, anchored top-left. Pointer mapping (toRemote)
  // divides by the canvas' actual on-screen rect, so it is exact at any scale and during transitions.
  function layoutCanvas() {
    const vw = meta ? meta.deviceWidth : (status.viewport ? status.viewport.width : 0);
    const vh = meta ? meta.deviceHeight : (status.viewport ? status.viewport.height : 0);
    if (!vw || !vh) return;
    const w = vw * scale + 'px', h = vh * scale + 'px';
    if (canvas.style.width !== w) canvas.style.width = w;
    if (canvas.style.height !== h) canvas.style.height = h;
    canvas.dataset.scale = String(scale); // exact effective scale (exposed for tests / debugging)
  }
  function sendResize() {
    layoutToVisualViewport();
    const r = stage.getBoundingClientRect();
    const w = Math.floor(r.width), h = Math.floor(r.height);
    if (w < 50 || h < 50) return;
    scale = scaleSetting === 'fit' ? w / FIT_WIDTH : Number(scaleSetting);
    // effective CSS viewport = client size / scale (clamped to what the server accepts)
    const rw = Math.max(200, Math.min(4096, Math.floor(w / scale)));
    const rh = Math.max(150, Math.min(4096, Math.floor(h / scale)));
    const dpr = Math.min(window.devicePixelRatio || 1, MAX_DPR);
    layoutCanvas();
    const key = `${rw}x${rh}@${dpr}`;
    if (key === lastSent) return;
    lastSent = key;
    send({ type: 'resize', width: rw, height: rh, dpr, scale });
  }
  function setScale(v) {
    if (!SCALES.includes(v)) return;
    scaleSetting = v;
    try { localStorage.setItem(SCALE_KEY, v); } catch {}
    $('scale').value = v;
    scheduleResize(0);
  }
  new ResizeObserver(() => scheduleResize()).observe(stage);
  window.addEventListener('resize', () => { layoutToVisualViewport(); scheduleResize(); });
  if (window.visualViewport) {
    visualViewport.addEventListener('resize', () => { layoutToVisualViewport(); scheduleResize(); });
    visualViewport.addEventListener('scroll', layoutToVisualViewport);
  }
  const onRotate = () => { scheduleResize(); setTimeout(() => scheduleResize(0), 500); }; // iOS reports final size late
  window.addEventListener('orientationchange', onRotate);
  if (screen.orientation) screen.orientation.addEventListener('change', onRotate);
  // DPR changes without a size change (window moved to another display, Chrome ⌘+/⌘- zoom also changes CSS size)
  (function watchDpr() {
    const mq = matchMedia(`(resolution: ${window.devicePixelRatio}dppx)`);
    const h = () => { mq.removeEventListener('change', h); scheduleResize(); watchDpr(); };
    mq.addEventListener('change', h);
  })();
  document.addEventListener('fullscreenchange', onFullscreenChange);
  document.addEventListener('webkitfullscreenchange', onFullscreenChange);

  // ------------------------------------------------------------------ pointer input
  function toRemote(e) {
    const r = canvas.getBoundingClientRect();
    const vw = meta ? meta.deviceWidth : (status.viewport ? status.viewport.width : r.width);
    const vh = meta ? meta.deviceHeight : (status.viewport ? status.viewport.height : r.height);
    return {
      x: Math.max(0, Math.min(vw - 1, (e.clientX - r.left) * vw / r.width)),
      y: Math.max(0, Math.min(vh - 1, (e.clientY - r.top) * vh / r.height)),
    };
  }
  const BTN = ['left', 'middle', 'right', 'back', 'forward'];
  let clickCount = 0, lastClick = { t: 0, x: 0, y: 0 };
  function nextClickCount(p) {
    const now = performance.now();
    clickCount = (now - lastClick.t < 450 && Math.hypot(p.x - lastClick.x, p.y - lastClick.y) < 10) ? clickCount + 1 : 1;
    lastClick = { t: now, x: p.x, y: p.y };
    return clickCount;
  }
  function mouse(type, p, extra) {
    send({ type: 'mouse', event: { type, x: p.x, y: p.y, modifiers: currentMods(), ...extra } });
  }

  // Touch gestures: tap = click; drag = scroll (wheel); long-press (400ms) then drag = mouse drag (selection, sliders).
  let touch = null; // { id, start, last, mode: 'pending'|'scroll'|'drag', timer }
  let hoverPending = null;

  canvas.addEventListener('pointerdown', (e) => {
    e.preventDefault();
    placeIme(e.clientX, e.clientY);
    if (e.pointerType === 'mouse') ime.focus({ preventScroll: true }); // desktop/trackpad: keep keyboard capture focused
    const p = toRemote(e);
    if (e.pointerType === 'touch') {
      if (touch) return; // ignore extra fingers
      touch = { id: e.pointerId, start: { x: e.clientX, y: e.clientY }, last: { x: e.clientX, y: e.clientY }, p, mode: 'pending' };
      touch.timer = setTimeout(() => {
        if (touch && touch.mode === 'pending') { touch.mode = 'drag'; mouse('mouseMoved', p); mouse('mousePressed', p, { button: 'left', buttons: 1, clickCount: 1 }); }
      }, 400);
      return;
    }
    canvas.setPointerCapture(e.pointerId);
    const button = BTN[e.button] || 'left';
    mouse('mousePressed', p, { button, buttons: e.buttons, clickCount: nextClickCount(p) });
  });

  canvas.addEventListener('pointermove', (e) => {
    const p = toRemote(e);
    if (e.pointerType === 'touch') {
      if (!touch || touch.id !== e.pointerId) return;
      const dx = e.clientX - touch.last.x, dy = e.clientY - touch.last.y;
      if (touch.mode === 'pending' && Math.hypot(e.clientX - touch.start.x, e.clientY - touch.start.y) > 8) {
        touch.mode = 'scroll'; clearTimeout(touch.timer);
      }
      if (touch.mode === 'scroll') {
        const r = canvas.getBoundingClientRect(), s = (meta ? meta.deviceWidth : r.width) / r.width;
        mouse('mouseWheel', touch.p, { deltaX: -dx * s, deltaY: -dy * s });
      } else if (touch.mode === 'drag') {
        mouse('mouseMoved', p, { button: 'left', buttons: 1 });
      }
      touch.last = { x: e.clientX, y: e.clientY };
      return;
    }
    // mouse / pen: coalesce hover moves per animation frame
    const extra = { buttons: e.buttons, button: e.buttons & 1 ? 'left' : e.buttons & 2 ? 'right' : e.buttons & 4 ? 'middle' : 'none' };
    if (!hoverPending) requestAnimationFrame(() => { const h = hoverPending; hoverPending = null; h && mouse('mouseMoved', h.p, h.extra); });
    hoverPending = { p, extra };
  });

  function endPointer(e, cancelled) {
    const p = toRemote(e);
    if (e.pointerType === 'touch') {
      if (!touch || touch.id !== e.pointerId) return;
      clearTimeout(touch.timer);
      if (touch.mode === 'pending' && !cancelled) {
        const cc = nextClickCount(touch.p);
        mouse('mouseMoved', touch.p);
        mouse('mousePressed', touch.p, { button: 'left', buttons: 1, clickCount: cc });
        mouse('mouseReleased', touch.p, { button: 'left', buttons: 0, clickCount: cc });
      } else if (touch.mode === 'drag') {
        mouse('mouseReleased', p, { button: 'left', buttons: 0, clickCount: 1 });
      }
      touch = null;
    } else {
      mouse('mouseReleased', p, { button: BTN[e.button] || 'left', buttons: e.buttons, clickCount: clickCount || 1 });
    }
  }
  canvas.addEventListener('pointerup', (e) => endPointer(e, false));
  canvas.addEventListener('pointercancel', (e) => endPointer(e, true));
  canvas.addEventListener('contextmenu', (e) => e.preventDefault());
  // Prevent compatibility mouse events / focus changes so taps on the canvas never blur the IME field.
  canvas.addEventListener('touchend', (e) => e.preventDefault(), { passive: false });
  canvas.addEventListener('touchstart', (e) => { if (e.touches.length > 1) e.preventDefault(); }, { passive: false });
  canvas.addEventListener('mousedown', (e) => e.preventDefault());
  canvas.addEventListener('wheel', (e) => {
    e.preventDefault();
    const k = e.deltaMode === 1 ? 40 : e.deltaMode === 2 ? stage.clientHeight : 1;
    mouse('mouseWheel', toRemote(e), { deltaX: e.deltaX * k, deltaY: e.deltaY * k });
  }, { passive: false });
  document.addEventListener('wheel', (e) => { if (e.ctrlKey) e.preventDefault(); }, { passive: false }); // Chrome pinch-zoom
  // Block Safari pinch-zoom of the viewer itself
  document.addEventListener('gesturestart', (e) => e.preventDefault());

  // Fullscreen: standard API with the webkit-prefixed fallback (older iPadOS Safari). iPhone Safari has no element
  // fullscreen -> the button is hidden and "Add to Home Screen" (standalone) is the fullscreen path.
  const fsEl = document.documentElement;
  const FS_SUPPORTED = !!(fsEl.requestFullscreen || fsEl.webkitRequestFullscreen) && (document.fullscreenEnabled !== false || document.webkitFullscreenEnabled);
  const isFullscreen = () => !!(document.fullscreenElement || document.webkitFullscreenElement);
  const STANDALONE = navigator.standalone === true || matchMedia('(display-mode: standalone)').matches || matchMedia('(display-mode: fullscreen)').matches;
  function enterFullscreen() {
    const req = fsEl.requestFullscreen || fsEl.webkitRequestFullscreen;
    if (!req || isFullscreen()) return;
    try { const r = req.call(fsEl, { navigationUI: 'hide' }); r && r.catch && r.catch(() => {}); } catch {}
  }
  function exitFullscreen() {
    const ex = document.exitFullscreen || document.webkitExitFullscreen;
    if (ex && isFullscreen()) { try { const r = ex.call(document); r && r.catch && r.catch(() => {}); } catch {} }
  }
  function onFullscreenChange() {
    $('fs').classList.toggle('on', isFullscreen());
    // Chrome: Keyboard Lock (fullscreen only) so Esc, ⌘/Ctrl+W-style keys reach the remote page instead of the
    // client browser. Holding Esc still exits fullscreen. Not available in Safari -> silently skipped.
    if (isFullscreen() && navigator.keyboard && navigator.keyboard.lock) navigator.keyboard.lock().catch(() => {});
    else if (navigator.keyboard && navigator.keyboard.unlock) navigator.keyboard.unlock();
    scheduleResize(0);
  }
  // Fullscreen is entered ONLY via the explicit ⛶ button (requirement 13): canvas taps/clicks never request it.
  // The former `?fs=0` parameter (which disabled auto-fullscreen) is now a harmless no-op.

  // ------------------------------------------------------------------ keyboard
  const latched = new Set(); // on-screen sticky modifiers (Ctrl/Alt/⌘/⇧ from the key row)
  function latchedMask() { let m = 0; for (const k of latched) m |= MOD[k]; return m; }
  function clearLatch() { latched.clear(); for (const b of keysRow.querySelectorAll('.mod')) b.classList.remove('latched'); }
  let heldMods = 0; // modifiers held on a hardware keyboard (for mouse events)
  function currentMods() { return heldMods | latchedMask(); }
  function mapMods(m) {
    if (CMD_AS_CTRL && (m & MOD.Meta)) { m &= ~MOD.Meta; m |= MOD.Control; }
    return m;
  }

  const forwarded = new Map(); // code/key -> keyDown params we sent (to send the matching keyUp)
  let composing = false, lastCompositionEnd = -1e9;

  function sendKeyDown(key, code, keyCode, mods, repeat, location) {
    const ev = toCdp('down', key, code, keyCode, mapMods(mods), location, APPLE && !CMD_AS_CTRL);
    if (!ev) return null;
    if (repeat) ev.autoRepeat = true;
    send({ type: 'key', event: ev });
    return ev;
  }
  function sendKeyUp(down) {
    send({ type: 'key', event: { ...down, type: 'keyUp', text: undefined, unmodifiedText: undefined, autoRepeat: undefined } });
  }
  function tapKey(key, extraMods) {
    const ev = sendKeyDown(key, '', 0, extraMods | latchedMask(), false);
    if (ev) sendKeyUp(ev);
    clearLatch();
  }
  function sendText(text) { if (text) send({ type: 'text', text }); }

  // Decision table for a hardware/soft keydown (see README "IME commit rules"):
  //  1. composing / keyCode 229 / Enter right after compositionend  -> ignore (Safari IME owns it)
  //  2. Cmd/Ctrl+V                                                  -> let the local paste happen (-> insertText)
  //  3. special key (table) or any key with Ctrl/Alt/Meta           -> preventDefault, Input.dispatchKeyEvent
  //  4. printable key, IME field focused                             -> let it into the field (-> input -> insertText)
  //  5. printable key, IME field NOT focused                         -> preventDefault, insertText(e.key)
  window.addEventListener('keydown', (e) => {
    if (e.target !== ime && e.target !== document.body && e.target !== document.documentElement) return;
    if ((e.ctrlKey || e.metaKey) && !e.altKey && /^[ps]$/i.test(e.key)) {
      e.preventDefault();
      send({ type: e.key.toLowerCase() === 'p' ? 'print' : 'savePage' });
      return;
    }
    if (e.isComposing || composing || e.keyCode === 229) return;
    const key = normKey(e.key);
    if (key === 'Enter' && performance.now() - lastCompositionEnd < 80) return;
    const mods = modifiersOf(e) | latchedMask();
    heldMods = modifiersOf(e);
    if ((e.metaKey || e.ctrlKey) && !e.altKey && key.toLowerCase() === 'v') {
      if (e.target !== ime) ime.focus({ preventScroll: true });
      return; // native paste into the IME field -> flushed as insertText
    }
    const combo = (mods & (MOD.Control | MOD.Alt | MOD.Meta)) !== 0;
    if (isSpecial(key) || (combo && key.length === 1)) {
      e.preventDefault();
      const ev = sendKeyDown(key, e.code, e.keyCode, mods, e.repeat, e.location);
      if (ev) forwarded.set(e.code || key, ev);
      const sp = window.KeyMap.SPECIAL[key];
      if (latched.size && !(sp && sp.modifierOnly)) clearLatch();
      return;
    }
    if (key.length === 1 && e.target !== ime) {
      e.preventDefault();
      sendText(key);
    }
  }, true);

  window.addEventListener('keyup', (e) => {
    heldMods = modifiersOf(e);
    const key = normKey(e.key);
    const id = e.code || key;
    // macOS (Chrome and Safari): while ⌘ is held, keyup is NOT fired for the other keys. When ⌘ is released,
    // first release every key we forwarded while ⌘ was down (so the remote never sees a stuck key), then ⌘ itself.
    if (key === 'Meta') {
      for (const [k, d] of forwarded) if (k !== id && (d.modifiers & (MOD.Meta | (CMD_AS_CTRL ? MOD.Control : 0)))) { forwarded.delete(k); sendKeyUp(d); }
    }
    const down = forwarded.get(id);
    if (down) { e.preventDefault(); forwarded.delete(id); sendKeyUp(down); }
  }, true);

  function releaseAll() { for (const down of forwarded.values()) sendKeyUp(down); forwarded.clear(); heldMods = 0; }
  window.addEventListener('blur', releaseAll);
  document.addEventListener('visibilitychange', () => { if (document.hidden) releaseAll(); });

  // ------------------------------------------------------------------ IME capture field (client-side IME commit model)
  // The field only ever holds not-yet-sent text. flush() sends its whole value via insertText and clears it,
  // so whichever event fires first (compositionend or input) sends the text and later ones see an empty field:
  // text can never be sent twice.
  function flush() {
    if (composing) return;
    const v = ime.value;
    if (!v) return;
    ime.value = '';
    sendText(v);
  }
  // Place the capture field where the user last pointed (≈ the remote caret) so the OS IME candidate window
  // (macOS Chrome/Safari, iPad hardware-keyboard IME) appears next to the text being edited.
  function placeIme(x, y) {
    const r = app.getBoundingClientRect();
    ime.style.left = Math.max(0, Math.min(x - r.left, r.width - 200)) + 'px';
    ime.style.top = Math.max(0, Math.min(y - r.top + 14, r.height - 40)) + 'px';
    ime.style.bottom = 'auto';
  }
  ime.addEventListener('compositionstart', () => { composing = true; ime.classList.add('composing'); });
  ime.addEventListener('compositionend', () => {
    composing = false;
    ime.classList.remove('composing');
    lastCompositionEnd = performance.now();
    setTimeout(flush, 0); // let Safari finish writing the committed text into the field first
  });
  ime.addEventListener('beforeinput', (e) => {
    if (e.isComposing || composing) return;
    // Sticky modifier from the on-screen key row + a typed character -> key combo (e.g. Ctrl latched + "a")
    if (latched.size && e.inputType === 'insertText' && e.data && e.data.length === 1) {
      e.preventDefault();
      tapKey(e.data, 0);
      return;
    }
    // Fallbacks for soft keyboards that don't emit keydown for these
    if (e.inputType === 'deleteContentBackward' && !ime.value) { e.preventDefault(); tapKey('Backspace', 0); }
    else if (e.inputType === 'insertLineBreak' || e.inputType === 'insertParagraph') { e.preventDefault(); flush(); tapKey('Enter', 0); }
  });
  ime.addEventListener('input', (e) => {
    if (e.isComposing || composing) return;
    if (ime.classList.contains('pastetarget') && ime.value) { endPasteTarget(); hideHint(); }
    flush(); // plain typing, paste (insertFromPaste), predictive-text insertions
  });
  ime.addEventListener('focus', () => { $('kbd').classList.add('on'); if (TOUCH_UI) { keysRow.hidden = false; scheduleResize(); } });
  ime.addEventListener('blur', () => {
    composing = false; ime.classList.remove('composing'); endPasteTarget(); flush();
    $('kbd').classList.remove('on'); clearLatch();
    if (!keysRow.hidden) { keysRow.hidden = true; scheduleResize(); }
  });

  // ------------------------------------------------------------------ hardening UI (modals + toasts)
  // JS dialogs, Basic-auth prompts and file choosers arrive from the
  // server (they would be invisible browser UI in the remote Chrome) and
  // are answered here; blocked-API notices and downloads arrive as
  // toasts. All server-supplied text is inserted via textContent.
  const modalEl = $('modal'), modalBox = $('modalbox'), toastsEl = $('toasts');
  const modalQueue = [];
  let modalCurrent = null;
  const uploadReadyWaiters = new Map();

  function formatBytes(n) {
    if (n == null) return '';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }
  function showToast(text, link, ms = 12000) {
    const t = document.createElement('div');
    t.className = 'toast';
    const x = document.createElement('button');
    x.textContent = '×'; x.setAttribute('aria-label', '閉じる');
    x.addEventListener('click', () => t.remove());
    t.append(x, document.createTextNode(text));
    if (link) {
      t.append(document.createElement('br'));
      const a = document.createElement('a');
      a.href = link.href; a.textContent = link.label;
      if (link.download) a.download = link.download;
      t.append(a);
    }
    toastsEl.append(t);
    trimToasts();
    setTimeout(() => t.remove(), ms);
  }
  function trimToasts() {
    // Persistent toasts (pending WebAuthn) are never trimmed away.
    let transient = [...toastsEl.children].filter((t) => !t.classList.contains('persistent'));
    while (transient.length > 5) {
      transient[0].remove();
      transient = [...toastsEl.children].filter((t) => !t.classList.contains('persistent'));
    }
  }
  // Pending explicit WebAuthn ceremony: non-blocking banner (a modal
  // would cover a visible 1Password prompt) with a cancel button that
  // aborts the ceremony server-side. Removed on webauthnResolved.
  const webauthnToasts = new Map();
  function onWebAuthnPending(m) {
    if (webauthnToasts.has(m.id)) return;
    const t = document.createElement('div');
    t.className = 'toast persistent webauthn';
    const title = document.createElement('div');
    title.textContent = `パスキー${m.operation === 'create' ? '登録' : '認証'}待機中${m.host ? `（${m.host}）` : ''}`;
    const note = document.createElement('div');
    note.className = 'toast-note';
    note.textContent = (m.hints || []).includes('hybrid')
      ? 'スマホ側の確認待ちかもしれません。表示が見えなければキャンセルできます。'
      : '1Passwordの表示が見えなければキャンセルできます。';
    const cancel = document.createElement('button');
    cancel.type = 'button';
    cancel.className = 'toast-action';
    cancel.textContent = 'キャンセル';
    cancel.addEventListener('click', () => {
      cancel.disabled = true;
      send({ type: 'webauthnCancel', id: m.id });
    });
    t.append(title, note, cancel);
    toastsEl.append(t);
    webauthnToasts.set(m.id, t);
  }
  function resolveWebAuthnToast(id) {
    const t = webauthnToasts.get(id);
    if (t) { t.remove(); webauthnToasts.delete(id); }
  }
  function onDownloadNotice(m) {
    const q = TOKEN ? `?token=${encodeURIComponent(TOKEN)}` : '';
    showToast(`ダウンロード完了: ${m.filename} (${formatBytes(m.size)})`,
      { href: `/download/${m.id}${q}`, label: 'この端末に保存', download: m.filename }, 60000);
  }

  function enqueueModal(item) {
    if ((modalCurrent && modalCurrent.id === item.id) || modalQueue.some((m) => m.id === item.id)) return;
    modalQueue.push(item);
    showNextModal();
  }
  function resolveModal(id) {
    const i = modalQueue.findIndex((m) => m.id === id);
    if (i >= 0) modalQueue.splice(i, 1);
    if (modalCurrent && modalCurrent.id === id) closeModal();
  }
  function closeModal() {
    modalCurrent = null;
    modalEl.hidden = true;
    modalBox.textContent = '';
    if (!TOUCH_UI) ime.focus({ preventScroll: true });
    showNextModal();
  }
  function showNextModal() {
    if (modalCurrent || !modalQueue.length) return;
    modalCurrent = modalQueue.shift();
    renderModal(modalCurrent);
  }
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function renderModal(item) {
    modalBox.textContent = '';
    const btns = el('div', 'm-btns');
    const addBtn = (label, primary, fn) => {
      const b = el('button', primary ? 'primary' : '', label);
      b.type = 'button';
      b.addEventListener('click', fn);
      btns.append(b);
      return b;
    };
    let focusEl = null;
    let submit = null;
    let cancel = null;

    if (item.type === 'dialog') {
      const titles = { alert: 'アラート', confirm: '確認', prompt: '入力', beforeunload: 'ページを離れますか？' };
      modalBox.append(el('h3', '', titles[item.kind] || 'ダイアログ'));
      if (item.host) modalBox.append(el('div', 'm-host', item.host));
      modalBox.append(el('div', 'm-msg', item.message || ''));
      let input = null;
      if (item.kind === 'prompt') {
        input = el('input'); input.type = 'text'; input.value = item.defaultValue || '';
        modalBox.append(input); focusEl = input;
      }
      cancel = () => { send({ type: 'dialogResponse', id: item.id, accept: false }); resolveModal(item.id); };
      submit = () => {
        send({ type: 'dialogResponse', id: item.id, accept: true, promptText: input ? input.value : undefined });
        resolveModal(item.id);
      };
      if (item.kind !== 'alert') addBtn(item.kind === 'beforeunload' ? 'キャンセル' : 'キャンセル', false, cancel);
      addBtn(item.kind === 'beforeunload' ? '離れる' : 'OK', true, submit);
    } else if (item.type === 'auth') {
      modalBox.append(el('h3', '', '認証が必要です'));
      modalBox.append(el('div', 'm-host',
        `${item.host || item.origin}${item.realm ? ' — ' + item.realm : ''}${item.attempt > 1 ? `（${item.attempt}回目）` : ''}`));
      const user = el('input'); user.type = 'text'; user.placeholder = 'ユーザー名';
      user.autocomplete = 'username'; user.autocapitalize = 'off';
      const pass = el('input'); pass.type = 'password'; pass.placeholder = 'パスワード';
      pass.autocomplete = 'current-password';
      modalBox.append(user, pass);
      focusEl = user;
      cancel = () => { send({ type: 'authResponse', id: item.id, cancel: true }); resolveModal(item.id); };
      submit = () => {
        send({ type: 'authResponse', id: item.id, username: user.value, password: pass.value });
        pass.value = '';
        resolveModal(item.id);
      };
      addBtn('キャンセル', false, cancel);
      addBtn('ログイン', true, submit);
    } else if (item.type === 'fileChooser') {
      modalBox.append(el('h3', '', 'ファイル選択'));
      if (item.host) modalBox.append(el('div', 'm-host', item.host));
      modalBox.append(el('div', 'm-msg', 'この端末のファイルをリモートブラウザへアップロードします（上限50MB）。'));
      const input = el('input'); input.type = 'file';
      if (item.multiple) input.multiple = true;
      const note = el('div', 'm-note', '');
      modalBox.append(input, note);
      focusEl = input;
      cancel = () => { send({ type: 'fileChooserCancel', id: item.id }); resolveModal(item.id); };
      const upBtn = addBtn('アップロード', true, async () => {
        const files = [...input.files];
        if (!files.length) return;
        upBtn.disabled = true;
        try {
          await uploadFiles(item.id, files, (done, total) => {
            note.textContent = `アップロード中… ${formatBytes(done)} / ${formatBytes(total)}`;
          });
          resolveModal(item.id);
        } catch (e) {
          note.textContent = 'アップロードに失敗しました: ' + e.message;
          upBtn.disabled = false;
        }
      });
      upBtn.disabled = true;
      input.addEventListener('change', () => { upBtn.disabled = !input.files.length; });
      // Cancel goes first visually: rebuild button order.
      btns.textContent = '';
      addBtn('キャンセル', false, cancel);
      btns.append(upBtn);
      submit = () => { if (!upBtn.disabled) upBtn.click(); };
    }
    modalBox.append(btns);
    modalEl.hidden = false;
    modalBox.onkeydown = (e) => {
      if (e.key === 'Enter' && submit && e.target.tagName !== 'BUTTON') { e.preventDefault(); submit(); }
      if (e.key === 'Escape' && cancel) { e.preventDefault(); cancel(); }
      e.stopPropagation();
    };
    if (focusEl) setTimeout(() => focusEl.focus({ preventScroll: true }), 30);
  }
  async function uploadFiles(id, files, onProgress) {
    const total = files.reduce((a, f) => a + f.size, 0);
    if (total > 50 * 1024 * 1024) throw new Error('50MBを超えています');
    send({ type: 'fileUploadStart', id, files: files.map((f) => ({ name: f.name, size: f.size })) });
    await Promise.race([
      new Promise((res) => uploadReadyWaiters.set(id, res)),
      new Promise((res) => setTimeout(res, 5000)),
    ]);
    uploadReadyWaiters.delete(id);
    let done = 0;
    const CHUNK = 192 * 1024;
    for (let i = 0; i < files.length; i++) {
      const buf = await files[i].arrayBuffer();
      for (let off = 0; off < buf.byteLength; off += CHUNK) {
        const slice = new Uint8Array(buf, off, Math.min(CHUNK, buf.byteLength - off));
        let bin = '';
        for (let j = 0; j < slice.length; j += 32768) {
          bin += String.fromCharCode(...slice.subarray(j, j + 32768));
        }
        send({ type: 'fileUploadChunk', id, index: i, data: btoa(bin) });
        done += slice.length;
        onProgress(done, total);
      }
      if (buf.byteLength === 0) onProgress(done, total);
    }
    send({ type: 'fileUploadEnd', id });
  }

  // ------------------------------------------------------------------ toolbar
  let wasFocused = false;
  for (const id of ['kbd', 'paste']) $(id).addEventListener('pointerdown', () => { wasFocused = document.activeElement === ime; });
  $('kbd').addEventListener('click', () => {
    if (wasFocused) ime.blur(); else ime.focus({ preventScroll: true });
  });
  // 📋 Paste. Primary route is the native paste event into the capture field (long-press → Paste, ⌘V), which works
  // everywhere incl. plain HTTP. Programmatic readText() is only a shortcut: it needs a Secure Context (HTTPS or
  // localhost) and iOS Safari may still refuse it. When it is unavailable/refused we never alert(): we focus the
  // field, turn it into a visible long-press paste target and show a short hint.
  const clipboardReadable = () => window.isSecureContext === true && !!(navigator.clipboard && typeof navigator.clipboard.readText === 'function');
  function pasteFallback(reason) {
    app.style.setProperty('--stage-top', stage.offsetTop + 'px'); // below the (possibly two-row) toolbar
    ime.classList.add('pastetarget');
    ime.focus({ preventScroll: true });
    const how = TOUCH_UI ? 'long-press the highlighted field → Paste' : 'press ⌘V / Ctrl+V';
    showHint(reason === 'insecure'
      ? `Paste button can’t read the clipboard over plain HTTP (not a secure context). Instead, ${how}.`
      : reason === 'unsupported'
        ? `This browser can’t read the clipboard from a button. Instead, ${how}.`
        : `Clipboard read was blocked by the browser. Instead, ${how}.`, 9000);
    clearTimeout(pasteTargetTimer);
    pasteTargetTimer = setTimeout(endPasteTarget, 20000);
  }
  let pasteTargetTimer = null;
  function endPasteTarget() { clearTimeout(pasteTargetTimer); ime.classList.remove('pastetarget'); }
  $('paste').addEventListener('click', async () => {
    ime.focus({ preventScroll: true }); // synchronously inside the user gesture (iOS needs this for the keyboard/menu)
    if (!clipboardReadable()) return pasteFallback(window.isSecureContext === false ? 'insecure' : 'unsupported');
    try {
      const t = await Promise.race([
        navigator.clipboard.readText(),
        new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), 4000)), // unanswered permission prompt
      ]);
      if (t) { sendText(t); hideHint(); } else showHint('Clipboard is empty.', 3000);
    } catch {
      pasteFallback('denied');
    }
  });
  if (FS_SUPPORTED && !STANDALONE) {
    $('fs').addEventListener('click', () => (isFullscreen() ? exitFullscreen() : enterFullscreen()));
  } else $('fs').hidden = true;
  $('ext').addEventListener('click', async () => {
    const menu = $('extmenu');
    if (!menu.hidden) { menu.hidden = true; return; }
    menu.innerHTML = '<div class="extitem">Loading…</div>';
    menu.hidden = false;
    try {
      const exts = await (await fetch('/api/extensions')).json();
      menu.innerHTML = '';
      if (!exts.length) menu.innerHTML = '<div class="extitem">No extensions</div>';
      for (const ext of exts) {
        const pages = [];
        if (ext.popup) pages.push(['Popup', ext.popup]);
        if (ext.options) pages.push(['Options', ext.options]);
        if (!pages.length) pages.push(['Open', '']);
        for (const [label, page] of pages) {
          const item = document.createElement('button');
          item.className = 'extitem';
          item.textContent = pages.length > 1 ? `${ext.name} — ${label}` : ext.name;
          item.addEventListener('click', async () => {
            menu.hidden = true;
            const url = `chrome-extension://${ext.id}/${page}`;
            const t = tabs.find((x) => x.url.startsWith(`chrome-extension://${ext.id}/`));
            if (t && page) send({ type: 'switchTab', id: t.id });
            else await fetch('/api/extensions/open', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url }) });
          });
          menu.appendChild(item);
        }
      }
    } catch (e) {
      menu.innerHTML = '<div class="extitem">Failed to load extensions</div>';
    }
  });
  document.addEventListener('click', (e) => {
    if (!$('extmenu').hidden && !$('extmenu').contains(e.target) && e.target !== $('ext')) $('extmenu').hidden = true;
  });
  $('print').addEventListener('click', () => send({ type: 'print' }));
  $('back').addEventListener('click', () => send({ type: 'history', dir: 'back' }));
  $('fwd').addEventListener('click', () => send({ type: 'history', dir: 'forward' }));
  $('scale').value = scaleSetting;
  $('scale').addEventListener('change', (e) => {
    setScale(e.target.value);
    if (!TOUCH_UI) ime.focus({ preventScroll: true }); // give the keyboard back to the remote page
  });
  $('url').addEventListener('click', () => {
    const u = prompt('Navigate remote browser to URL (or: back / forward / reload)', status.url || '');
    if (!u) return;
    if (['back', 'forward', 'reload'].includes(u.trim())) send({ type: 'history', dir: u.trim() });
    else send({ type: 'navigate', url: u });
  });

  // On-screen key row: touchend preventDefault keeps focus in the IME field (keyboard stays up).
  for (const b of keysRow.querySelectorAll('button')) {
    let moved = false;
    const act = () => {
      if (b.dataset.mod) {
        const m = b.dataset.mod;
        if (latched.has(m)) { latched.delete(m); b.classList.remove('latched'); } else { latched.add(m); b.classList.add('latched'); }
      } else tapKey(b.dataset.key, 0);
    };
    b.addEventListener('touchstart', () => { moved = false; }, { passive: true });
    b.addEventListener('touchmove', () => { moved = true; }, { passive: true });
    b.addEventListener('touchend', (e) => { e.preventDefault(); if (!moved) act(); }, { passive: false });
    b.addEventListener('mousedown', (e) => e.preventDefault());
    b.addEventListener('click', act); // mouse only (touchend preventDefault suppresses click)
  }

  // Toolbar buttons must not take keyboard focus (Chrome focuses clicked buttons; keys would then miss the IME field).
  for (const b of document.querySelectorAll('#toolbar button')) b.addEventListener('mousedown', (e) => e.preventDefault());
  // Desktop (macOS Chrome): physical keyboard is the norm -> capture keys/IME from the start. On touch devices
  // focusing would pop up the soft keyboard, so there the ⌨ button decides.
  if (!TOUCH_UI) ime.focus({ preventScroll: true });

  layoutToVisualViewport();
  connect();
})();
