// Re-auth recovery helpers for the viewer (shared by gateway + actor copies).
// Why: when the oauth2-proxy session expires while a viewer tab stays open,
// the /ws handshake gets a 302 to Pocket ID, which WebSocket JS cannot see.
// The old viewer retried forever showing "connecting". Now, on ws close the
// viewer probes a gateway-static path (never resumes the actor) and, if the
// session is gone, navigates top-level into the OAuth flow, preserving
// path+search+hash (#t=<tab>) via rd, with sessionStorage as a fallback.
(function (global) {
  'use strict';
  var GUARD_MS = 60000; // min interval between top-level re-auth redirects
  // probe: { type, status } from fetch(..., { redirect: 'manual' }).
  // Unauthenticated oauth2-proxy answers 302 -> opaqueredirect (status 0).
  function classifyProbe(probe) {
    if (!probe) return 'unknown';
    if (probe.type === 'opaqueredirect') return 'unauthenticated';
    if (probe.status === 401 || probe.status === 403) return 'unauthenticated';
    if (probe.status >= 200 && probe.status < 400) return 'authenticated';
    return 'unknown'; // 5xx etc.: transient, keep backoff-reconnecting
  }
  function startUrl(loc) {
    var rd = (loc.pathname || '/') + (loc.search || '') + (loc.hash || '');
    return '/oauth2/start?rd=' + encodeURIComponent(rd);
  }
  function shouldRedirect(now, lastRedirectAt) {
    return !lastRedirectAt || now - lastRedirectAt >= GUARD_MS;
  }
  var api = { GUARD_MS: GUARD_MS, classifyProbe: classifyProbe, startUrl: startUrl, shouldRedirect: shouldRedirect };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.Reauth = api;
})(typeof window !== 'undefined' ? window : globalThis);
