# browser-actor

Branded Google Chrome + 1Password extension + CDP viewer, packaged as an
Agent Substrate (ate) actor image, plus the mTLS gateway proxy that fronts it.

- `Dockerfile` — actor image (`ghcr.io/tsuzu/browser-actor`): viewer server
  on port 80, Chrome profile and tab state under `/data` (durableDir).
  Chrome runs headful on an Xvfb virtual monitor (3840×2160, spawned by
  `server.js` before Chrome; screen metrics report the monitor size, not
  the viewer-sized window) — headless was getting bot-flagged. The
  extension install path `/opt/ext/1password` must stay stable: unpacked
  extension IDs are path-derived, and profile data is keyed by that ID.
  WebGL runs on Mesa llvmpipe (ANGLE GL + `--ignore-gpu-blocklist`, not
  `--disable-gpu`/SwiftShader) and the browser locale is Japanese via
  `LANG=ja_JP.UTF-8` env plus a one-time profile seed of
  `intl.accept_languages`/`selected_languages` (`--lang` alone is
  ineffective on Linux; seeding only `accept_languages` is overwritten
  from `selected_languages`). See `seedLanguagePrefs()` in `server.js`.
  Branded Chrome (not Chrome for Testing) so UA-CH brands include
  "Google Chrome"; it ignores `--load-extension`, so `server.js` loads
  the extension via CDP `Extensions.loadUnpacked` on every cold boot
  (session-only registration, profile data persists).
- `gateway/` — gateway image (`ghcr.io/tsuzu/browser-gateway`): thin mTLS
  reverse proxy to atenet-router, pinning `ate-target-actor`, with an
  idle-suspend hook. Authentication (Pocket ID via oauth2-proxy) sits in
  front of it; the actor itself is only reachable through the router's
  SPIFFE allowlist.

Deployment manifests live in the home cluster GitOps repo (k8s-manifests,
`apps/browser`).

## Crash recovery (no manual revert)

If the actor lands in `ACTOR_STATE_CRASHED` (worker/substrate rollout,
OOM, ...), resume alone is rejected — it must first `revert` to the latest
snapshot. That is automated in three places, all sharing
`gateway/actor.js`: gateway pre-resume on user access, the hourly wake
job, and a watchdog in the lifecycle sidecar (checks every minute,
recovery attempts rate-limited to one per 10 minutes). State since the
last snapshot is lost on revert; files under `/data` in the snapshot are
kept.

The gateway also terminates the client connection after any non-101
upgrade response: a detached upgrade socket left open gets pooled by
oauth2-proxy as a healthy keep-alive connection, and later requests
reused on it bypass the `ate-target-actor` injection and 404 forever.

Tests: `cd gateway && node --test`.

## Browser-UI hardening

The viewer sees only the page (screencast) and injects input via CDP, so
anything Chrome renders as browser UI is invisible and unclickable.
Measured on browser-v9 (2027-01-02, disposable pod): `window.print()`
froze the page; WebAuthn hybrid/conditional, Notification, geolocation,
`getDisplayMedia`, MIDI, USB and clipboard-read left promises pending;
JS dialogs were auto-dismissed silently (`confirm` → false); file
choosers were cancelled silently; Basic auth failed with
`ERR_INVALID_AUTH_CREDENTIALS`; downloads landed in the actor's
`~/Downloads`, unreachable from the viewer and lost on cold boot.

`hardening.js` + the hardening manager in `server.js` close these
structurally:

- **Init-script guard** (every frame, idempotent): WebAuthn is
  deliberately not rejected or capability-masked — every public-key
  `navigator.credentials.get/create`, including hybrid transport,
  conditional mediation and cross-platform attachment, goes to
  Chrome/1Password as the passkey provider, and
  `PublicKeyCredential` capability reporting is left untouched.
  Explicit ceremonies get only a pending watchdog: the guard adds an
  `AbortController` (combined with any site-supplied signal), and if
  the ceremony is still running after 1.5s the viewer shows a
  non-blocking banner with a cancel button that aborts it. A ceremony
  still pending after 120s (30s with no viewer connected, or 10s after
  the last viewer disconnects) is aborted automatically so an
  invisible prompt cannot leave the site waiting forever. Conditional
  mediation is passed through completely untouched — it is supposed to
  stay pending until the user picks an autofill suggestion. Timings
  are tunable via `WEBAUTHN_PENDING_SHOW_MS`,
  `WEBAUTHN_PENDING_TIMEOUT_MS` and `WEBAUTHN_NO_VIEWER_TIMEOUT_MS`.
  FedCM, WebOTP, digital credentials, display capture, File System
  Access pickers, Bluetooth/USB/serial/HID device pickers, the
  payment sheet, Document PiP, EyeDropper and pointer lock are
  rejected immediately because their browser UI cannot be shown.
  `window.print()` reroutes to a server-generated PDF download.
  External-protocol (`mailto:`, app schemes) clicks and `window.open`
  are blocked. Every block shows a viewer toast.
- **Viewer modals**: JS dialogs (`alert`/`confirm`/`prompt`/
  `beforeunload`), Basic/proxy auth (CDP Fetch intercepting Document
  requests only, so subresources and cache behaviour are untouched), and
  file choosers (the viewer uploads the chosen file, ≤50MB, chunked over
  the viewer WebSocket) are shown in the viewer and answered there.
  With no viewer connected — or on timeout (60s dialog / 120s auth /
  180s chooser), or 10s after the last viewer disconnects — they settle
  to the safe default (dismiss/cancel; `beforeunload` accepts) instead
  of freezing the page. Pending modals are replayed to a reconnecting
  viewer.
- **Downloads** are saved under `/data/downloads` (durable, pruned after
  7 days / 2GB) and offered to the viewer as a toast linking
  `/download/<id>`. The toolbar 🖨 button and Ctrl/Cmd+P produce a PDF
  of the current page the same way; Ctrl/Cmd+S saves MHTML.
- **Permissions**: notifications, geolocation, camera, microphone,
  clipboard-read, display capture, sensors, MIDI, local fonts, window
  management, storage access, etc. are denied per origin via
  `Browser.setPermission` on frame navigation (clipboard-write stays
  allowed so copy buttons work). Denials persist as profile content
  settings and can be undone per-site in `chrome://settings`.
- **Profile prefs** seeded before each cold boot: Chrome password
  manager / autofill / translate off (1Password is the credential
  store), downloads never prompt and go to `/data/downloads`, popups
  and multiple downloads allowed so their prompts cannot block.

- **Agent channel**: `GET /agent/ws` (WebSocket upgrade, same token /
  Pocket ID gate as the viewer) gives agents the same pending-event
  protocol without screencast frames or human-presence side effects.
  Events: `dialog`, `auth`, `fileChooser`, `webauthnPending`,
  `download`, `notice`, `status`, `tabs` (pending state and recent
  downloads are replayed on connect). Responses: `dialogResponse`,
  `authResponse`, `fileChooserCancel` / `fileUpload*`, `webauthnCancel`,
  and `print` / `savePage` (optional `tabId`; the resulting PDF/MHTML
  arrives as a `download` event for `/download/<id>`). Connecting counts
  as a responder — pending events wait for an answer instead of settling
  to the safe default — and the first response, human or agent, wins. A
  bare CDP connection does not count as a responder.

Kill switch: `BROWSER_HARDENING=off` (env is template-fixed, so flipping
it is a template change = cold boot + 1Password re-unlock, like any
actor change). `/testpage` section 5 exercises all of the above;
`/testpage-auth` is a Basic-auth probe target (`test`/`test`).

Tests: `npm test` (guard units) and `cd gateway && npm test`.

Residual: an agent driving the same browser through its own Playwright
`connectOverCDP` connection without dialog/auth handlers will still
auto-dismiss dialogs and cancel auth before the viewer can answer
(Playwright does this per connection; measured 2027-01-02). The viewer
modal closes itself when that happens, and downloads are adopted from
`/data/downloads` even if the download event went to the other
connection. Manual browsing and raw-CDP agents get the full modal flow.
