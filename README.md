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
