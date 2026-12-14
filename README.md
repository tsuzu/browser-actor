# browser-actor

Chrome for Testing + 1Password extension + CDP viewer, packaged as an
Agent Substrate (ate) actor image, plus the mTLS gateway proxy that fronts it.

- `Dockerfile` — actor image (`ghcr.io/tsuzu/browser-actor`): viewer server
  on port 80, Chrome profile and tab state under `/data` (durableDir).
  The extension install path `/opt/ext/1password` must stay stable: unpacked
  extension IDs are path-derived, and profile data is keyed by that ID.
- `gateway/` — gateway image (`ghcr.io/tsuzu/browser-gateway`): thin mTLS
  reverse proxy to atenet-router, pinning `ate-target-actor`, with an
  idle-suspend hook. Authentication (Pocket ID via oauth2-proxy) sits in
  front of it; the actor itself is only reachable through the router's
  SPIFFE allowlist.

Deployment manifests live in the home cluster GitOps repo (k8s-manifests,
`apps/browser`).
