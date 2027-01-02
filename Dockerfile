# Browser actor image for Agent Substrate (ate): branded Google Chrome
# (headful under Xvfb) + 1Password extension + CDP viewer server, all
# baked in so the actor's golden snapshot is ready immediately (no
# apt/downloads at boot).
#
# Branded Chrome instead of Chrome for Testing: CfT's UA-CH brands are
# only ["Chromium", "Not/A)Brand"] — no "Google Chrome" — in both
# navigator.userAgentData and the Sec-CH-UA header, which bot detection
# keys on. Verified 2026-12-23 in an ephemeral pod (fresh profile,
# Xvfb headful, --disable-gpu): branded 159 reports Google Chrome in
# brands/fullVersionList/Sec-CH-UA; Widevine and H.264/AAC work in both
# builds, so brands are the actual delta.
#
# NOTE: baking branded Chrome into this image and pushing it to public
# GHCR redistributes Google's binary; the owner approved that as-is on
# 2026-12-23.
# Mesa llvmpipe (libgl1-mesa-dri etc., listed explicitly below — they
# previously arrived only transitively) provides software OpenGL for
# WebGL: server.js launches Chrome with ANGLE GL + --ignore-gpu-blocklist
# instead of --disable-gpu (null WebGL context = bot tell; SwiftShader
# renderer string = headless tell). See launchChromium() in server.js.
FROM node:22-bookworm-slim

# renovate: datasource=deb depName=google-chrome-stable registryUrl=https://dl.google.com/linux/chrome/deb?suite=stable&components=main&binaryArch=amd64
ARG CHROME_DEB_VERSION=159.0.8154.112-1

RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      ca-certificates curl unzip python3 \
      libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 \
      libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 \
      libgbm1 libasound2 libpango-1.0-0 libcairo2 libatspi2.0-0 \
      libx11-6 libxcb1 libxext6 libxi6 libxtst6 libglib2.0-0 libdbus-1-3 \
      libfontconfig1 libfreetype6 libharfbuzz0b libpng16-16 libudev1 \
      libvulkan1 libxshmfence1 libgl1 libegl1 libexpat1 libjpeg62-turbo \
      libgl1-mesa-dri libegl-mesa0 libglx-mesa0 \
      libwebp7 fonts-liberation fonts-noto-cjk xvfb \
 && rm -rf /var/lib/apt/lists/*

# Branded Google Chrome, pinned to an exact .deb from Google's apt pool
# (versioned pool URLs exist; the pool also serves a Packages index for
# Renovate's deb datasource). apt resolves the extra deps CfT did not
# need (libgtk-3-0, wget, xdg-utils, libcurl variant).
# The .deb is verified against the SHA256 in Google's Packages index
# for the pinned version, fetched at build time — a hard-coded SHA
# ARG cannot follow Renovate's version bumps. The index only lists
# the current stable, so rebuilding an old commit after Chrome moves
# on fails here loudly instead of silently shipping another build.
# Branded Chrome ignores --load-extension (since 137); the 1Password
# extension is loaded at startup via CDP Extensions.loadUnpacked —
# see loadExtension() in server.js.
RUN curl -fsSL -o /tmp/chrome.deb \
      "https://dl.google.com/linux/chrome/deb/pool/main/g/google-chrome-stable/google-chrome-stable_${CHROME_DEB_VERSION}_amd64.deb" \
 && curl -fsSL "https://dl.google.com/linux/chrome/deb/dists/stable/main/binary-amd64/Packages" \
      | awk -v ver="${CHROME_DEB_VERSION}" 'BEGIN{RS=""} $0 ~ "Package: google-chrome-stable\n" && $0 ~ "Version: " ver "\n" {for(i=1;i<=NF;i++) if($i=="SHA256:") print $(i+1)}' \
      > /tmp/chrome.sha256 \
 && test -s /tmp/chrome.sha256 \
 && echo "$(cat /tmp/chrome.sha256)  /tmp/chrome.deb" | sha256sum -c - \
 && rm -f /tmp/chrome.sha256 \
 && apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends /tmp/chrome.deb \
 && rm -f /tmp/chrome.deb \
 && rm -rf /var/lib/apt/lists/* \
 && /opt/google/chrome/chrome --version

# 1Password extension (unpacked; extension ID is path-derived —
# /opt/ext/1password -> aagbjpmhfnebmaefglhefbkmadoogonj — so the
# install path must stay stable across image rebuilds for profile
# data (sign-in, settings) to carry over. loadUnpacked returns the
# same ID branded as CfT did, verified 2026-12-23.)
#
# PINNED to 8.12.48.25, copied from the browser-v3 image. Do NOT go
# back to fetching "latest" CRX at build time: the v5 build silently
# upgraded the extension to 8.12.50.20, whose service worker dies on
# the existing signed-in profile with "InitializationError: Failed
# to initialize core interface" (WASM core never initializes, popup
# stuck on loadingConfig; fresh profile works). Extension upgrades
# must be deliberate: bump EXT_VERSION + source image together and
# verify against a signed-in profile before prod cutover.
ARG EXT_VERSION=8.12.48.25
COPY --from=ghcr.io/tsuzu/browser-actor@sha256:d8b960334c9f391d7930c8b121765d44039012b050b2b14ba8cb6095d5ea7975 /opt/ext/1password /opt/ext/1password
RUN python3 -c "import json,sys; m=json.load(open('/opt/ext/1password/manifest.json')); print('1Password extension',m['version']); sys.exit(0 if m['version']=='${EXT_VERSION}' else 'extension version mismatch: '+m['version'])"

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force
COPY server.js hardening.js ./
COPY public ./public

ENV PORT=80 CHROME_PROFILE=/data/profile STATE_DIR=/data/state
EXPOSE 80
CMD ["node", "server.js"]

LABEL org.opencontainers.image.source="https://github.com/tsuzu/browser-actor"
