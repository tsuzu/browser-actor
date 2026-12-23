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
FROM node:22-bookworm-slim

# renovate: datasource=deb depName=google-chrome-stable registryUrl=https://dl.google.com/linux/chrome/deb?suite=stable&components=main&binaryArch=amd64
ARG CHROME_DEB_VERSION=159.0.8154.112-1
ARG CHROME_DEB_SHA256=41145cd1d7b45a1e6138cb5dd57af3ceadd500693c011638c9befc8be8cede84
# Extension CRX is fetched for this Chrome version at build time.
ARG CHROME_VERSION=159.0.8154.112

RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      ca-certificates curl unzip python3 \
      libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 \
      libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 \
      libgbm1 libasound2 libpango-1.0-0 libcairo2 libatspi2.0-0 \
      libx11-6 libxcb1 libxext6 libxi6 libxtst6 libglib2.0-0 libdbus-1-3 \
      libfontconfig1 libfreetype6 libharfbuzz0b libpng16-16 libudev1 \
      libvulkan1 libxshmfence1 libgl1 libegl1 libexpat1 libjpeg62-turbo \
      libwebp7 fonts-liberation fonts-noto-cjk xvfb \
 && rm -rf /var/lib/apt/lists/*

# Branded Google Chrome, pinned to an exact .deb from Google's apt pool
# (versioned pool URLs exist; the pool also serves a Packages index for
# Renovate's deb datasource). apt resolves the extra deps CfT did not
# need (libgtk-3-0, wget, xdg-utils, libcurl variant).
# Branded Chrome ignores --load-extension (since 137); the 1Password
# extension is loaded at startup via CDP Extensions.loadUnpacked —
# see loadExtension() in server.js.
RUN curl -fsSL -o /tmp/chrome.deb \
      "https://dl.google.com/linux/chrome/deb/pool/main/g/google-chrome-stable/google-chrome-stable_${CHROME_DEB_VERSION}_amd64.deb" \
 && echo "${CHROME_DEB_SHA256}  /tmp/chrome.deb" | sha256sum -c - \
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
RUN mkdir -p /opt/ext/1password \
 && curl -fsSL -o /tmp/ext.crx \
      "https://clients2.google.com/service/update2/crx?response=redirect&prodversion=${CHROME_VERSION}&acceptformat=crx2,crx3&x=id%3Daeblfdkhhhdcdjpifhhbdiojplfjncoa%26uc" \
 && python3 - <<'PY'
import json, struct, zipfile
buf = open('/tmp/ext.crx', 'rb').read()
assert buf[:4] == b'Cr24', 'not a CRX'
ver, hlen = struct.unpack_from('<II', buf, 4)
off = 12 + hlen if ver == 3 else 16 + struct.unpack_from('<I', buf, 8)[0] + struct.unpack_from('<I', buf, 12)[0]
open('/tmp/ext.zip', 'wb').write(buf[off:])
zipfile.ZipFile('/tmp/ext.zip').extractall('/opt/ext/1password')
m = json.load(open('/opt/ext/1password/manifest.json'))
print('1Password extension', m['version'], 'min_chrome', m.get('minimum_chrome_version'))
PY
RUN rm -f /tmp/ext.crx /tmp/ext.zip

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force
COPY server.js ./
COPY public ./public

ENV PORT=80 CHROME_PROFILE=/data/profile STATE_DIR=/data/state
EXPOSE 80
CMD ["node", "server.js"]

LABEL org.opencontainers.image.source="https://github.com/tsuzu/browser-actor"
