# Browser actor image for Agent Substrate (ate): Chrome for Testing
# (headful under Xvfb) + 1Password extension + CDP viewer server, all
# baked in so the actor's golden snapshot is ready immediately (no
# apt/downloads at boot).
FROM node:22-bookworm-slim

ARG CHROME_VERSION=159.0.8154.59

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

# Chrome for Testing (branded Chrome ignores --load-extension; CfT does not)
RUN mkdir -p /opt/chrome \
 && curl -fsSL -o /tmp/chrome.zip \
      "https://storage.googleapis.com/chrome-for-testing-public/${CHROME_VERSION}/linux64/chrome-linux64.zip" \
 && unzip -q /tmp/chrome.zip -d /opt/chrome \
 && rm /tmp/chrome.zip \
 && /opt/chrome/chrome-linux64/chrome --version

# 1Password extension (unpacked; extension ID is path-derived, so the
# install path /opt/ext/1password must stay stable across image rebuilds
# for profile data to carry over)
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
