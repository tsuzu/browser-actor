FROM node:22-bookworm-slim
# renovate: datasource=github-releases depName=agent-substrate/substrate
ARG KUBECTL_ATE_VERSION=v1.1.0
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates curl \
 && curl -fsSL -o /tmp/kubectl-ate-linux-amd64 \
      "https://github.com/agent-substrate/substrate/releases/download/${KUBECTL_ATE_VERSION}/kubectl-ate-linux-amd64" \
 && curl -fsSL -o /tmp/kubectl-ate-linux-amd64.sha256 \
      "https://github.com/agent-substrate/substrate/releases/download/${KUBECTL_ATE_VERSION}/kubectl-ate-linux-amd64.sha256" \
 && cd /tmp && sha256sum -c kubectl-ate-linux-amd64.sha256 \
 && install -m 0755 /tmp/kubectl-ate-linux-amd64 /usr/local/bin/kubectl-ate \
 && apt-get purge -y -qq curl && apt-get autoremove -y -qq \
 && rm -rf /var/lib/apt/lists/* /tmp/kubectl-ate-linux-amd64.sha256
WORKDIR /app
COPY proxy.js suspend.js wake.js actor.js tabs.js ./
COPY public ./public
ENV PORT=8080
EXPOSE 8080
CMD ["node", "proxy.js"]

LABEL org.opencontainers.image.source="https://github.com/tsuzu/browser-actor"
