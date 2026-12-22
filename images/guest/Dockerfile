FROM debian:trixie@sha256:9cc080028c43b27d2074d63a5f9caf7166d731494965616c1a6d2827a004585c

ENV DEBIAN_FRONTEND=noninteractive
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl ca-certificates openssl libnss3-tools iproute2 util-linux xz-utils tini \
    python3 jq ripgrep zip unzip poppler-utils ffmpeg \
    && groupadd --gid 1000 jail && useradd --uid 1000 --gid 1000 --create-home jail
RUN case "$TARGETARCH" in \
      amd64) node_arch=x64; sha=fd8e59d5a511510f6a298afb548f18c7d2b1be404d8b4a27d94fbe49f56cb2d6 ;; \
      arm64) node_arch=arm64; sha=6ad1325edbdb5649c379b75a237147a666c95d4f9ae8d340fef2d1575d289ad2 ;; \
      *) exit 2 ;; \
    esac \
    && curl -fSL "https://nodejs.org/dist/v24.21.0/node-v24.21.0-linux-$node_arch.tar.xz" -o /tmp/node.tar.xz \
    && printf '%s  /tmp/node.tar.xz\n' "$sha" | sha256sum --check \
    && tar -xJf /tmp/node.tar.xz --strip-components=1 -C /usr/local \
    && rm /tmp/node.tar.xz \
    && test "$(node --version)" = v24.21.0
# Official uv GNU/Linux archives contain uv and uvx in one target-named directory.
# Ship only uv, behind an exec-env-safe wrapper; no pip or python3-venv package.
RUN case "$TARGETARCH" in \
      amd64) uv_arch=x86_64; sha=23f02075b652bb1df64178cfae41b5caf160822e720e2663568f3f5d63bc52c0 ;; \
      arm64) uv_arch=aarch64; sha=030b69227b40af8c1981b7301793dc66e71ed3c796ea8688209dd268bd91ec51 ;; \
      *) exit 2 ;; \
    esac \
    && curl -fSL "https://github.com/astral-sh/uv/releases/download/0.12.21/uv-$uv_arch-unknown-linux-gnu.tar.gz" -o /tmp/uv.tar.gz \
    && printf '%s  /tmp/uv.tar.gz\n' "$sha" | sha256sum --check \
    && tar -xzf /tmp/uv.tar.gz -C /tmp "uv-$uv_arch-unknown-linux-gnu/uv" \
    && install -m 0755 "/tmp/uv-$uv_arch-unknown-linux-gnu/uv" /usr/local/bin/uv-native \
    && rm -rf /tmp/uv.tar.gz "/tmp/uv-$uv_arch-unknown-linux-gnu" \
    && /usr/local/bin/uv-native --version | grep -Ex 'uv 0\.12\.21( \([^)]*\))?'
COPY --chmod=0755 uv /usr/local/bin/uv
COPY pi/package.json pi/package-lock.json pi/sse-smoke.cjs /opt/pi/
RUN cd /opt/pi && npm ci --omit=dev --ignore-scripts --no-audit --no-fund \
    && node -e 'const l=require("./package-lock.json"); if(l.packages["node_modules/@earendil-works/pi-coding-agent"].integrity!=="sha512-h/4WaVWv1VlCaY8x8qEN5U+7jbF/e7+Ck6moPeEOFn5juMTWwNAXjwgYM7gRgbBYh8Zppwt6qWvJDzNTf4GNEQ==") process.exit(1)' \
    && npm cache clean --force
COPY pi/models.json pi/response.sse /home/jail/.pi-proxy/
COPY --chmod=0755 pi-wrapper /usr/local/bin/pi
WORKDIR /opt/playwright
RUN npm install --save-exact playwright@1.63.0 \
    && PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright npx playwright install --with-deps chromium \
    && find /opt/ms-playwright -path '*/chrome-linux*/chrome' -type f > /etc/vm-browser-path \
    && test "$(wc -l < /etc/vm-browser-path)" -eq 1 \
    && ln -s "$(cat /etc/vm-browser-path)" /usr/local/bin/chromium \
    && mkdir -p /home/jail/.cache /scratch /newroot /oldroot /artifacts \
    && ln -s /opt/ms-playwright /home/jail/.cache/ms-playwright \
    && ln -s /opt/playwright/node_modules /home/jail/node_modules \
    && chown -R 1000:1000 /home/jail /artifacts \
    && npm cache clean --force && rm -rf /var/lib/apt/lists/* /root/.cache
# v0.38.1 npm postinstall selects these same native release binaries. No AB browser install.
RUN case "$TARGETARCH" in \
      amd64) ab_arch=x64; sha=5100149a1903211c889de4e545bf36d90803740cea4f99aa22651649f9205ea1 ;; \
      arm64) ab_arch=arm64; sha=937b315ee0761e8a62f7950ddcfef9b3d3d8e8d5eb9c9d2bf9e23e5725664511 ;; \
      *) exit 2 ;; \
    esac \
    && curl -fSL "https://github.com/vercel-labs/agent-browser/releases/download/v0.38.1/agent-browser-linux-$ab_arch" -o /usr/local/bin/agent-browser-native \
    && printf '%s  /usr/local/bin/agent-browser-native\n' "$sha" | sha256sum --check \
    && chmod 0755 /usr/local/bin/agent-browser-native \
    && test "$(/usr/local/bin/agent-browser-native --version)" = 'agent-browser 0.38.1'
COPY --chmod=0755 agent-browser /usr/local/bin/agent-browser
RUN case "$TARGETARCH" in \
      amd64) codex_arch=x86_64; sha=01baa2e47809f8597be5b2f8abd4e4dfe3fb5bcb6e504c2fbaaad97056c15e8d ;; \
      arm64) codex_arch=aarch64; sha=bcf50b836385e51bd2976ab2bbe92b1b08a1cbe37712eb8dbe378aa78d24871c ;; \
      *) exit 2 ;; \
    esac \
    && codex_asset="codex-$codex_arch-unknown-linux-musl" \
    && curl -fSL "https://github.com/openai/codex/releases/download/rust-v0.171.0/$codex_asset.tar.gz" -o /tmp/codex.tar.gz \
    && printf '%s  /tmp/codex.tar.gz\n' "$sha" | sha256sum --check \
    && tar -xzf /tmp/codex.tar.gz -C /tmp "$codex_asset" \
    && install -m 0755 "/tmp/$codex_asset" /usr/local/bin/codex \
    && rm /tmp/codex.tar.gz "/tmp/$codex_asset"
RUN case "$TARGETARCH" in \
      amd64) claude_arch=x64; sha=40ff30c5768723958032132065e6fcdd1e2dc3a2b3ff9a0bf36c6620ef1c40ef ;; \
      arm64) claude_arch=arm64; sha=5460d42c696670f4fd2a7ec619719edda14a576b28ee3c289b348ade96efbf6d ;; \
      *) exit 2 ;; \
    esac \
    && claude_package="claude-code-linux-$claude_arch" \
    && curl -fSL "https://registry.npmjs.org/@anthropic-ai/$claude_package/-/$claude_package-2.1.330.tgz" -o /tmp/claude.tgz \
    && printf '%s  /tmp/claude.tgz\n' "$sha" | sha256sum --check \
    && tar -xzf /tmp/claude.tgz -C /tmp package/claude \
    && install -m 0755 /tmp/package/claude /usr/local/bin/claude-native \
    && rm /tmp/claude.tgz /tmp/package/claude && rmdir /tmp/package
COPY --chmod=0755 claude-wrapper /usr/local/bin/claude
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core python3-websockets \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=0755 vm-guest-agent /usr/local/bin/vm-guest-agent
COPY --chmod=0755 vm-init /sbin/vm-init
COPY --chmod=0755 browse /usr/local/bin/browse
COPY --chmod=0755 record-cdp film /usr/local/bin/
COPY video.py /usr/local/bin/
COPY browser.cjs /opt/playwright/browser.cjs
COPY browser-smoke.cjs /tmp/browser-smoke.cjs
# Match the guest agent's cleared environment and identity, not Docker ENV defaults.
RUN --mount=type=tmpfs,target=/scratch/recordings,size=32m \
    install -d -o 1000 -g 1000 -m 0700 /scratch/recordings \
    && setpriv --reuid=1000 --regid=1000 --clear-groups \
    env -i HOME=/home/jail PATH=/usr/local/bin:/usr/bin:/bin node /tmp/browser-smoke.cjs \
    && rm /tmp/browser-smoke.cjs \
    && rm -rf /home/jail/.agent-browser /home/jail/.agent-browser-profile
COPY toolkit-smoke.sh /tmp/toolkit-smoke.sh
RUN --network=none setpriv --reuid=1000 --regid=1000 --clear-groups \
    env -i HOME=/home/jail PATH=/usr/local/bin:/usr/bin:/bin sh /tmp/toolkit-smoke.sh \
    && rm /tmp/toolkit-smoke.sh /opt/pi/sse-smoke.cjs /home/jail/.pi-proxy/response.sse \
    && rm -rf /home/jail/.codex \
    && install -d -o 1000 -g 1000 -m 0700 /home/jail/.codex
WORKDIR /home/jail
ENTRYPOINT ["/sbin/vm-init"]
