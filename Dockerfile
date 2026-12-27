# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# node-app's Node is copied out below, as the base has to be ZAP's. Both are Debian bookworm.
FROM ghcr.io/jay-withers/dev-containers/node-app:v0.25.134@sha256:38e48e3a5c4126593d4ecafb5714103ec8b8d5063786d89619da38b8c7b78b5c AS node

FROM ghcr.io/jay-withers/dev-containers/node-app-builder:v0.25.134@sha256:9326be1b6ca9485b1a2ac74d01027cd80a0c816ae6ef08e4a3c4f5647634b94d AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm ci --omit=dev --ignore-scripts

# ZAP as the base: its packaged scans are Python wrappers around a JVM that would be a second install to keep current.
FROM zaproxy/zap-stable:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c AS runtime

# Gives a workflow's GITHUB_TOKEN write access to the package.
LABEL org.opencontainers.image.source="https://github.com/jay-withers/security-testing"

# For the zap-*.py wrappers, which still run on the system Python: unbuffered,
# so their output interleaves with the scanner's log lines in order.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    NODE_ENV=production

# Trivy fails the build on fixable HIGH/CRITICAL findings, which the ZAP image ships between releases, so:
# - remove awscli, which nothing here runs, and what only it needs: it holds docutils and rsa at old versions.
# - apt-get upgrade and upgrade every pip package, then remove pip (it vendors stale certifi/urllib3).
# - remove /zap/webswing (an in-browser GUI with its own Jetty) and the C toolchain and ffmpeg libs.
# - tini as PID 1: Node doesn't reap the orphaned ZAP JVM, so it would stay a zombie and stall every scan.
# - /zap/wrk, which the packaged scans need and the image doesn't create.
USER 0
# Today's date, so this layer re-runs daily instead of being reused from the cache.
ARG OS_PATCH_DATE
# Before the layer so the smoke check can run it: node needs libatomic1, which --auto-remove would take.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
# hadolint ignore=DL3008,DL3013
RUN apt-get update \
    && apt-get install -y --no-install-recommends tini libatomic1 \
    && rm -rf /zap/webswing \
    && python3 -m pip uninstall -y --break-system-packages \
         awscli colorama docutils jmespath pyasn1 python-dateutil rsa \
    && site="$(python3 -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" \
    && python3 -m pip list --path "$site" --format=freeze --exclude pip \
         > /tmp/system-python.txt \
    && sed -i 's/==.*//' /tmp/system-python.txt \
    && test -s /tmp/system-python.txt \
    && python3 -m pip install --no-cache-dir --break-system-packages --upgrade \
         -r /tmp/system-python.txt \
    && python3 -m pip check \
    && rm /tmp/system-python.txt \
    && if dpkg -s python3-pip >/dev/null 2>&1; then apt-get purge -y python3-pip; fi \
    && while python3 -m pip --version >/dev/null 2>&1; do \
         python3 -m pip uninstall -y --break-system-packages pip || exit 1; \
       done \
    && apt-get purge -y --auto-remove \
         build-essential gcc g++ gcc-12 g++-12 make automake dpkg-dev \
         libc6-dev linux-libc-dev binutils \
         libavcodec59 libavutil57 libswresample4 \
    && apt-get upgrade -y --no-install-recommends \
    && node --version >/dev/null \
    && firefox-esr --version >/dev/null \
    && java -version 2>/dev/null \
    && python3 -c 'import zapv2, requests' \
    && /zap/zap-baseline.py -h >/dev/null \
    && /zap/zap-api-scan.py -h >/dev/null \
    && /zap/zap-full-scan.py -h >/dev/null \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /zap/wrk \
    && chown 1000:1000 /zap/wrk

# Read-only to the scanner. package.json is what makes the .ts files ES modules.
WORKDIR /app
COPY --from=builder /app/node_modules ./node_modules
COPY package.json ./
COPY src ./src

# By number: runAsNonRoot has to resolve the user before the container starts.
USER 1000

# A batch job; the base image's check polls a ZAP port that is only open mid-scan.
HEALTHCHECK NONE

ENTRYPOINT ["/usr/bin/tini", "--", "node", "/app/src/main.ts"]
