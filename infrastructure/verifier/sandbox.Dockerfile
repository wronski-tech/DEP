# Sandbox image for DEP verifications of Photonics (docs/pilot-photonics.md). Built on the runner host
# by the verifier user (`podman build -t dep-sandbox-photonics:1 -f sandbox.Dockerfile .`); the verifier
# runs every check in a fresh container of this image with --pull never.
#
# Contents: Python 3.12 (system interpreter for uv), uv, Node.js 24 with corepack (pnpm is fetched by
# corepack during the network-enabled `pnpm install` check), git (to clone the verified bundle),
# fonts-dejavu-core (Photonics PDF tests). No credentials, no SSH client, no package manager caches.
# Pin the base images by digest before production use.
FROM node:24-bookworm-slim AS node
FROM ghcr.io/astral-sh/uv:0.12.9 AS uv

FROM python:3.12-slim-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/*
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
 && ln -s ../lib/node_modules/corepack/dist/corepack.js /usr/local/bin/corepack \
 && corepack enable --install-directory /usr/local/bin pnpm
COPY --from=uv /uv /usr/local/bin/uv
# The unprivileged user every sandbox container runs as (--user 10001:10001).
RUN groupadd --gid 10001 sandbox && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sandbox
ENV UV_PYTHON=/usr/local/bin/python3.12 UV_PYTHON_DOWNLOADS=never
USER 10001:10001
