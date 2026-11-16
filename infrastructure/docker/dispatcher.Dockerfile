# DEP Amp Dispatcher. Build context: repository root.
# The Amp CLI comes from the pinned @ampcode/cli npm dependency (see apps/dispatcher/package.json).
FROM node:24-bookworm-slim AS build
WORKDIR /app/apps/dispatcher
COPY apps/dispatcher/package.json apps/dispatcher/package-lock.json ./
RUN npm ci
COPY apps/dispatcher/tsconfig.json ./
COPY apps/dispatcher/src src
RUN npm run build && npm prune --omit=dev

FROM node:24-bookworm-slim
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build /app/apps/dispatcher/node_modules apps/dispatcher/node_modules
COPY --from=build /app/apps/dispatcher/dist apps/dispatcher/dist
COPY apps/dispatcher/package.json apps/dispatcher/
COPY config config
COPY prompts prompts
# The Amp CLI keeps its state under $HOME; run unprivileged.
USER node
CMD ["node", "apps/dispatcher/dist/main.js"]
