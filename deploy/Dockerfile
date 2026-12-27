# Multi-stage build designed for direct source-upload build on Linux VPS
# (zero dependency on local Windows Docker).
ARG NODE_IMAGE=node:24-alpine

FROM ${NODE_IMAGE} AS builder
WORKDIR /app
ARG NPM_REGISTRY=https://registry.npmmirror.com
ARG VITE_BASE_PATH=/synodx/
ENV VITE_BASE_PATH=${VITE_BASE_PATH}

COPY package.json package-lock.json* tsconfig.base.json ./
COPY packages/protocol/package.json packages/protocol/tsconfig.json ./packages/protocol/
COPY packages/relay/package.json packages/relay/tsconfig.json ./packages/relay/
COPY packages/notifier/package.json packages/notifier/tsconfig.json ./packages/notifier/
COPY packages/bridge/package.json packages/bridge/tsconfig.json ./packages/bridge/
COPY packages/pwa/package.json packages/pwa/tsconfig.json ./packages/pwa/

RUN npm config set registry "${NPM_REGISTRY}" \
 && npm ci --include=dev

COPY packages ./packages
RUN npm run build -w @synodx/protocol \
 && npm run build -w @synodx/relay \
 && npm run build -w @synodx/pwa \
 && npm prune --omit=dev

FROM ${NODE_IMAGE} AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    RELAY_HOST=0.0.0.0 \
    RELAY_PORT=8790 \
    PWA_DIST_DIR=/app/pwa-dist

COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/packages/protocol/package.json ./packages/protocol/package.json
COPY --from=builder /app/packages/protocol/dist ./packages/protocol/dist
COPY --from=builder /app/packages/relay/package.json ./packages/relay/package.json
COPY --from=builder /app/packages/relay/dist ./packages/relay/dist
COPY --from=builder /app/packages/pwa/dist ./pwa-dist
COPY --from=builder /app/node_modules ./node_modules

USER node
EXPOSE 8790
CMD ["node", "packages/relay/dist/cli.js"]
