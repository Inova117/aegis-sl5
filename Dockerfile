# syntax=docker/dockerfile:1.7

FROM node:22-alpine AS builder
WORKDIR /app

RUN corepack enable && corepack prepare pnpm@10.12.1 --activate

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.json vite.config.ts biome.json ./
RUN pnpm install --frozen-lockfile

COPY index.html ./
COPY src ./src
COPY data/verified-intel ./data/verified-intel
COPY data/external-advisories-eval.json ./data/external-advisories-eval.json
COPY data/eval-benchmark-v10.json ./data/eval-benchmark-v10.json
COPY data/blind-nvd-stix-eval.json ./data/blind-nvd-stix-eval.json
COPY data/third-party-blind-eval.json ./data/third-party-blind-eval.json
COPY submission/AEGIS-SL5-Monograph.html ./submission/AEGIS-SL5-Monograph.html

RUN pnpm build && pnpm prune --prod

FROM node:22-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV HOST=0.0.0.0
ENV PORT=3085
ENV AEGIS_DB_PATH=/app/data/aegis-sl5.sqlite

RUN addgroup -S aegis && adduser -S aegis -G aegis \
  && mkdir -p /app/data/verified-intel /app/submission \
  && chown -R aegis:aegis /app

COPY --from=builder --chown=aegis:aegis /app/package.json ./
COPY --from=builder --chown=aegis:aegis /app/node_modules ./node_modules
COPY --from=builder --chown=aegis:aegis /app/dist ./dist
COPY --from=builder --chown=aegis:aegis /app/data/verified-intel ./data/verified-intel
COPY --from=builder --chown=aegis:aegis /app/data/external-advisories-eval.json ./data/external-advisories-eval.json
COPY --from=builder --chown=aegis:aegis /app/data/eval-benchmark-v10.json ./data/eval-benchmark-v10.json
COPY --from=builder --chown=aegis:aegis /app/data/blind-nvd-stix-eval.json ./data/blind-nvd-stix-eval.json
COPY --from=builder --chown=aegis:aegis /app/data/third-party-blind-eval.json ./data/third-party-blind-eval.json
COPY --from=builder --chown=aegis:aegis /app/submission/AEGIS-SL5-Monograph.html ./submission/AEGIS-SL5-Monograph.html

USER aegis
EXPOSE 3085

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3085) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "dist/server/index.mjs"]
