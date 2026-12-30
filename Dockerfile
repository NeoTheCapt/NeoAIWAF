# syntax=docker/dockerfile:1
# NeoAIWAF all-in-one 镜像：
#   单容器内运行 管理后台(5000) + WAF 网关(80/443) + 演示下游(5200, 仅回环)
#   构建:  docker build -t neoaiwaf .
#   运行:  docker run -d --name neoaiwaf -p 80:80 -p 443:443 -p 5000:5000 --env-file .env neoaiwaf

########## 阶段 1：依赖安装 ##########
FROM node:24-alpine AS deps
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.9 --activate
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile

########## 阶段 2：构建 ##########
FROM node:24-alpine AS builder
WORKDIR /app
RUN corepack enable && corepack prepare pnpm@9.15.9 --activate
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# 与 scripts/build.sh 保持一致：Next 生产构建 + 自定义进程入口 tsup 打包
RUN pnpm next build \
  && pnpm tsup src/server.ts --format cjs --platform node --target node20 --outDir dist --no-splitting --no-minify

########## 阶段 3：运行时 ##########
FROM node:24-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production \
    COZE_PROJECT_ENV=PROD \
    PORT=5000 \
    WAF_GATEWAY_PORT=80 \
    WAF_GATEWAY_TLS_PORT=443 \
    WAF_DEMO_PORT=5200 \
    WAF_TLS_ENABLED=true

RUN apk add --no-cache openssl libcap tar \
  && corepack enable && corepack prepare pnpm@9.15.9 --activate \
  && addgroup -S neoaiwaf && adduser -S neoaiwaf -G neoaiwaf

COPY package.json pnpm-lock.yaml ./
# next.config.ts is loaded by the custom production server at runtime.
RUN pnpm install --frozen-lockfile --prod=false

COPY --from=builder /app/.next ./.next
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/public ./public
COPY --from=builder /app/next.config.ts ./next.config.ts
COPY --from=builder /app/tsconfig.json ./tsconfig.json
COPY --from=builder --chown=neoaiwaf:neoaiwaf /app/crs-data ./crs-data
COPY docker/entrypoint.sh /usr/local/bin/neoaiwaf-entrypoint.sh

# 非 root 运行；setcap 授权 node 绑定 80/443 特权端口；/app/tls 存放自签名证书（可挂载卷持久化）
RUN chmod +x /usr/local/bin/neoaiwaf-entrypoint.sh \
  && setcap 'cap_net_bind_service=+ep' "$(readlink -f "$(command -v node)")" \
  && mkdir -p /app/tls /app/data/geoip \
  && chown -R neoaiwaf:neoaiwaf /app/tls /app/data/geoip

USER neoaiwaf
EXPOSE 80 443 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
  CMD wget -q -O /dev/null "http://127.0.0.1:${WAF_GATEWAY_PORT}/__waf/health" || exit 1

ENTRYPOINT ["neoaiwaf-entrypoint.sh"]
