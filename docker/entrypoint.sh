#!/bin/sh
# NeoAIWAF 应用容器入口
# 1. 证书兜底：缺失时生成自签名证书（compose 模式 gateway 容器共享此卷；WAF_TLS_ENABLED 仅控制 Node 是否监听 443）
# 2. 注入默认端口（网关 80/443、管理后台 5000、演示下游 5200；compose 模式由编排覆盖）
# 3. 启动单进程三服务（dist/server.js）
set -e

TLS_DIR="${WAF_TLS_DIR:-/app/tls}"
CERT_FILE="${WAF_TLS_CERT_FILE:-$TLS_DIR/tls.crt}"
KEY_FILE="${WAF_TLS_KEY_FILE:-$TLS_DIR/tls.key}"

# 证书就绪与 TLS 启用解耦：证书缺失时总是生成兜底（compose 模式下 gateway 容器依赖共享卷中的证书），
# WAF_TLS_ENABLED 仅控制 Node 网关是否监听 443。
if [ ! -s "$CERT_FILE" ] || [ ! -s "$KEY_FILE" ]; then
  mkdir -p "$TLS_DIR" 2>/dev/null || true
  CN="${WAF_TLS_SELF_SIGNED_CN:-neoaiwaf.local}"
  echo "[neoaiwaf] 未检测到 TLS 证书，生成自签名证书 (CN=$CN)。"
  echo "[neoaiwaf] 生产环境请挂载证书卷并设置 WAF_TLS_CERT_FILE / WAF_TLS_KEY_FILE。"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$KEY_FILE" -out "$CERT_FILE" -days 825 \
    -subj "/CN=$CN" \
    -addext "subjectAltName=DNS:$CN,DNS:localhost"
  chmod 600 "$KEY_FILE"
fi
export WAF_TLS_CERT_FILE="$CERT_FILE"
export WAF_TLS_KEY_FILE="$KEY_FILE"

export PORT="${PORT:-5000}"
export DEPLOY_RUN_PORT="${DEPLOY_RUN_PORT:-$PORT}"
export WAF_GATEWAY_PORT="${WAF_GATEWAY_PORT:-80}"
export WAF_GATEWAY_TLS_PORT="${WAF_GATEWAY_TLS_PORT:-443}"
export WAF_DEMO_PORT="${WAF_DEMO_PORT:-5200}"

echo "[neoaiwaf] 管理后台: http://0.0.0.0:$PORT"
echo "[neoaiwaf] WAF 网关: http://0.0.0.0:$WAF_GATEWAY_PORT (业务流量入口)"
if [ "${WAF_TLS_ENABLED:-true}" = "true" ]; then
  echo "[neoaiwaf] WAF 网关: https://0.0.0.0:$WAF_GATEWAY_TLS_PORT (TLS)"
fi

exec node dist/server.js
