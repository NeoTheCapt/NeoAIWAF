# syntax=docker/dockerfile:1

# ============================================================
# NeoAIWAF — 高性能接入层（OpenResty / nginx + Lua）
# 职责：80/443 流量入口、TLS 终止、HTTP/2、gzip、连接复用；
#       access 阶段同步调用 WAF 检测服务（/__waf/inspect），
#       按决策直接代理上游或返回拦截页（流量不再经 Node 转发）。
# ============================================================

FROM openresty/openresty:alpine-fat

# lua-resty-http：Lua 侧 HTTP 客户端（cosocket 非阻塞）
RUN opm get ledgetech/lua-resty-http

# 主配置 / 站点配置 / Lua 脚本
COPY docker/gateway/nginx.conf /usr/local/openresty/nginx/conf/nginx.conf
COPY docker/gateway/conf.d/ /etc/nginx/conf.d/
COPY docker/gateway/lua/ /etc/nginx/lua/

EXPOSE 80 443

# 等待 TLS 证书就绪（app 容器首次启动自动生成自签名证书到共享卷）
# 启动前按 WAF_REAL_IP_FROM（逗号分隔的信任代理 CIDR）生成 real_ip 配置：
# 部署在 LB/CDN/前置反代之后时，nginx 层直接还原真实客户端 IP（$remote_addr），
# 使 access log、Lua 上报 client_ip、传递下游的 X-Forwarded-For 链全部正确。
CMD ["sh", "-c", "if [ -n \"$WAF_REAL_IP_FROM\" ]; then { echo '# generated from WAF_REAL_IP_FROM'; echo \"$WAF_REAL_IP_FROM\" | tr ',' '\\n' | sed 's/^ *//; s/ *$$//; /^$$/d; s/^/set_real_ip_from /; s/$$/;/'; echo 'real_ip_header X-Forwarded-For;'; echo 'real_ip_recursive on;'; } > /etc/nginx/conf.d/00-real-ip.conf; echo \"[gateway] real_ip 信任网段: $WAF_REAL_IP_FROM\"; fi; until [ -s /etc/nginx/tls/tls.crt ] && [ -s /etc/nginx/tls/tls.key ]; do echo '[gateway] 等待 TLS 证书就绪...'; sleep 2; done; openresty -g 'daemon off;'"]
