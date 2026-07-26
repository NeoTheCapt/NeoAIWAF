# WAF 检测 + 动态上游代理（80/443 server 块共用）
# 流程：access 阶段 Lua 调用检测服务 -> 拦截则直接返回拦截页；
#       放行则按检测服务返回的 upstream_url 直接代理到业务上游。

location / {
    set $waf_upstream   "";
    set $waf_upstream_host "";
    set $waf_request_id "";

    access_by_lua_file /etc/nginx/lua/waf_access.lua;

    # 应用级响应头改写（access 阶段由检测服务决策存入 ngx.ctx）
    header_filter_by_lua_block {
        local set = ngx.ctx.waf_resp_set
        if type(set) == "table" then
            for k, v in pairs(set) do
                if type(k) == "string" and type(v) == "string" then
                    ngx.header[k] = v
                end
            end
        end
        local rem = ngx.ctx.waf_resp_remove
        if type(rem) == "table" then
            for _, name in ipairs(rem) do
                if type(name) == "string" then
                    ngx.header[name] = nil
                end
            end
        end
    }

    # 变量形式 proxy_pass：完整上游 URL（含路径与 query）由检测服务返回
    proxy_pass $waf_upstream;
    proxy_http_version 1.1;

    # 代理请求头（变量形式 proxy_pass 不会继承外层 proxy_set_header，须逐一显式设置）
    proxy_set_header Host $waf_upstream_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-WAF-Request-Id $waf_request_id;
    proxy_set_header Connection "";

    # WebSocket 支持
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;

    proxy_connect_timeout 10s;
    proxy_read_timeout    3600s;
    proxy_send_timeout    3600s;
    proxy_buffering       off;

    # 上游异常兜底
    error_page 502 504 = @waf_bad_gateway;
}

location @waf_bad_gateway {
    default_type application/json;
    return 502 '{"error":"上游应用连接失败 (Bad Gateway)"}';
}
