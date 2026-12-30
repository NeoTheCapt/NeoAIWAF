-- NeoAIWAF WAF access 阶段：同步调用 Node 检测服务（/__waf/inspect），按决策路由
-- 决策语义：
--   allow / detect  -> 设置 $waf_upstream，nginx 直接代理业务上游
--   block           -> 输出 WAF 拦截页（HTML 由检测服务生成）
--   no_route        -> 404（未匹配已接入应用）
--   unavailable     -> 503（应用已停用）
-- 检测服务不可达    -> 502（fail-close：上游路由由检测服务动态决策，fail-open 无安全回退）

local http  = require "resty.http"
local cjson = require "cjson.safe"

local INSPECT_URL = os.getenv("WAF_INSPECT_URL") or "http://app:5100/__waf/inspect"
local INTERNAL_TOKEN = os.getenv("WAF_INTERNAL_TOKEN") or ""
local MAX_BODY = 1048576  -- 与检测服务 1MB body 上限一致

local function fail_json(status, msg)
    ngx.status = status
    ngx.header["Content-Type"] = "application/json; charset=utf-8"
    ngx.print(cjson.encode({ error = msg, request_id = ngx.var.request_id }) or '{"error":"internal error"}')
    return ngx.exit(status)
end

-- ---------- 请求要素采集 ----------
local method = ngx.req.get_method()
local headers, header_err = ngx.req.get_headers(100)
if header_err == "truncated" then
    return fail_json(431, "请求头数量超出检测上限")
end

local body = ""
if ngx.var.content_length or ngx.var.http_transfer_encoding or
   (method ~= "GET" and method ~= "HEAD" and method ~= "OPTIONS") then
    ngx.req.read_body()
    local data = ngx.req.get_body_data()
    -- 超过 client_body_buffer_size(1m) 的 body 落盘，get_body_data() 为 nil：按空处理（与检测服务截断语义一致）
    if data and #data <= MAX_BODY then
        body = data
    end
end

for k, v in pairs(headers) do
    if type(v) == "table" then
        headers[k] = table.concat(v, ", ")
    end
end

local payload = cjson.encode({
    request_id = ngx.var.request_id,
    method     = method,
    uri        = ngx.var.request_uri,
    host       = ngx.var.http_host or ngx.var.host,
    headers    = headers,
    body       = body,
    client_ip  = ngx.var.remote_addr,
})

-- ---------- 调用检测服务 ----------
local httpc = http.new()
httpc:set_timeout(3000)

local req_headers = { ["Content-Type"] = "application/json" }
if INTERNAL_TOKEN ~= "" then
    req_headers["X-WAF-Internal-Token"] = INTERNAL_TOKEN
end

local res, err = httpc:request_uri(INSPECT_URL, {
    method  = "POST",
    body    = payload,
    headers = req_headers,
    keepalive_timeout = 10000,
    keepalive_pool = 100,
})

if not res then
    ngx.log(ngx.ERR, "[waf] 检测服务调用失败: ", err)
    return fail_json(502, "WAF 检测服务不可用")
end

if res.status ~= 200 then
    ngx.log(ngx.ERR, "[waf] 检测服务异常状态: ", res.status)
    return fail_json(502, "WAF 检测服务异常")
end

local decision = cjson.decode(res.body or "")
if type(decision) ~= "table" or type(decision.decision) ~= "string" then
    ngx.log(ngx.ERR, "[waf] 检测服务响应解析失败")
    return fail_json(502, "WAF 检测服务响应异常")
end

local rid = decision.request_id or ngx.var.request_id or ""
ngx.var.waf_request_id = rid
ngx.header["X-WAF-Request-Id"] = rid

-- ---------- 决策执行 ----------
local d = decision.decision

if d == "block" then
    local block = decision.block or {}
    local status = block.status or 403
    ngx.status = status
    ngx.header["Content-Type"] = "text/html; charset=utf-8"
    -- 附加响应头（如 Basic Auth 质询的 WWW-Authenticate）
    if type(block.extra_headers) == "table" then
        for k, v in pairs(block.extra_headers) do
            if type(k) == "string" and type(v) == "string" then
                ngx.header[k] = v
            end
        end
    end
    ngx.print(block.html or "<h1>403 Forbidden</h1>")
    return ngx.exit(status)
end

if d == "no_route" then
    return fail_json(404, "未匹配到已接入的应用")
end

if d == "unavailable" then
    return fail_json(503, "应用已停用")
end

-- allow / detect：设置动态上游，进入代理阶段
if d ~= "allow" and d ~= "detect" then
    return fail_json(502, "检测服务返回了未知决策")
end
if type(decision.upstream_url) ~= "string" or decision.upstream_url == "" then
    ngx.log(ngx.ERR, "[waf] 检测服务未返回 upstream_url")
    return fail_json(502, "WAF 检测服务响应缺少上游地址")
end
-- 应用级请求头改写（在代理阶段之前生效）
if type(decision.request_headers_remove) == "table" then
    for _, name in ipairs(decision.request_headers_remove) do
        if type(name) == "string" then
            ngx.req.set_header(name, nil)
        end
    end
end
if type(decision.request_headers_set) == "table" then
    for k, v in pairs(decision.request_headers_set) do
        if type(k) == "string" and type(v) == "string" then
            ngx.req.set_header(k, v)
        end
    end
end

-- 应用级响应头改写：暂存 ctx，由 waf_proxy.inc 的 header_filter 阶段应用
local resp_set = type(decision.response_headers_set) == "table" and decision.response_headers_set or nil
local resp_remove = type(decision.response_headers_remove) == "table" and decision.response_headers_remove or nil
if resp_set or resp_remove then
    ngx.ctx.waf_resp_set = resp_set
    ngx.ctx.waf_resp_remove = resp_remove
end

ngx.var.waf_upstream = decision.upstream_url
ngx.var.waf_upstream_host = decision.upstream_host or ngx.var.host
