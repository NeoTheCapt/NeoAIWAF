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

-- ---------- 请求要素采集 ----------
local method = ngx.req.get_method()

local body = ""
if method ~= "GET" and method ~= "HEAD" and method ~= "OPTIONS" then
    ngx.req.read_body()
    local data = ngx.req.get_body_data()
    -- 超过 client_body_buffer_size(1m) 的 body 落盘，get_body_data() 为 nil：按空处理（与检测服务截断语义一致）
    if data and #data <= MAX_BODY then
        body = data
    end
end

local headers = ngx.req.get_headers(100)
for k, v in pairs(headers) do
    if type(v) == "table" then
        headers[k] = table.concat(v, ", ")
    end
end

local payload = cjson.encode({
    request_id = ngx.var.request_id,
    method     = method,
    uri        = ngx.var.request_uri,
    host       = ngx.var.host,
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
})

local function fail_json(status, msg)
    ngx.status = status
    ngx.header["Content-Type"] = "application/json; charset=utf-8"
    ngx.print(cjson.encode({ error = msg, request_id = ngx.var.request_id }) or '{"error":"internal error"}')
    return ngx.exit(status)
end

if not res then
    ngx.log(ngx.ERR, "[waf] 检测服务调用失败: ", err)
    return fail_json(502, "WAF 检测服务不可用")
end
httpc:set_keepalive(10000, 100)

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
if type(decision.upstream_url) ~= "string" or decision.upstream_url == "" then
    ngx.log(ngx.ERR, "[waf] 检测服务未返回 upstream_url")
    return fail_json(502, "WAF 检测服务响应缺少上游地址")
end
ngx.var.waf_upstream = decision.upstream_url
