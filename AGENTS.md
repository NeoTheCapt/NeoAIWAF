# 项目上下文

NeoAIWAF —— 内置 ModSecurity 兼容引擎（CRS 异常评分模型）+ OWASP CRS 4.28.0 原版规则，以反向代理方式接入应用的 AI Web 应用防火墙平台。

### 版本技术栈

- **Framework**: Next.js 16 (App Router)
- **Core**: React 19
- **Language**: TypeScript 5
- **UI 组件**: shadcn/ui (基于 Radix UI)
- **Styling**: Tailwind CSS 4
- **数据库**: Supabase (Postgres)，经 `@/storage/database/supabase-client` 访问
- **AI**: coze-coding-dev-sdk（LLM，流式 SSE 优先）

## 目录结构

```
├── src/
│   ├── server.ts                        # 进程入口：同时启动三个服务（Next 后台 + WAF 网关 + 演示站点）
│   ├── app/                             # 管理后台（Next.js，端口 DEPLOY_RUN_PORT=5000）
│   │   ├── api/
│   │   │   ├── apps/                    # 接入应用 CRUD（含 domain + 五 jsonb 访问控制配置）+ [id]/routes 路径路由 CRUD
│   │   │   ├── rulesets/                # 规则集 CRUD + [id]/clone 版本克隆 + [id]/sync-upstream CRS 上游同步
│   │   │   ├── rules/                   # 规则 CRUD + rules/test 沙箱调试
│   │   │   ├── logs/ + logs/export/     # 日志查询（关联应用名 + headers/body）+ CSV 导出
│   │   │   ├── stats/                   # 仪表盘聚合统计
│   │   │   ├── settings/                # 平台配置
│   │   │   ├── system/info/             # 部署拓扑（后台/网关/下游地址）
│   │   │   ├── ai/audit/                # AI 审计报告生成（SSE 流式，保留兼容；审计已并入 chat 模板）
│   │   │   ├── ai/generate-rule/        # AI 生成 SecRule（invoke + 解析校验）
│   │   │   ├── audit/                   # 审计报告查询/删除
│   │   │   ├── chat/ + chat/confirm/ + chat/sessions/  # AI 安全助手（SSE 流式+工具协议）/ 写操作确认 / 会话持久化
│   │   │   ├── changes/ + [id]/rollback/# 变更记录查询 / 回滚
│   │   │   ├── llm-configs/ + [id]/test/# LLM 多 provider 配置 CRUD + 连接测试（requireAdmin）
│   │   │   ├── logs/[id]/verdict/       # 日志误报/漏报研判标记
│   │   │   └── admin/system-logs/       # 系统级日志查询（requireAdmin，level/category/q 过滤+分页）
│   │   ├── page.tsx                     # 仪表盘
│   │   ├── apps|rules|logs|audit|chat|settings|system-logs/page.tsx
│   ├── lib/
│   │   ├── gateway/server.ts            # WAF 网关（一体化反代 + /__waf/inspect 外置检测端点，5100）
│   │   ├── demo-shop/server.ts          # 独立演示业务站点/下游上游（端口 WAF_DEMO_PORT=5200）
│   │   ├── waf/
│   │   │   ├── crs-parser.ts            # CRS .conf 解析器（import-crs.mjs 的 TS 忠实移植，供上游同步复用）
│   │   │   ├── crs-sync.ts              # CRS 上游同步：版本查询/包下载解析/按 rule_id diff 合并/词表刷新
│   │   │   ├── parser.ts                # SecRule 语法解析（含 SecAction/SecDefaultAction/SecMarker/setvar/skipAfter）
│   │   │   ├── operators.ts             # 操作符（含 @pmFromFile/@validateByteRange）与 t: 转换函数
│   │   │   ├── engine.ts                # 变量求值、TX 宏展开、setvar 执行、规则链评估、异常评分
│   │   │   ├── store.ts                 # DB 规则加载 + 15s 编译缓存（defaultAction 聚合、(phase,sort_order) 排序）
│   │   │   ├── seed.ts                  # 内置规则集（含 CRS 原版集）/演示应用种子（SEED_VERSION 版本化幂等 upsert）
│   │   │   ├── block-page.ts            # 403 拦截页
│   │   │   ├── log.ts                   # 访问/拦截日志写入
│   │   │   └── types.ts
│   │   ├── ai/
│   │   │   ├── tools.ts                 # AI 工具注册表（11 读 + 10 写，写操作快照+回滚）
│   │   │   └── orchestrator.ts          # tool_call 协议编排、确认挂起、SSE 事件流
│   │   ├── llm.ts                       # LLMClient 工厂 + sseResponse 工具
│   │   ├── llm/provider.ts              # 多 provider 调用层（coze-default/openai-compatible/anthropic）+ logAiCall 日志
│   │   ├── system-log.ts                # 系统级日志写入（writeSystemLog/sysLog.debug/info/warn/error）
│   │   └── i18n/                        # 多语言：zh-CN.ts(基线/类型源) + en-US.ts(同构) + index.tsx(Provider/useI18n, localStorage 持久化)
│   └── storage/database/shared/schema.ts# Drizzle 表结构（改动后 coze-coding-ai db upgrade）
├── crs-data/                            # CRS 4.28.0 原版资源：crs-rules.json（321 条种子）+ 25 个 .data 文件
├── scripts/import-crs.mjs               # CRS tarball → crs-data 收录工具（可重跑）
├── DESIGN.md                            # 视觉设计规范（暗色 SOC 风格）
```

## 核心机制

- **三服务拓扑**（同一进程，`src/server.ts` 启动）：
  - 管理后台 `DEPLOY_RUN_PORT=5000`（Next.js，仅管理功能，不承载业务流量）
  - WAF 网关 `WAF_GATEWAY_PORT=5100`（一体化：检测 + 反代；业务流量入口）
  - 演示下游 `WAF_DEMO_PORT=5200`（独立业务站点，仅作上游，不应直接对外）
  - 公网映射：沙箱按 `<id>-<port>.dev.coze.site` 暴露各端口；拓扑见 `GET /api/system/info`。
- **流量接入**：网关按两级匹配定位应用——① `Host` 头命中 `protected_apps.domain`（生产语义，业务域名 CNAME 到网关）；② 首段路径命中 `slug`（沙箱预览语义，剥前缀后反代）。代理到 `upstream_url`。
- **检测流程**：网关构造 WafRequestContext → `loadCompiledRules`（15s 缓存）→ `evaluateRequest` → 阻断（403 拦截页）/ 检测放行 / 放行，全程写 `waf_logs`。路由/上下文构造/规则评估已抽为复用函数（`resolveRouteFromParts`/`buildWafContext`/`evaluateWithRules`），一体化代理与 `/__waf/inspect` 共用。
- **规则模式**：应用 `mode=protection` 拦截、`detection` 仅记录；规则 `action=block|log`。
- **ModSecurity 兼容引擎（CRS 异常评分模型）**：规则按 `(phase, sort_order)` 稳定排序执行；支持 TX 变量（请求级，`%{tx.xxx}` 宏展开，**键统一小写 tx. 前缀**）、`setvar`（set/inc/dec，含 `&TX` 计数语义）、`capture` 捕获组写回 tx.0-9、SecAction 恒匹配、SecDefaultAction（未显式 deny 的 block 仅计分不拦截，显式 deny 必拦）、`skipAfter`+SecMarker 锚点跳转。CRS 语义：901 初始化阈值/分值 → 9xx 攻击规则 block+setvar 按 PL 记分 → 949 汇总 `blocking_inbound_anomaly_score` 超阈值 deny。
- **RLS**：全部表已启用 RLS（无 anon 策略），仅服务端 service role 访问，禁止前端直连 DB。
- **配置热生效**：管理端变更应用/规则/规则集/设置后，API 路由经 `src/lib/waf/reload.ts` 回环调用网关 `POST /__waf/reload`，即时失效网关进程内三层缓存（应用目录/规则编译/平台设置，`store.ts` 各带 15s TTL 兜底最终一致）。网关每请求经 `loadAppDirectory` 路由、`loadWafSettings` 读取引擎总开关（`engine_mode=off` 时旁路检测仅代理+记录）。
- **内部端点鉴权**：`/__waf/inspect`、`/__waf/reload` 由 `isInternalAuthorized` 把关——配置 `WAF_INTERNAL_TOKEN` 时校验 `X-WAF-Internal-Token` 请求头（compose 双服务跨容器调用），未配置时仅允许回环。

## 认证与用户体系（T2 角色分级）

- **方案**：Supabase Auth（邮箱+密码，`external_email_enabled=true`、**`disable_signup=true` 注册已关闭**）+ 业务侧 `user_profiles`（role=admin/analyst、status=active/disabled、last_login_at）+ `security_logs`（认证与账号管理审计）。
- **登录态**：前端 Supabase session（`sb-*-auth-token` localStorage 键）的 access_token 放 `x-session` header；`src/lib/auth/client.tsx` AuthProvider 全局 fetch 拦截自动注入并对 `/api/` 的 401 跳 `/login`。
- **API 鉴权**：`src/proxy.ts`（Next 16 proxy 约定，导出 `proxy` 函数，**nodejs runtime**）统一拦截 `/api/*`——公开路径仅 `/api/supabase-config`、`/api/auth/*`；其余经 `guard.ts resolveAuth` 验证 token+profile（15s 内存缓存），无效返回 401。`/api/admin/*` 路由内 `requireAdmin` 二次校验（403）。
- **会话同步**：`POST /api/auth/session` 验证 token → upsert user_profiles → 记 login_success → 返回 profile；status=disabled 返回 403。
- **初始管理员**：`src/lib/auth/dev-seed.ts` 的 `ensureAuthAccounts` 启动时执行——无任何用户时创建初始管理员（DEV 用 dev_admin@coze.dev、PROD 用 admin@neoaiwaf.local），**密码强随机生成仅打印一次到 app.log**；DEV 环境另建 dev_user@coze.dev(analyst) 测试账号。
- **用户管理**（注册关闭的唯一入人口）：`POST /api/admin/users`（email/full_name/role，密码留空自动生成一次性随机密码随响应返回，记 user_create）、`GET`、`PATCH /[id]`（role/status，禁止操作自己）；`GET /api/admin/security-logs`（event/q/分页）。前端 `/users`（含新建用户对话框+一次性密码展示）、`/security-logs` 页（导航仅 admin 可见）。
- **登录页**：`/login`（仅登录表单、Shield 品牌图标、右上角语言切换）；AppShell 对 `/login` 直通渲染，其余页面守卫（无会话跳 /login）。

## AI 工具体系（chat 助手）

- **协议**：提示词约定模型输出 ```tool_call JSON 块；`orchestrator.ts` 解析执行，读工具自动回注（限轮次），最终 stream 回答；SSE 事件类型 `session/delta/tool/confirmation_required/done/error`。
- **会话持久化**：`chat_sessions` + `chat_messages`（级联删除，RLS）经 `src/lib/ai/chat-store.ts` 访问；`POST /api/chat` 协议为 `{session_id?, message}`——无 session_id 自动建会话（标题=首条消息截断），上下文从 DB 加载（最近 30 条），user/assistant 最终文本落库（confirmation 挂起轮不落 assistant，confirm 后补落）；`chat/sessions` REST 提供列表/详情/删除；前端 chat 页左侧会话栏（移动端 Sheet 抽屉）。
- **会话保留**：`chat_retention_days` 设置（默认 7，0=永久），`listSessions`/`chat POST` 惰性清理过期会话；设置页「AI 会话保留」卡片。
- **AI 规则归集**：`create_rule` 写工具的 `ruleset_id` 可选——缺省时 `resolveAiRuleSetId()` 自动归集到 source='ai' 的「AI Generated Rules」集（不存在则创建、draft 自动激活）；name 缺省统一命名 `AI-<rule_id>`；规则 id 建议 1000000-1999999 号段（提示词约定）；规则页表格含创建时间列 + AI 集内规则显示 AI 徽标。
- **工具注册表**（`src/lib/ai/tools.ts`）：读 11 个（query_logs/get_log/get_stats/list_apps/get_app/list_rulesets/list_rules/get_rule/get_settings/get_llm_configs/list_changes）+ 写 10 个（create_rule/update_rule/delete_rule/create_app/update_app/delete_app/update_setting/mark_log/save_audit_report/rollback_change）。
- **写操作确认流**：写工具不直接执行——发 `confirmation_required` 事件挂起（确认项存内存 Map，重启失效）→ 前端确认卡片 → `POST /api/chat/confirm`（可带 session_id 落库总结）执行 → `change_logs` 记录 before/after 快照 → `triggerGatewayReload` 热生效。
- **回滚**：`POST /api/changes/[id]/rollback` 按快照反向操作（恢复/重建/删除），原记录标 `rolled_back` 并新增一条 rollback 记录。
- **LLM 配置**：`llm_configs` 表多 provider（coze-default/openai-compatible/anthropic），`provider.ts` 的 `resolveActiveConfig()` 取 is_default+enabled 配置（带缓存，`invalidateLLMConfigCache` 失效）；api_key 返回时脱敏（api_key_masked/has_api_key）。设置页卡片管理 + 连接测试。
- **AI 参数边界（全局 + 模型分层）**：
  - **连接参数**（仅模型配置）：provider/base_url/api_key/model。
  - **编排参数**（仅全局 `waf_settings`，与模型无关）：`ai_max_tool_rounds`(8)/`ai_context_messages`(30)/`ai_system_prompt`（空=内置）。
  - **生成参数分层**（优先级高→低）：模型配置 `extra_params` 同名参数 > 模型配置 `temperature`/`max_tokens`（留空继承）> 全局 `ai_temperature`(0.3)/`ai_max_tokens`(4096)。合并在 `provider.ts` 的 `chatInvoke`/`chatStream`（`active.x ?? params.x`），orchestrator 与 audit/generate-rule 均走 provider 层，无绕过。
  - **模型专属参数**（仅模型配置，无全局兜底）：`reasoning_effort`（none/minimal/low/medium/high/xhigh，空=模型默认不发送）——仅对推理模型（`supportsReasoningEffort`：o 系列/GPT-5）发送，非推理模型自动忽略防 400；`extra_params.reasoning_effort` 显式设置时优先。reasoning tokens 计入输出 token，推理模型需预留足够 max_tokens。Anthropic 无对应档位，extended thinking 走 `extra_params.thinking` 手动配置。
  - 所有 AI 功能（chat 编排、规则生成、审计）统一走 `provider.ts`，自动获得多 provider + logAiCall 日志；任务级温度偏好（generate-rule 0.4 / audit 0.3）仅作调用方兜底传入。
- **审计合并**：审计报告生成已并入 chat prompt 模板（前端模板按钮/`/chat?prompt=` 自动发送），`save_audit_report` 写工具落库；`/api/ai/audit` 旧流式路由保留兼容。

## 系统级日志

- **表结构**：`system_logs`（id/level/category/message/metadata jsonb/created_at），RLS 已启用。
- **写入**：`src/lib/system-log.ts` — `sysLog.debug/info/warn/error(category, message, metadata?)` 通用写入 + `logAiCall()` 记录 LLM 调用（provider/model/请求摘要/响应/延迟/usage/error/stream）。
- **AI 调用日志**：`provider.ts` 的 `chatInvoke`/`chatStream` 包装 `logAiCall`，记录每次 LLM 请求与响应摘要；`orchestrator.ts` 工具执行 `sysLog.info`。
- **查询**：`GET /api/admin/system-logs`（requireAdmin，level/category/q 过滤 + 分页）；前端 `/system-logs` 页（侧边导航 admin 可见）。

## 日志研判闭环

- `waf_logs` 增加 `verdict`（false_positive/false_negative/confirmed）/`verdict_note`/`verdict_at`/`verdict_by` 列；日志页行内标记 + 详情抽屉「研判处置」+「移交 AI」按钮（跳 `/chat?prompt=` 携带上下文，由 AI 用规则写工具压制误报/补漏报覆盖）。

## 应用级访问控制与 Nginx 功能替代（替代 legacy nginx 层）

让 WAF 后面的 HTTP 应用不再需要独立 nginx 适配层。五项 jsonb 配置存储于 `protected_apps`，经 `triggerGatewayReload` 热生效。

### 执行链顺序（一体化模式与 inspect 共用 `evaluateAccessDeny`）

1. `resolveRoute`（域名/slug 匹配应用）
2. `resolveClientIp`（按 `real_ip_header` 还原，含 `::ffff:` IPv4-mapped 归一化）
3. **维护模式** → 503 拦截页（`maintenance.enabled`）
4. **IP ACL** → 403（`ip_acl.deny` 优先匹配，`allow` 非空时白名单语义；IPv4 CIDR 精确匹配，IPv6 段粒度前缀）
5. **Basic Auth** → 401 + `WWW-Authenticate`（`basic_auth.enabled`，bcrypt 哈希，密码留空表示沿用已存哈希）
6. **WAF 引擎检测**（CRS 异常评分）
7. **路径路由** + **Header 改写** + **日志过滤** → 转发上游

### 路径路由（`app_routes` 表）

- `POST/PUT /api/apps/[id]/routes` 全量替换（requireAdmin），`GET` 列表。
- 匹配语义：最长前缀段边界匹配（`/api` 命中 `/api/x` 不命中 `/apix`）+ `priority` tiebreak；未命中走应用默认 `upstream_url`。
- `rewrite_prefix`：`"/"` 表剥离前缀，空值表不重写。inspect 返回完整 `upstream_url`（含重写后路径+query），Lua `proxy_pass $waf_upstream` 零改动。

### Header 改写（`header_ops` jsonb）

- `request_set`/`response_set`（键值设值）、`request_remove`/`response_remove`（数组删值）。
- 高危 header 黑名单：`normalizeHeaderOps` 拒绝 host/content-length/connection/transfer-encoding。
- 一体化模式：请求头在 `forwardHeaders` 阶段执行 set/remove；响应头在 `fetch` 返回后执行。
- inspect 模式：返回 `request_headers_set/remove` + `response_headers_set/remove`；Lua access 阶段 `ngx.req.set_header` 执行请求头，`header_filter_by_lua_block`（`waf_proxy.inc`）执行响应头。

### 日志记录配置（`log_config` jsonb）

- `headers`：`all`（全量记录）/ `none`（不记录）/ `list`（仅 `header_list` 指定头）。
- `mask_headers`：敏感头遮罩为 `***`（默认 authorization/cookie/x-api-key/proxy-authorization）。
- `log_body`：是否记录请求体（截断 4KB）。
- `applyLogConfig()`（`access.ts`）统一过滤 + 遮罩 + 截断；网关所有 `writeWafLog` 调用经 `logFieldsFor()` 注入。
- `waf_logs` 表新增 `headers`(jsonb) / `request_body`(text) 列。

### 日志中心可配置列

- 日志页支持 10 列动态显隐（时间/应用/动作/级别/IP/请求/规则/研判/状态码/耗时）。
- 配置持久化于 `localStorage`（`neoaiwaf-log-cols`），默认显示 8 列。
- 日志列表关联 `protected_apps` 输出 `app_name`/`app_slug`；详情抽屉展示 headers（小表格）与 request_body（pre 块）。

### 关键文件

- `src/lib/waf/access.ts` — 路由匹配/IP ACL/Basic Auth/日志过滤 + 15s 缓存（`loadAppRoutes`/`invalidateAppRoutesCache`）。
- `src/lib/gateway/server.ts` — `evaluateAccessDeny`（维护→ACL→Auth）、`resolveProxyTarget`（路由+重写）、`normalizeMappedIp`、一体化与 inspect 双路径。
- `src/app/api/apps/access-config.ts` — 五项配置归一化（含 bcrypt 哈希、高危 header 防护）。
- `src/app/api/apps/serialize.ts` — 序列化输出（basic_auth 脱敏只返 username+has_password）。
- `src/app/apps/app-access-form.tsx` — 前端五 Tab 编辑器（基本/路由/访问控制/Header/日志）。
- `docker/gateway/lua/waf_access.lua` + `conf.d/waf_proxy.inc` — Lua 侧 block extra_headers + 请求/响应头改写执行。

## 高性能接入层（OpenResty，生产推荐）

- **架构**：外置检测 WAF 模式（同 SafeLine/Authelia）——OpenResty(nginx+Lua) 为唯一流量入口 80/443（TLS 终止、HTTP/2、gzip、连接复用），Lua(`docker/gateway/lua/waf_access.lua`) 在 access 阶段同步调用 Node `POST /__waf/inspect`，按 `decision` 执行：`allow/detect`→按返回的 `upstream_url` 直接代理业务上游（**流量不经 Node 转发**）；`block`→输出检测服务生成的拦截页 HTML；`no_route`/`unavailable`→404/503。
- **检测端点**：`/__waf/inspect` 接收 `{request_id, method, uri, host, headers, body, client_ip}`，恒返回 200+JSON 决策；决策写 `waf_logs`（放行/检测的 `status_code=null`，上游响应码由 nginx access log 记录）；body 上限 1MB（与 nginx `client_body_buffer_size` 对齐）。
- **真实客户端 IP**：inspect 与一体化模式共用 `resolveClientIp`（按应用 `real_ip_header` 配置从透传头 XFF/X-Real-IP/自定义头还原，含 `::ffff:` IPv4-mapped IPv6 归一化，Lua 上报的 `client_ip` 仅作 remote 兜底）——生产位于 LB/CDN 之后时必须在应用配置中将真实 IP 来源设为 `x-forwarded-for`，否则日志来源 IP 全为前置代理内网 IP。compose 模式另可配置 `WAF_REAL_IP_FROM`（逗号分隔信任 CIDR）让 nginx 层（`set_real_ip_from`+`real_ip_recursive`，Dockerfile CMD 启动时生成 `conf.d/00-real-ip.conf`）直接还原 `$remote_addr`，access log 与下游 XFF 链同步正确。
- **上游重写**：inspect 返回的上游地址中回环 host 按 `WAF_UPSTREAM_LOOPBACK_ALIAS` 重写（compose 中为 app 服务名，使 gateway 容器可达）。
- **fail-close**：检测服务不可达时接入层返回 502——上游路由由检测服务动态决策，无安全回退（fail-open 无意义）。
- **fail-safe 细节**：nginx `resolver 127.0.0.11`（Docker DNS，变量形式 proxy_pass 必需）；Lua 侧 resty.http 3s 超时 + keepalive 连接池。
- **产物**：`docker/gateway/Dockerfile`（openresty:alpine-fat + opm 安装 lua-resty-http）、`nginx.conf`、`conf.d/default.conf`（80/443 双 server）、`conf.d/waf_proxy.inc`（共用 location：access_by_lua + 变量 proxy_pass）、`lua/waf_access.lua`。

## 容器化部署

- **两种形态**：
  - **compose 高性能模式（推荐）**：`docker-compose.yml` 双服务——`gateway`(OpenResty，映射 80/443) + `app`(Node 三服务，5000 管理后台对外，5100/5200 容器内)。TLS 在 gateway 终止；证书由 app 容器 entrypoint 生成到共享卷 `neoaiwaf-tls`（gateway 启动时等待证书就绪）。
  - **all-in-one 单容器（简易）**：根 `Dockerfile` 直跑，Node 网关直开 80/443（`WAF_TLS_ENABLED=true` 自带 HTTPS），`docker run -d -p 80:80 -p 443:443 -p 5000:5000 --env-file .env neoaiwaf`。
- **端口**：all-in-one 容器内网关 HTTP=80、HTTPS=443（`WAF_GATEWAY_PORT`/`WAF_GATEWAY_TLS_PORT`）；compose 模式 app 容器内 5100/5200（编排覆盖），管理后台 5000。演示下游 `WAF_DEMO_ENABLED=false` 可关。
- **TLS**：证书经 `WAF_TLS_CERT_FILE`/`WAF_TLS_KEY_FILE`（/可选 `WAF_TLS_CA_FILE`）挂载，缺失时 entrypoint 自动生成自签名证书（`/app/tls`，证书生成与 TLS 启用解耦）；`WAF_TLS_REDIRECT_HTTP=true` 开启 80→443 跳转（all-in-one 模式）。沙箱开发默认不启用 TLS。
- **非 root 运行**：镜像内 `setcap cap_net_bind_service` 授权 node 绑定特权端口，进程以 `neoaiwaf` 用户运行。
- **运行**：`cp .env.example .env` 填密钥（COZE_SUPABASE_*、COZE_WORKLOAD_IDENTITY_API_KEY、COZE_INTEGRATION_MODEL_BASE_URL，可选 WAF_INTERNAL_TOKEN）→ `docker compose up -d --build`。
- 容器内 `COZE_PROJECT_ENV=PROD`（Next 生产模式）；健康检查 `GET /__waf/health`。

## 包管理规范

**仅允许使用 pnpm**。安装：`pnpm add <pkg>` / `pnpm add -D <pkg>`。

## 开发规范

### 编码规范

- TypeScript strict；禁止隐式 `any` / `as any`；错误信息统一中文。
- API 统一返回 `{success, data | error}`（见 `src/lib/api.ts` 的 `ok/fail`）。
- LLM 功能默认流式：后端 `sseResponse` + 前端 `reader.getReader()` 增量渲染；仅 `generate-rule` 因需 JSON 解析校验使用 `invoke`。

### SecRule 子集约束（ModSecurity 兼容引擎）

- 支持变量：ARGS、ARGS_NAMES、REQUEST_URI、REQUEST_FILENAME、REQUEST_BASENAME、REQUEST_LINE、REQUEST_METHOD、QUERY_STRING、REQUEST_BODY、REQUEST_HEADERS[:Name]、REQUEST_HEADERS_NAMES、REQUEST_COOKIES[:Name]、REQUEST_COOKIES_NAMES、REMOTE_ADDR、TX[:name]（含 `&TX` 计数）、XML（空集合占位）。
- 支持操作符：@rx @pm @pmFromFile（读 crs-data/*.data，带缓存）@contains @streq @beginsWith @endsWith @within @gt @ge @lt @eq @detectSQLi @detectXSS @ipMatch @validateByteRange 及 `!` 取反。
- t: 转换：none/lowercase/urlDecode/urlDecodeUni/htmlEntityDecode/removeWhitespace/compressWhitespace/cmdLine/jsDecode/removeComments/removeCommentsChar/replaceComments/normalisePath/normalisePathWin/removeNulls/cssDecode/escapeSeqDecode/utf8toUnicode。
- 动作：chain、phase、setvar（set/inc/dec）、capture、skipAfter、logdata；SecAction/SecDefaultAction/SecMarker 由 parser 识别。
- **陷阱**：pattern 内含 `"` 或 `\` 时必须按 `\\` `\"` 转义写入 SecRule 文本（parser 会反转义），否则规则解析失败被跳过。
- **TX 键大小写**：`%{tx.xxx}` 宏展开与 setvar 写入一律使用小写 tx. 前缀键，混用大小写会导致评分失效（历史 bug）。
- **CRS 收录边界**：crs-data/crs-rules.json 收录 320/351 条原版规则（91%）；含 MATCHED_VAR 引用、ctl、persistent 集合等语义偏差项已跳过（见 scripts/import-crs.mjs 输出）。
- **CRS 上游同步**：`POST /api/rulesets/[id]/sync-upstream`（admin，仅 source='crs-official' 集）——版本查询走 `releases/latest` 302 跳转解析 tag（规避 GitHub API 匿名限流；配置 `GITHUB_TOKEN` 时走 API）；下载 tag 源码归档（codeload）解压解析；按 rule_id diff：新增 insert、内容变更 update（**enabled 保留本地调整**）、上游移除 delete；同步刷新 crs-data/*.data 词表并 triggerGatewayReload。解析语义与种子完全一致（force 同版本重同步 updated=0）。前端规则页 CRS 集卡片「同步上游」按钮。

### Hydration 问题防范

- 动态数据（时间、随机 ID）仅在 client + useEffect 后渲染；禁止 head 标签，用 metadata / globals.css @import。

### 多语言（i18n）规范

- 前端文案一律走 `useI18n()` 的 `t` 对象，禁止在 JSX 中写死中文/英文。
- 新增文案 key：先加 `zh-CN.ts`（基线，Messages 类型来源），再镜像到 `en-US.ts`（同构，TS 会强制校验）；占位符用 `{name}` + `fmt()` 插值。
- 发给 LLM 的 prompt（chat 模板、日志移交）保留中文硬编码，不参与 i18n；API 后端错误信息保持中文。
- 语言切换入口在侧边导航栏顶部（AppShell LangSwitch，桌面侧边栏与移动端抽屉共用），持久化于 localStorage（`neoaiwaf-lang`），默认 zh-CN，挂载后经 useEffect 应用避免 hydration 不一致。

### 移动端响应式规范

- 布局断点：`lg` 以下隐藏固定侧边栏，使用顶部栏 + Sheet 抽屉导航（AppShell 已封装）。
- 数据表格必须包裹 `overflow-x-auto` + `min-w-*`，禁止窄屏挤压列；抽屉/弹窗宽度用 `w-full sm:w-[Npx]`。
- 多列表单/网格默认 `grid-cols-1`，`sm:` 起恢复多列；页头按钮组允许 `flex-wrap` 换行。

## 验证

- 所有检查与接口测试必须经 `test_run` 执行（自动跑 `pnpm lint --quiet` / `pnpm ts-check`）。注意：`test_run` 会把 `localhost:<任意端口>` 重写为主端口 5000，网关（5100）/下游（5200）的端口级验证需用 exec_shell 直连 `127.0.0.1:5100`。
- 关键回归用例（网关 5100 端口）：`/demo/api/products?q=1%27%20OR%20%271%27%3D%271` 应返回 403（CRS 942100 libinjection 命中）；`/demo/search?q=<script>alert(1)</script>` 应返回 403；`?q=phone` 应返回 200；`Host: demo-shop.neoaiwaf.local` 直接访问 `/api/products` 应命中域名路由。访问控制验证：Basic Auth 无凭据 401+`WWW-Authenticate`、正确凭据 200；IP ACL deny 403、allow 白名单语义；维护模式 503；路径路由段边界匹配 + rewrite_prefix 剥离；Header 改写 response_set/response_remove 生效；日志 headers 按模式记录 + 敏感头遮罩。
- 公网网关域名上发起攻击载荷会被沙箱边缘代理拦截（444），属平台行为，不代表 WAF 失效。
- **CRS 语义注意**：901 规则含无条件归零 SecAction，单步测试 949 评分会先被清零——属 CRS 正确语义，非 bug；评分链路须以完整请求（网关端到端）验证。
- **PostgREST embedding 陷阱**：`protected_apps`→`rule_sets` 无外键，select 内嵌 `rule_sets(name)` 会 400；详情查询一律两步查询（先主表再关联表）。
