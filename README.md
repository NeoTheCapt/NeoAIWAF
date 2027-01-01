# NeoAIWAF

> AI 增强的 Web 应用防火墙平台 —— 内置 ModSecurity 兼容引擎（CRS 异常评分模型）与 OWASP CRS 4.28.0 原版规则，以反向代理方式接入业务，配合 AI 安全助手完成规则运营、日志研判与审计报告。

[English](README.en.md) | 中文

---

## 核心特性

### 防护引擎（ModSecurity 兼容）

- **SecRule 兼容引擎**：支持 TX 变量、`%{tx.xxx}` 宏展开、`setvar`（set/inc/dec、`&TX` 计数）、`capture` 捕获组、SecAction / SecDefaultAction / SecMarker、`skipAfter` 锚点跳转、规则链（chain）
- **CRS 异常评分**按平台设置的 Paranoia Level 计算入站分数。901 初始化评分，9xx 规则累加分数，949 在总分达到或超过阈值时判定拦截。默认等级为 1，阈值为 5。
- **OWASP CRS 4.28.0** 内置 320 条规则和 21 个 `.data` 词表。同步时保留平台的默认动作和已有规则的启用状态。引擎支持随附规则使用的部分 PCRE 语法。
- 支持操作符 `@rx @pm @pmFromFile @contains @streq @beginsWith @endsWith @within @gt @ge @lt @eq @detectSQLi @detectXSS @ipMatch @validateByteRange` 及 20 种 `t:` 转换函数

### 接入与拓扑

- **三服务拓扑**（同一进程）：管理后台 `5000` / WAF 网关 `5100`（检测 + 反代一体化）/ 演示下游 `5200`
- 两级路由：`Host` 头命中应用域名（生产语义，CNAME 接入）→ 首段路径 slug（预览语义）
- 全局 `on` 按应用模式处理。应用设为 `protection` 时执行规则拦截，设为 `detection` 时仅记录告警。全局 `detection` 对所有应用仅记录规则告警，`off` 跳过规则检测。维护模式、IP 访问控制和 Basic Auth 始终生效。
- WebSocket 需按应用开启。升级握手经过访问控制和规则检查，升级后的消息帧不做 HTTP 规则检测。
- Node 网关原样转发二进制和分块上传。超过应用检测上限时，跳过请求体内容检查，仍检查其他请求字段。OpenResty 最多向检测服务提交 1 MiB 请求体，超过 100 个请求头时返回 431。
- 配置热生效：管理端变更后经 `POST /__waf/reload` 即时失效网关缓存（15s TTL 兜底）

### AI 安全助手

- 在同一标签页内切换管理页面或对话时，AI 会继续回复。返回原会话即可查看进度、继续编辑草稿或处理待确认操作。日志移交和审计生成会分别开启新会话。
- 刷新页面后，助手会根据当前账号在该标签页记住的会话 ID 重新加载已保存的消息。刷新无法恢复进行中的回复、未发送的草稿或待确认卡片。
- 离开规则管理页后，返回原规则集并重新打开「AI 生成规则」即可查看生成进度和候选规则。
- 分析师和管理员均可使用 10 个查询工具。管理员另有 10 个写工具，涵盖应用、规则、配置、研判、报告归档和变更回滚。
- 正文通过 SSE 增量显示。只有整条回复符合工具协议时才处理调用。写操作需由发起管理员在原会话内确认，每项只执行一次。确认项在进程内保留 10 分钟，重启后失效，多实例部署应保持会话亲和。
- 管理员可按 `change_logs` 快照回滚。目标已变更时需复核，回滚记录自身不能再次回滚。旧快照无法恢复未记录的应用路径路由。
- 日志中心支持标记误报和漏报，并按日志 ID 移交 AI。研判信息被其他人修改后，页面会刷新并提示复核。
- 关闭 `ai_audit_enabled` 会关闭审计和规则生成入口、对应模板、AI 写入规则原文及报告归档，普通对话和查询仍可用。报告归档和删除需要管理员权限。

### LLM 自定义配置

- 支持内置模型、OpenAI 兼容接口和 Anthropic。API 响应隐藏密钥。模型配置优先于全局生成参数，OpenAI 兼容接口按模型选择 `max_tokens` 或 `max_completion_tokens`。
- 多配置管理、默认切换、启用开关、连接测试

### 应用级访问控制

- **维护模式**：一键开启维护页（503），支持自定义提示内容
- **IP 访问控制**：IPv4/IPv6 CIDR 黑白名单，支持 allow（白名单语义）/ deny（优先匹配）
- **Basic Auth**：bcrypt 哈希存储，支持多账号
- **路径路由**：最长前缀段边界匹配 + `rewrite_prefix` 路径重写，按优先级分发到不同上游
- **Header 改写**：请求/响应头 set/remove，高危 header 黑名单防护
- **日志记录**支持全部、指定或不记录请求头。认证、Cookie、会话等敏感头始终遮罩，可额外指定要遮罩的请求头。请求体按需记录并截断，开启前请评估业务数据敏感性。

### GeoIP 地理位置

- 集成 MaxMind GeoLite2 City 数据库，日志自动解析客户端 IP 地理位置
- 管理员可上传不超过 100 MiB 的 City `.mmdb` 文件，或使用 MaxMind 账户 ID 和许可证密钥下载。可在运行时注入 `MAXMIND_ACCOUNT_ID` 与 `MAXMIND_LICENSE_KEY`，详见 [MaxMind 数据库更新说明](https://dev.maxmind.com/geoip/updating-databases/)。
- 默认写入 `data/geoip/GeoLite2-City.mmdb`。Compose 使用 `neoaiwaf-geoip` 卷。单容器可挂载 `/app/data/geoip`。使用 `WAF_GEOIP_DB_PATH` 自定义路径时，请保证父目录可写。验证失败会保留原库。
- 日志中心可配置 GeoIP 列显示

### 界面与体验

- 暗色 SOC 指挥舱风格（Dark-Only），信息密度优先
- **多语言**：简体中文 / English，侧边导航栏顶部一键切换，本地持久化
- **移动端适配**：抽屉式导航 + 表格横向滚动 + 表单单列布局
- **日志中心**：10 列可配置显隐（localStorage 持久化）、行内研判标记、详情抽屉、刷新按钮

### 生产部署

- **compose 高性能模式（推荐）**：OpenResty（nginx+Lua）为唯一流量入口 80/443，access 阶段同步调用检测端点 `/__waf/inspect`，放行流量直连上游不经 Node 转发
- **all-in-one 单容器**：Node 网关直开 80/443，自带 HTTPS（证书缺失时自动生成自签名）
- 非 root 运行、fail-close 接入层、健康检查 `GET /__waf/health`

---

## 模块截图

### 安全态势（仪表盘）

![安全态势](docs/screenshots/dashboard.png)

### 应用接入

![应用接入](docs/screenshots/apps.png)

### 规则管理

![规则管理](docs/screenshots/rules.png)

### 日志中心

![日志中心](docs/screenshots/logs.png)

### AI 安全助手

![AI 安全助手](docs/screenshots/chat.png)

### AI 审计

![AI 审计](docs/screenshots/audit.png)

### 系统设置

![系统设置](docs/screenshots/settings.png)

### 用户管理

![用户管理](docs/screenshots/users.png)

### 安全日志

![安全日志](docs/screenshots/security-logs.png)

---

## Agent 接入（MCP）

运行 `pnpm mcp:build` 生成独立的 `dist/mcp/stdio.cjs`，让 Agent 通过 `node` 启动。支持远程 HTTPS 控制台和挂载前缀，默认只读。62 个工具覆盖站点接入、路由预览、规则调试、日志研判、AI 对话和审计、设置与账号管理。

[查看 MCP 接入指南、Codex 示例和权限表](docs/mcp.md)。请通过宿主环境注入身份凭据，写操作需要用户逐次确认。

---

## 快速开始

### 环境变量

```bash
cp .env.example .env
# 必填：COZE_SUPABASE_URL / COZE_SUPABASE_SERVICE_ROLE_KEY 等数据库凭证
# 可选：WAF_INTERNAL_TOKEN（内部端点鉴权）、WAF_DEMO_ENABLED=false（关闭演示站点）
```

### 开发（沙箱）

```bash
coze dev        # 安装依赖并启动（Next 后台 5000 + 网关 5100 + 演示站 5200）
```

访问管理后台 `http://localhost:5000`，默认已内置：

- **OWASP CRS 4.28.0 规则集**（默认）与 NeoAIWAF 精选规则集
- 演示应用 `demo-shop`：通过网关访问 `http://localhost:5100/demo/` 验证检测

### 回归验证（网关 5100）

```bash
# SQLi 应 403（CRS 942100 libinjection 命中）
curl "http://127.0.0.1:5100/demo/api/products?q=1%27%20OR%20%271%27%3D%271"
# XSS 应 403
curl "http://127.0.0.1:5100/demo/search?q=<script>alert(1)</script>"
# 正常流量应 200
curl "http://127.0.0.1:5100/demo/api/products?q=phone"
# Host 域名路由
curl -H "Host: demo-shop.neoaiwaf.local" "http://127.0.0.1:5100/api/products"
```

### Docker 部署

```bash
# compose 高性能模式（OpenResty 接入层 + Node 三服务）
docker compose up -d --build

# 或 all-in-one 单容器
docker build -t neoaiwaf .
docker run -d -p 80:80 -p 443:443 -p 5000:5000 --env-file .env neoaiwaf
```

### 更新与回归

升级前可先在预发布环境使用全局 `detection` 核对命中日志。正则兼容性和异常评分修复可能改变原有规则的命中结果。若旧版本同步后缺少编号 `900001` 的默认动作，请使用管理员账号强制重新同步相应的官方规则集，再核对分数和动作。

应用及路由恢复涉及多次数据库写入。如果进程在回滚期间退出，请检查 `rolling_back` 记录、应用启用状态和关联路由，确认实际写入结果后再继续操作。

### 控制台图片入口

控制台已停用 Next.js 服务端图片优化，远程图片允许列表为空。更新时请重新构建镜像并替换所有控制台实例，包括通过应用 slug 挂载的实例。网关配置热更新不会更新 Next.js 构建产物。

部署后，分别检查控制台直连路径 `/_next/image` 和实际挂载路径（如 `/console/_next/image`）。匿名请求应返回 401，已登录请求进入 Next.js 后应返回 404。登录页和 `/_next/static/` 下的静态资源仍应正常加载。不要在共享网关上统一封禁其他业务应用的同名路径。

---

## 目录结构

```
├── src/
│   ├── server.ts                  # 进程入口（Next 后台 + WAF 网关 + 演示站）
│   ├── app/                       # 管理后台（Next.js App Router）
│   │   ├── api/                   # apps/rules/rulesets/logs/stats/settings/audit/
│   │   │                          # chat/changes/llm-configs/system/ai 等 REST 接口
│   │   └── */page.tsx             # 仪表盘/应用/规则/日志/审计/AI 助手/设置
│   ├── mcp/                       # Agent stdio 接口、工具、授权与审批
│   ├── lib/
│   │   ├── gateway/               # WAF 网关（一体化反代 + /__waf/inspect 检测端点）
│   │   ├── waf/                   # 引擎：parser/operators/engine/store/seed/block-page/log
│   │   ├── ai/                    # AI 工具注册表 + 编排器（tool_call 协议/确认挂起/SSE）
│   │   ├── llm/                   # 多 provider 调用层
│   │   ├── i18n/                  # 多语言（zh-CN/en-US 语言包 + Provider）
│   │   └── demo-shop/             # 演示业务站点
│   └── storage/database/shared/   # Drizzle schema（改动后 coze-coding-ai db upgrade）
├── crs-data/                      # CRS 4.28.0 原版资源：crs-rules.json + 21 个 .data
├── scripts/import-crs.mjs         # CRS tarball → crs-data 收录工具（可重跑）
├── docker/gateway/                # OpenResty 接入层（Dockerfile/nginx.conf/Lua）
├── AGENTS.md                      # 工程规范（架构/陷阱/验证清单）
└── DESIGN.md                      # 视觉规范（暗色 SOC 风格）
```

## 多语言

- 界面语言：**侧边导航栏顶部**，支持简体中文 / English，选择持久化于浏览器本地
- 语言包位于 `src/lib/i18n/`：`zh-CN.ts` 为基线（类型来源），`en-US.ts` 必须与之同构
- 新增文案：先在 `zh-CN.ts` 添加 key，再在 `en-US.ts` 补齐，页面通过 `useI18n()` 的 `t` 对象引用

## 技术栈

Next.js 16 (App Router) · React 19 · TypeScript 5 · Tailwind CSS 4 · shadcn/ui · Drizzle + Supabase (Postgres) · OpenResty（生产接入层）

## License

MIT
