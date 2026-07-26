# NeoAIWAF

> AI 增强的 Web 应用防火墙平台 —— 内置 ModSecurity 兼容引擎（CRS 异常评分模型）与 OWASP CRS 4.28.0 原版规则，以反向代理方式接入业务，配合 AI 安全助手完成规则运营、日志研判与审计报告。

[English](README.en.md) | 中文

---

## 核心特性

### 防护引擎（ModSecurity 兼容）

- **SecRule 兼容引擎**：支持 TX 变量、`%{tx.xxx}` 宏展开、`setvar`（set/inc/dec、`&TX` 计数）、`capture` 捕获组、SecAction / SecDefaultAction / SecMarker、`skipAfter` 锚点跳转、规则链（chain）
- **CRS 协同检测异常评分模型**：901 初始化阈值/分值 → 9xx 攻击规则按 Paranoia Level 记分 → 949 汇总 `blocking_inbound_anomaly_score` 超阈值阻断
- **OWASP CRS 4.28.0 官方原版规则**：收录 320/351 条（91%）+ 25 个 `.data` 文件（`@pmFromFile`），零改写入库为默认规则集
- 支持操作符 `@rx @pm @pmFromFile @contains @streq @beginsWith @endsWith @within @gt @ge @lt @eq @detectSQLi @detectXSS @ipMatch @validateByteRange` 及 20 种 `t:` 转换函数

### 接入与拓扑

- **三服务拓扑**（同一进程）：管理后台 `5000` / WAF 网关 `5100`（检测 + 反代一体化）/ 演示下游 `5200`
- 两级路由：`Host` 头命中应用域名（生产语义，CNAME 接入）→ 首段路径 slug（预览语义）
- 防护模式 `protection`（命中即拦）/ 检测模式 `detection`（仅记录），引擎总开关支持全局旁路
- 配置热生效：管理端变更后经 `POST /__waf/reload` 即时失效网关缓存（15s TTL 兜底）

### AI 安全助手

- **工具化读写**（21 个工具）：11 个读工具（日志/统计/应用/规则/规则集/设置/LLM 配置/变更）+ 10 个写工具（规则与应用增删改、设置修改、日志研判、报告归档、变更回滚）
- **写操作确认**：所有写操作挂起为确认卡片，人工批准后执行；执行前后快照落 `change_logs`
- **一键回滚**：任意写操作按快照反向恢复，全程审计留痕
- **日志研判闭环**：日志中心标记误报/漏报 → 一键移交 AI → AI 压制误报或补漏报覆盖
- **审计并入助手**：安全审计报告作为内置 prompt 模板，由助手调用日志/统计工具生成并归档
- 流式输出（SSE）：打字机渲染 + 工具调用过程可视化

### LLM 自定义配置

- 多 provider：内置默认 / OpenAI 兼容 / Anthropic，支持 base_url、API Key（脱敏存储展示）、model、temperature、max_tokens、top_p、扩展 JSON 参数
- 多配置管理、默认切换、启用开关、连接测试

### 应用级访问控制

- **维护模式**：一键开启维护页（503），支持自定义提示内容
- **IP 访问控制**：IPv4/IPv6 CIDR 黑白名单，支持 allow（白名单语义）/ deny（优先匹配）
- **Basic Auth**：bcrypt 哈希存储，支持多账号
- **路径路由**：最长前缀段边界匹配 + `rewrite_prefix` 路径重写，按优先级分发到不同上游
- **Header 改写**：请求/响应头 set/remove，高危 header 黑名单防护
- **日志记录配置**：headers 记录模式（all/none/list）、敏感头遮罩、请求体截断记录

### GeoIP 地理位置

- 集成 MaxMind GeoLite2 City 数据库，日志自动解析客户端 IP 地理位置
- 支持手动上传 `.mmdb` 文件或使用 License Key 自动下载更新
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

---

## 目录结构

```
├── src/
│   ├── server.ts                  # 进程入口（Next 后台 + WAF 网关 + 演示站）
│   ├── app/                       # 管理后台（Next.js App Router）
│   │   ├── api/                   # apps/rules/rulesets/logs/stats/settings/audit/
│   │   │                          # chat/changes/llm-configs/system/ai 等 REST 接口
│   │   └── */page.tsx             # 仪表盘/应用/规则/日志/审计/AI 助手/设置
│   ├── lib/
│   │   ├── gateway/               # WAF 网关（一体化反代 + /__waf/inspect 检测端点）
│   │   ├── waf/                   # 引擎：parser/operators/engine/store/seed/block-page/log
│   │   ├── ai/                    # AI 工具注册表 + 编排器（tool_call 协议/确认挂起/SSE）
│   │   ├── llm/                   # 多 provider 调用层
│   │   ├── i18n/                  # 多语言（zh-CN/en-US 语言包 + Provider）
│   │   └── demo-shop/             # 演示业务站点
│   └── storage/database/shared/   # Drizzle schema（改动后 coze-coding-ai db upgrade）
├── crs-data/                      # CRS 4.28.0 原版资源：crs-rules.json + 25 个 .data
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
