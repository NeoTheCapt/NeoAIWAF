# Aegis WAF

基于 ModSecurity 规则引擎理念、以反向代理方式接入应用的 **AI Web 应用防火墙（WAF）平台**。内置 SecRule 兼容检测引擎、多版本规则集管理、完整日志体系，并深度融合 AI 能力（审计报告、规则生成、安全助手）。

## 核心功能

- **反向代理接入**：业务应用按域名（Host 路由）或路径前缀接入，流量经 WAF 检测后转发上游
- **ModSecurity 兼容引擎**：自研 SecRule 子集解析与执行（变量/操作符/链式规则/转换函数），内置 OWASP 核心规则集（SQLi/XSS/LFI/RCE/RFI 等 18 条）
- **规则管理**：规则 CRUD、启用/禁用、沙箱调试，多规则集与版本克隆
- **日志管理**：拦截事件与访问日志查询、筛选、CSV 导出、仪表盘可视化
- **AI 审计报告**：对安全事件做 AI 分析与异常识别，流式生成审计报告
- **AI 规则生成**：基于威胁描述自动生成 SecRule 候选规则（语法校验后入库）
- **AI 安全助手**：流式对话，提供安全咨询与规则调试指导
- **配置热生效**：应用/规则/设置变更即时生效，无需重启网关

## 架构

```
                 ┌────────────────────────────────────────────────┐
                 │                单进程三服务                     │
 browser ───────►│  管理后台 (Next.js)              :5000         │
                 └────────────────────────────────────────────────┘
                 ┌────────────────────────────────────────────────┐
                 │  WAF 网关（检测 + 反代）          :5100 / 80/443│
   业务流量 ────►│  Host 域名路由 / slug 路径路由                 │
                 │  SecRule 引擎 ──命中──► 403 拦截页             │
                 └───────────────────────┬────────────────────────┘
                                         ▼
                 ┌────────────────────────────────────────────────┐
                 │  下游业务上游（内置演示站点 :5200，可关）        │
                 └────────────────────────────────────────────────┘
```

生产推荐形态为 **OpenResty（nginx+Lua）前置**：nginx 作为 80/443 唯一入口承担 TLS 终止与高并发接入，Lua 在 access 阶段同步调用 Node 检测端点 `/__waf/inspect`，业务流量不经 Node 转发。

## 快速开始

### 方式一：Docker Compose（生产推荐，nginx 接入层）

```bash
cp .env.example .env   # 填入 Supabase 与 LLM 密钥
docker compose up -d --build
```

- 80/443：OpenResty 接入层（业务流量入口，TLS 自动自签兜底，可挂载正式证书）
- 5000：管理后台

### 方式二：all-in-one 单容器（简易）

```bash
docker build -t aegis-waf .
docker run -d -p 80:80 -p 443:443 -p 5000:5000 --env-file .env aegis-waf
```

Node 网关直接监听 80/443（`WAF_TLS_REDIRECT_HTTP=true` 可开 80→443 跳转）。

### 方式三：本地开发

```bash
pnpm install
bash scripts/dev.sh    # 管理后台 :5000 / 网关 :5100 / 演示站点 :5200
```

## 环境变量

见 [.env.example](.env.example)。关键项：

| 变量 | 说明 |
|------|------|
| `COZE_SUPABASE_URL` / `COZE_SUPABASE_ANON_KEY` / `COZE_SUPABASE_SERVICE_ROLE_KEY` | PostgreSQL（Supabase）连接 |
| `COZE_WORKLOAD_IDENTITY_API_KEY` / `COZE_INTEGRATION_MODEL_BASE_URL` | LLM 服务接入 |
| `WAF_GATEWAY_PORT` / `WAF_GATEWAY_TLS_PORT` | 网关 HTTP/HTTPS 端口 |
| `WAF_INTERNAL_TOKEN` | 内部端点（inspect/reload）跨容器鉴权令牌 |
| `WAF_UPSTREAM_LOOPBACK_ALIAS` | compose 模式下回环上游的别名重写 |

## 技术栈

- **Framework**：Next.js 16 (App Router) + React 19 + TypeScript 5
- **UI**：shadcn/ui (Radix UI) + Tailwind CSS 4（暗色 SOC 风格）
- **数据库**：Supabase (Postgres)，全表 RLS
- **AI**：流式 SSE（审计报告 / Chatbot）
- **接入层**：OpenResty (nginx + Lua)

## 项目结构

```
src/
├── server.ts                 # 进程入口（单进程三服务）
├── app/                      # 管理后台（页面 + API 路由）
│   └── api/                  # apps/rules/rulesets/logs/stats/settings/ai/system
├── lib/
│   ├── gateway/server.ts     # WAF 网关（一体化反代 + /__waf/inspect 检测端点）
│   ├── demo-shop/server.ts   # 内置演示业务站点
│   └── waf/                  # SecRule 引擎（parser/operators/engine/store/seed）
├── storage/database/         # Drizzle schema + Supabase 客户端
docker/
├── entrypoint.sh             # all-in-one 容器入口（自签证书兜底）
└── gateway/                  # OpenResty 接入层（nginx.conf + Lua + Dockerfile）
```
