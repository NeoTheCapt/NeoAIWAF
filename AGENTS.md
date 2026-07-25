# 项目上下文

Aegis WAF —— 基于 ModSecurity 规则引擎理念、以反向代理方式接入应用的 AI Web 应用防火墙平台。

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
│   │   │   ├── apps/                    # 接入应用 CRUD（含 domain 字段）
│   │   │   ├── rulesets/                # 规则集 CRUD + [id]/clone 版本克隆
│   │   │   ├── rules/                   # 规则 CRUD + rules/test 沙箱调试
│   │   │   ├── logs/ + logs/export/     # 日志查询 + CSV 导出
│   │   │   ├── stats/                   # 仪表盘聚合统计
│   │   │   ├── settings/                # 平台配置
│   │   │   ├── system/info/             # 部署拓扑（后台/网关/下游地址）
│   │   │   ├── ai/audit/                # AI 审计报告生成（SSE 流式）
│   │   │   ├── ai/generate-rule/        # AI 生成 SecRule（invoke + 解析校验）
│   │   │   ├── audit/                   # 审计报告查询/删除
│   │   │   └── chat/                    # AI 安全助手（SSE 流式）
│   │   ├── page.tsx                     # 仪表盘
│   │   ├── apps|rules|logs|audit|chat|settings/page.tsx
│   ├── lib/
│   │   ├── gateway/server.ts            # 独立 WAF 反向代理网关（端口 WAF_GATEWAY_PORT=5100）
│   │   ├── demo-shop/server.ts          # 独立演示业务站点/下游上游（端口 WAF_DEMO_PORT=5200）
│   │   ├── waf/
│   │   │   ├── parser.ts                # SecRule 语法解析（变量/操作符/动作/链式）
│   │   │   ├── operators.ts             # @rx/@pm/@detectSQLi 等操作符与 t: 转换函数
│   │   │   ├── engine.ts                # 变量求值、规则链评估、buildArgs
│   │   │   ├── store.ts                 # DB 规则加载 + 15s 编译缓存
│   │   │   ├── seed.ts                  # 内置规则集/演示应用种子（SEED_VERSION 版本化幂等 upsert）
│   │   │   ├── block-page.ts            # 403 拦截页
│   │   │   ├── log.ts                   # 访问/拦截日志写入
│   │   │   └── types.ts
│   │   ├── llm.ts                       # LLMClient 工厂 + sseResponse 工具
│   └── storage/database/shared/schema.ts# Drizzle 表结构（改动后 coze-coding-ai db upgrade）
├── DESIGN.md                            # 视觉设计规范（暗色 SOC 风格）
```

## 核心机制

- **三服务拓扑**（同一进程，`src/server.ts` 启动）：
  - 管理后台 `DEPLOY_RUN_PORT=5000`（Next.js，仅管理功能，不承载业务流量）
  - WAF 网关 `WAF_GATEWAY_PORT=5100`（独立 HTTP 服务，业务流量唯一入口）
  - 演示下游 `WAF_DEMO_PORT=5200`（独立业务站点，仅作上游，不应直接对外）
  - 公网映射：沙箱按 `<id>-<port>.dev.coze.site` 暴露各端口；拓扑见 `GET /api/system/info`。
- **流量接入**：网关按两级匹配定位应用——① `Host` 头命中 `protected_apps.domain`（生产语义，业务域名 CNAME 到网关）；② 首段路径命中 `slug`（沙箱预览语义，剥前缀后反代）。代理到 `upstream_url`。
- **检测流程**：网关构造 WafRequestContext → `loadCompiledRules`（15s 缓存）→ `evaluateRequest` → 阻断（403 拦截页）/ 检测放行 / 放行，全程写 `waf_logs`。
- **规则模式**：应用 `mode=protection` 拦截、`detection` 仅记录；规则 `action=block|log`。
- **RLS**：全部表已启用 RLS（无 anon 策略），仅服务端 service role 访问，禁止前端直连 DB。
- **配置热生效**：管理端变更应用/规则/规则集/设置后，API 路由经 `src/lib/waf/reload.ts` 回环调用网关 `POST /__waf/reload`（仅 127.0.0.1 可调用），即时失效网关进程内三层缓存（应用目录/规则编译/平台设置，`store.ts` 各带 15s TTL 兜底最终一致）。网关每请求经 `loadAppDirectory` 路由、`loadWafSettings` 读取引擎总开关（`engine_mode=off` 时旁路检测仅代理+记录）。

## 容器化部署

- **产物**：`Dockerfile`（三阶段：deps → builder → runner）、`docker/entrypoint.sh`、`docker-compose.yml`、`.env.example`、`.dockerignore`。
- **端口**：容器内网关 HTTP=80、HTTPS=443（`WAF_GATEWAY_PORT`/`WAF_GATEWAY_TLS_PORT`），管理后台 5000，演示下游 5200（回环不对外，`WAF_DEMO_ENABLED=false` 可关）。EXPOSE 80/443/5000。
- **TLS**：`WAF_TLS_ENABLED=true` 时网关并行 HTTPS 监听；证书经 `WAF_TLS_CERT_FILE`/`WAF_TLS_KEY_FILE`（/可选 `WAF_TLS_CA_FILE`）挂载，缺失时 entrypoint 自动生成自签名证书（`/app/tls`，可挂卷持久化）；`WAF_TLS_REDIRECT_HTTP=true` 开启 80→443 跳转。沙箱开发默认不启用 TLS。
- **非 root 运行**：镜像内 `setcap cap_net_bind_service` 授权 node 绑定特权端口，进程以 `aegis` 用户运行。
- **运行**：`cp .env.example .env` 填密钥（COZE_SUPABASE_*、COZE_WORKLOAD_IDENTITY_API_KEY、COZE_INTEGRATION_MODEL_BASE_URL）→ `docker compose up -d --build` 或 `docker build -t aegis-waf . && docker run -d -p 80:80 -p 443:443 -p 5000:5000 --env-file .env aegis-waf`。
- 容器内 `COZE_PROJECT_ENV=PROD`（Next 生产模式）；健康检查 `GET /__waf/health`。

## 包管理规范

**仅允许使用 pnpm**。安装：`pnpm add <pkg>` / `pnpm add -D <pkg>`。

## 开发规范

### 编码规范

- TypeScript strict；禁止隐式 `any` / `as any`；错误信息统一中文。
- API 统一返回 `{success, data | error}`（见 `src/lib/api.ts` 的 `ok/fail`）。
- LLM 功能默认流式：后端 `sseResponse` + 前端 `reader.getReader()` 增量渲染；仅 `generate-rule` 因需 JSON 解析校验使用 `invoke`。

### SecRule 子集约束

- 支持变量：ARGS、ARGS_NAMES、REQUEST_URI、REQUEST_FILENAME、REQUEST_METHOD、QUERY_STRING、REQUEST_BODY、REQUEST_HEADERS[:Name]、REQUEST_COOKIES[:Name]、REMOTE_ADDR。
- 支持操作符：@rx @pm @contains @streq @beginsWith @endsWith @within @gt @ge @lt @eq @detectSQLi @detectXSS @ipMatch 及 `!` 取反；支持 chain、phase、t: 转换（none/lowercase/urlDecode/urlDecodeUni/htmlEntityDecode/removeWhitespace/compressWhitespace）。
- **陷阱**：pattern 内含 `"` 或 `\` 时必须按 `\\` `\"` 转义写入 SecRule 文本（parser 会反转义），否则规则解析失败被跳过。

### Hydration 问题防范

- 动态数据（时间、随机 ID）仅在 client + useEffect 后渲染；禁止 head 标签，用 metadata / globals.css @import。

## 验证

- 所有检查与接口测试必须经 `test_run` 执行（自动跑 `pnpm lint --quiet` / `pnpm ts-check`）。注意：`test_run` 会把 `localhost:<任意端口>` 重写为主端口 5000，网关（5100）/下游（5200）的端口级验证需用 exec_shell 直连 `127.0.0.1:5100`。
- 关键回归用例（网关 5100 端口）：`/demo/api/products?q=1%27%20OR%20%271%27%3D%271` 应返回 403；`?q=phone` 应返回 200；`Host: demo-shop.aegis.local` 直接访问 `/api/products` 应命中域名路由。
- 公网网关域名上发起攻击载荷会被沙箱边缘代理拦截（444），属平台行为，不代表 WAF 失效。
