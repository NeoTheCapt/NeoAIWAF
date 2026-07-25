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
│   ├── app/
│   │   ├── gateway/[...path]/route.ts   # 反向代理网关（全部 HTTP 方法），流量检测与拦截入口
│   │   ├── api/
│   │   │   ├── apps/                    # 接入应用 CRUD
│   │   │   ├── rulesets/                # 规则集 CRUD + [id]/clone 版本克隆
│   │   │   ├── rules/                   # 规则 CRUD + rules/test 沙箱调试
│   │   │   ├── logs/ + logs/export/     # 日志查询 + CSV 导出
│   │   │   ├── stats/                   # 仪表盘聚合统计
│   │   │   ├── settings/                # 平台配置
│   │   │   ├── ai/audit/                # AI 审计报告生成（SSE 流式）
│   │   │   ├── ai/generate-rule/        # AI 生成 SecRule（invoke + 解析校验）
│   │   │   ├── audit/                   # 审计报告查询/删除
│   │   │   ├── chat/                    # AI 安全助手（SSE 流式）
│   │   │   └── demo-app/                # 内置演示上游（验证反代链路）
│   │   ├── page.tsx                     # 仪表盘
│   │   ├── apps|rules|logs|audit|chat|settings/page.tsx
│   ├── lib/waf/
│   │   ├── parser.ts                    # SecRule 语法解析（变量/操作符/动作/链式）
│   │   ├── operators.ts                 # @rx/@pm/@detectSQLi 等操作符与 t: 转换函数
│   │   ├── engine.ts                    # 变量求值、规则链评估、buildArgs
│   │   ├── store.ts                     # DB 规则加载 + 15s 编译缓存
│   │   ├── seed.ts                      # 内置规则集/演示应用种子（SEED_VERSION 版本化重铺）
│   │   ├── log.ts                       # 访问/拦截日志写入
│   │   └── types.ts
│   ├── lib/llm.ts                       # LLMClient 工厂 + sseResponse 工具
│   └── storage/database/shared/schema.ts# Drizzle 表结构（改动后 coze-coding-ai db upgrade）
├── DESIGN.md                            # 视觉设计规范（暗色 SOC 风格）
```

## 核心机制

- **流量接入**：应用以 slug 接入 → `https://<domain>/gateway/<slug>/<path>` 代理到 `upstream_url`；`{PORT}` 占位符运行时替换为 `DEPLOY_RUN_PORT`。
- **检测流程**：网关构造 WafRequestContext → `loadCompiledRules`（15s 缓存）→ `evaluateRequest` → 阻断（403 拦截页）/ 检测放行 / 放行，全程写 `waf_logs`。
- **规则模式**：应用 `mode=protection` 拦截、`detection` 仅记录；规则 `action=block|log`。
- **RLS**：全部表已启用 RLS（无 anon 策略），仅服务端 service role 访问，禁止前端直连 DB。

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

- 所有检查与接口测试必须经 `test_run` 执行（自动跑 `pnpm lint --quiet` / `pnpm ts-check`）。
- 关键回归用例：`/gateway/demo/api/products?q=1%27%20OR%20%271%27%3D%271` 应返回 403；`?q=phone` 应返回 200。
