# NeoAIWAF MCP 接入与调试

Agent 在本地启动一个 stdio 子进程。子进程使用 NeoAIWAF 管理 API，可连接本机或远程控制台，支持 `/console` 一类的挂载前缀。无需开放 MCP 端口、数据库或网关内部检测端点。一条连接只代表一个控制台用户。

## 1. 构建与连接

在仓库根目录使用 pnpm 构建。建议使用 Node.js 22 或更新版本。

```bash
pnpm install --frozen-lockfile
pnpm mcp:build
```

把 `dist/mcp/stdio.cjs` 放在运行 Agent 的机器上，程序可以独立运行。控制台也应部署同一版源码，`logs_get`、按 `request_id` 筛选和路由版本校验均依赖对应的控制台 API。Agent 的启动命令为 `node`，参数为该文件的绝对路径。开发时也可以在仓库中执行 `pnpm --silent mcp`。终端直接运行时进程会等待 stdin 上的 MCP 请求。

根据 [MCP stdio 认证约定](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)，让可信宿主通过环境变量注入登录配置。不要将口令、令牌、私钥放入命令行、聊天、MCP 参数或项目配置文件。MCP 不加载项目的 `.env`。

| 启动变量 | 用途 |
| --- | --- |
| `NEOAIWAF_URL` | 必填，管理后台的基地址，如本机 `http://127.0.0.1:5000`。远程使用 HTTPS，有挂载时包括前缀，末尾不加 `/api` |
| `NEOAIWAF_SESSION` | 方式一，注入已有用户的 Supabase access token，不带 Bearer 前缀。到期后由宿主更新并重新连接 |
| `NEOAIWAF_EMAIL`、`NEOAIWAF_PASSWORD`、`NEOAIWAF_SUPABASE_URL` | 方式二，使用专用账号。身份服务基地址须与控制台公布的地址一致，核对成功后才登录。会话只保存在内存，按需续期 |
| `NEOAIWAF_MCP_WRITE` | 默认 `false`。只有精确设置 `true` 且客户端支持表单确认时才提供写工具 |
| `NEOAIWAF_MCP_TOOLS` | 可选，逗号分隔的精确工具名。省略时按角色和写入策略开放。空项、未知名称和通配符都会导致启动失败 |

两种认证方式二选一。不要提供 Supabase service role、网关内部令牌或数据库凭据。控制台和身份服务仅允许 HTTPS，HTTP 仅允许 `127.0.0.1`、`[::1]`、`localhost`。所有请求都禁止自动跟随重定向，请直接配置最终地址。

### Codex

在 [Codex 的 MCP 配置](https://learn.chatgpt.com/docs/extend/mcp) 中添加下列条目。替换文件路径，并在宿主侧只注入所需变量。以下配置用于只读调试。

```toml
[mcp_servers.neoaiwaf]
command = "node"
args = ["/opt/neoaiwaf/stdio.cjs"]
env_vars = ["NEOAIWAF_URL", "NEOAIWAF_SESSION"]
env = { NEOAIWAF_MCP_TOOLS = "auth_status,stats,system_info,apps_list,apps_get,routes_list,routes_preview,rulesets_list,rules_list,rules_get,rules_test,logs_list,logs_get" }
startup_timeout_sec = 30
tool_timeout_sec = 330
```

需要专用账号时，将 `env_vars` 改为 `["NEOAIWAF_URL", "NEOAIWAF_EMAIL", "NEOAIWAF_PASSWORD", "NEOAIWAF_SUPABASE_URL"]`。要启用写操作，在 `env` 中加入 `NEOAIWAF_MCP_WRITE = "true"` 并按需扩展白名单。管理员需要完整工具集时可移除 `NEOAIWAF_MCP_TOOLS`。凭据引用对应的变量也要加入 `env_vars`。修改后重启 MCP 连接。

### 其他支持 stdio 的 Agent

以下示例适用于使用 `mcpServers` 结构的宿主。另在该宿主的安全环境变量设置中将认证变量传给子进程。若宿主默认不继承父进程环境，需要显式允许这些变量。

```json
{
  "mcpServers": {
    "neoaiwaf": {
      "command": "node",
      "args": ["/opt/neoaiwaf/stdio.cjs"]
    }
  }
}
```

首次连接先调用 `auth_status` 核对 `userId`、`role`、`login_mode`、`write_enabled`、`form_supported` 和 `can_write`，然后调用 `stats`。`tools/list` 返回当前连接可用的工具及参数约束。首次读取登录配置时控制台暂不可用，可以在服务恢复后再次调用。凭据已被拒绝时，核对配置并重新连接，进程不会自动重复登录。

关闭连接或调用 `auth_logout` 会取消在途查询，并尝试退出本进程登录的会话。外部注入的令牌仍由原持有者负责撤销。已提交的写入可能仍会生效，请重新查询结果。

## 2. 功能和权限

共 62 个工具。下表的基础权限适用于分析师和管理员。管理员还拥有右侧权限。所有变更、会话写入和可能产生模型费用的调用都需要开启写入并确认。控制台的页面布局、语言和列显隐属于浏览器偏好，不修改为服务端配置。

| 功能 | 基础权限 | 仅管理员 |
| --- | --- | --- |
| 连接与仪表盘 | `auth_status`、`auth_logout`、`stats`、`system_info` | |
| 应用与接入 | `apps_list`、`apps_get`、`routes_list`、`routes_preview` | `apps_create`、`apps_update`、`apps_delete`、`routes_replace` |
| 规则集与 CRS | `rulesets_list`、`rulesets_get`、`crs_latest` | `rulesets_create`、`rulesets_update`、`rulesets_clone`、`rulesets_delete`、`crs_sync` |
| 规则 | `rules_list`、`rules_get`、`rules_test`、`rules_generate` | `rules_create`、`rules_update`、`rules_delete` |
| 访问日志 | `logs_list`、`logs_get`、`logs_verdict`、`logs_handoff` | `logs_export` |
| 助手 | `chat_sessions_list`、`chat_sessions_get`、`chat_sessions_create`、`chat_send` | `chat_sessions_delete`、`chat_confirm` |
| 变更 | `changes_list` | `changes_rollback` |
| 审计报告 | `audit_list`、`audit_get`、`audit_chat` | `audit_delete`、`audit_generate` |
| 全局设置 | `settings_get` | `settings_update` |
| GeoIP | | `geoip_status`、`geoip_reload`、`geoip_download`、`geoip_upload` |
| 模型 | | `llm_list`、`llm_create`、`llm_update`、`llm_default`、`llm_test`、`llm_delete` |
| 用户与平台日志 | | `users_list`、`users_create`、`users_update`、`security_logs`、`system_logs` |

默认只读时，分析师可用 21 个工具，管理员可用 27 个。完整写入开启后分别为 28 个和 62 个。白名单可进一步缩小范围。站点、规则、规则集、平台设置和用户管理的写权限统一要求管理员。操作仍受后台原有校验和功能开关约束。

## 3. 常用工作流

- **排查站点**。先用 `apps_list` 取应用的记录 ID，调用 `apps_get` 查看配置，再用 `routes_preview` 传入 `id`、`path` 和可选的 `client_ip`。路径使用剥离 slug 后的站内路径，例如 `/api/catalog`。查看 `matched_prefix`、`rewritten_path`、`access_stage` 和 `effective_rule_mode`。预览只读取已保存的配置，未连接上游、校验口令或执行 CRS。省略 IP 时有 ACL 的站点会提示 `ip_required`。
- 用 **`apps_update` 修改站点**时只提交要修改的字段。`basic_auth`、`ip_acl`、`maintenance`、`header_ops`、`log_config` 分组整体替换，先读后改。保留已有 Basic Auth 用户的密码时省略 `password_ref`。清空自定义 Host 或真实 IP 请求头时先切换对应模式，也可以在同一次更新中切换。仅在启用 HTTPS 时提交证书材料，关闭 HTTPS 会清除原证书和私钥。
- **修改路径路由**前先调用 `routes_list`，保留返回的 `version` 和未改动的条目。`routes_replace` 的 `items` 是完整路由列表，显式传 `[]` 会清空全部路由。路径前缀和改写前缀使用站内路径，支持中文，不含查询串或片段。改写前缀留空保留原路径，填 `/` 去掉匹配部分。
- **防止覆盖并发改动**时将 `version` 作为 `expected_version` 传入，空列表的版本是 `empty`。省略时，MCP 会自动带上本连接最近读取或保存的该站点版本，最多缓存 100 个站点。没有缓存且未传版本的调用无法检查旧表单。收到 409 或保存期间出现 503 时先重新读取、核对差异，再决定是否提交。站点和路由是两次独立写入，均需回读。路由替换使用版本核对和失败回读，多实例之间没有数据库事务保证。
- **排查规则**。从 `logs_list` 的 `request_id` 筛选或 `logs_get` 的记录 `id` 定位请求。`rules_list` 按 `set_id` 过滤，`rules_get` 使用数据库记录 ID，避免混用 SecRule 的数字编号。`rules_test` 在沙箱内评估模拟输入，使用虚构数据。`rules_generate` 只返回候选项，入库需另行调用 `rules_create`。调整官方规则集前可用 `rulesets_clone` 复制草稿。
- **研判与导出**。`logs_verdict` 提交上次读取的 `verdict_at` 作为 `expected_verdict_at`，尚未研判时传 `null`。清除研判须显式提交 `verdict: null`。`logs_export` 返回脱敏的 CSV 文本，最多 5000 行，不会写入本地路径。使用 `request_id` 筛选时，`logs_list` 和 `logs_export` 会逐条核对返回的请求 ID。旧版控制台未按条件筛选时会报错。
- **AI 对话**。`chat_send` 接收 `message` 或 `template`。保留返回的 `session_id`，后续轮次带上该值。`logs_handoff` 仅用日志 ID 和研判生成提示词。`prompts/list` 和 `prompts/get` 提供 `audit`、`fp`、`situation`、`secrule` 四个页面模板。原会话表没有所有者列，MCP 只允许分析师访问该连接内创建的最近 100 个会话，管理员可以查看控制台共享历史。重连后分析师需新建会话。
- **确认与回滚**。收到 `confirmation` 时，核对 `tool`、`summary` 和 `args`。管理员在原连接用 `chat_confirm` 提交 `session_id`、`confirmation_id`、`approved`。确认仅可用一次，最迟 10 分钟过期，服务重启后失效。若提议包含敏感内容、超过参数上限或使用未支持的操作，`tool` 返回 `unavailable`，只允许明确拒绝。批准操作时，白名单还需包含对应的直接写工具。若总结中断但已有 `change_id`，先查 `changes_list`，避免重复变更。`changes_rollback` 仅适用于后台记录的可回滚 AI 变更，普通管理 API 没有通用回滚。
- **审计**。`audit_chat` 复用页面流程，先在对话中预览，再单独确认归档。`audit_generate` 经批准后调用兼容接口直接归档。范围为 `24h`、`7d` 或 `30d`。保留 `report_id`，用 `audit_get` 查全文。
- **平台配置**。`settings_update` 只提交需要修改的 `changes`。例如 `{"changes":{"engine_mode":"detection"}}` 会使所有站点的规则仅告警，维护、IP ACL 和 Basic Auth 仍生效。`llm_test` 和 `llm_default` 都使用已保存的模型记录 ID。

## 4. 凭据和本地文件引用

工具只接受别名，例如 `TEAM`。别名由大写字母开头，只能含大写字母、数字、下划线，最长 48 字符。将对应环境变量只注入受信任的 MCP 子进程。请勿把变量值发给 Agent。

| 参数 | 注入给 MCP 的变量名示例 | 说明 |
| --- | --- | --- |
| `users_create.password_ref` | `NEOAIWAF_MCP_USER_PASSWORD_TEAM` | 必填，避免向模型回传新用户密码 |
| `basic_auth.users[].password_ref` | `NEOAIWAF_MCP_BASIC_PASSWORD_TEAM` | 新用户必填，按用户名识别保留项 |
| `tls_cert_ref`、`tls_key_ref` | `NEOAIWAF_MCP_TLS_CERT_TEAM`、`NEOAIWAF_MCP_TLS_KEY_TEAM` | PEM 内容，分别提供 |
| `header_ops.request_refs[]` | `NEOAIWAF_MCP_REQUEST_HEADER_TEAM` | 形如 `{"name":"Authorization","ref":"TEAM"}`，只用于敏感请求头。值会保存在控制台的 Header 配置中并发送至相应上游，须确认控制台访问权限与所有上游均可信 |
| `llm_create.endpoint_ref`、`llm_update.endpoint_ref` | `NEOAIWAF_MCP_LLM_URL_TEAM`、`NEOAIWAF_MCP_LLM_KEY_TEAM` | 地址与凭据绑定。省略整个引用保留旧值，指定新引用但无对应密钥会清空旧密钥 |
| `geoip_download.license_key_ref` | `NEOAIWAF_MCP_GEOIP_LICENSE_TEAM` | 与 `account_id` 同时提供，均省略时使用控制台已有的下载配置 |
| `geoip_upload.file_ref` | `NEOAIWAF_MCP_GEOIP_FILE_TEAM` | 预先授权的普通 `.mmdb` 文件绝对路径，不接受符号链接，最多 100 MiB |

## 5. 安全边界与故障处理

1. 使用专用的低权限账号，每个操作人单独启动进程。权限来自控制台 `/api/auth/session`，列举、调用和审批返回后都会重新验证。不要将 stdio 转发为匿名网络服务。若 Agent 可以直接读取宿主环境或任意执行本地命令，请在独立的受限账号或容器中运行宿主并隔离凭据。
2. 运行写工具需要可信客户端支持 [MCP 表单确认](https://ts.sdk.modelcontextprotocol.io/v2/servers/elicitation.html)。每次核对站点、角色、目标和完整参数，确认状态绑定本次请求并在 120 秒内单次有效。请关闭宿主的自动批准。协议无法判断批准来自真人还是自动化客户端。
3. 白名单限制 MCP 工具入口。`chat_send`、`audit_chat` 和 `logs_handoff` 会使用平台助手自身的查询工具和已配置的模型。仅允许读取某类数据时，白名单中不要包含这些入口。配置和报告里的自由文本可能含隐私信息，日志与模型输出也可能带有误导指令。应将工具输出当作不可信数据。
4. 结构化凭据、常见认证头、已识别的敏感片段和已使用的凭据值会脱敏。原始请求体只展示可逐字段处理的 JSON 对象或数组。不要依赖自动脱敏识别所有业务敏感信息。审计摘要写入 stderr，仅记录时间、工具、用户 ID、角色、结果与耗时。按部署要求集中留存并控制访问。
5. 单进程最多同时处理 8 个请求、每分钟 240 次请求，写操作串行且不自动重试。单次工具参数最多 256 KiB，常规响应上限 4 MiB，CSV 上限 8 MiB。遇到大小限制请缩短时间范围或减小 `page_size`。AI 和同步操作可能耗时较长，宿主超时应覆盖审批和执行时间。
6. 遇到 401 时检查会话有效期和控制台地址。403 时检查账号状态、角色、功能开关与本地白名单。409 表示数据或待确认项可能已变化，应重新读取。网络中断、超时或取消后，写操作可能已经生效，先查控制台记录。

## 验证

```bash
pnpm test_run
pnpm mcp:build
NEOAIWAF_TEST_MCP_BUILD=true pnpm test_run
```

测试使用官方 SDK 客户端和本机模拟控制台逐项调用 62 个工具。日志和站点集成测试经过真实控制台代理和 Next.js 路由，模拟 Supabase 和网关重载。路由测试覆盖两个客户端先后保存、写入响应丢失、撤销写入后刷新缓存及中文路径匹配。规则调试用例会运行项目的规则沙箱。这些测试不需要生产凭据。最后一条从项目外的临时目录启动单文件构建，验证其独立运行能力。
