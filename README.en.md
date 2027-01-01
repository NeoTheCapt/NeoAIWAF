# NeoAIWAF

> An AI-powered Web Application Firewall platform — built on a ModSecurity-compatible engine (CRS anomaly-scoring model) with official OWASP CRS 4.28.0 rules, onboarded as a reverse proxy, and operated through an AI security assistant for rule operations, log triage and audit reporting.

[中文](README.md) | English

---

## Key Features

### Detection Engine (ModSecurity-Compatible)

- **SecRule-compatible engine**: TX variables, `%{tx.xxx}` macro expansion, `setvar` (set/inc/dec, `&TX` counting), `capture` groups, SecAction / SecDefaultAction / SecMarker, `skipAfter` anchors, chained rules
- **CRS anomaly scoring** uses the configured Paranoia Level. The 901 rules initialize scoring, the 9xx rules add points, and the 949 rules flag requests at or above the inbound threshold. Defaults are level 1 and 5 points.
- **OWASP CRS 4.28.0** includes 320 rules and 21 `.data` word lists. Sync preserves the platform default action and each existing rule's enabled state. The engine supports a subset of the PCRE syntax used by the bundled rules.
- Operators: `@rx @pm @pmFromFile @contains @streq @beginsWith @endsWith @within @gt @ge @lt @eq @detectSQLi @detectXSS @ipMatch @validateByteRange`, plus 20 `t:` transformations

### Onboarding & Topology

- **Three-service topology** (single process): admin console `5000` / WAF gateway `5100` (inspection + reverse proxy) / demo upstream `5200`
- Two-level routing: `Host` header → app domain (production, CNAME to gateway); first path segment → slug (preview)
- Global `on` respects the application mode. Applications in `protection` enforce rule decisions and those in `detection` log alerts only. Global `detection` makes all rules alert-only across applications. Global `off` skips rule evaluation. Maintenance mode, IP access control and Basic Auth remain active in every mode.
- Enable WebSockets per application. The gateway applies access controls and rules during the handshake. Subsequent frames are outside HTTP inspection.
- The Node gateway forwards binary and chunked uploads intact. It skips body inspection above the application limit and continues checking other request fields. OpenResty submits at most 1 MiB of body data and returns 431 for requests with more than 100 headers.
- Hot reload: admin changes invalidate gateway caches via `POST /__waf/reload` (15s TTL as fallback)

### AI Security Assistant

- Replies continue when you switch console pages or chats in the same tab. Return to a chat to see progress, finish a draft or review a pending action. Log handoffs and audit requests each open a new chat.
- After a page reload, the assistant uses the chat ID remembered for your account in that tab to load saved messages. Reloading cannot restore an in-progress reply, an unsent draft or a pending approval card.
- If you leave the Rules page, return to the same rule set and reopen **AI Generate** to see progress and candidate rules.
- Analysts and administrators can use 10 read tools. Administrators have 10 additional write tools for applications, rules, settings, verdicts, report archiving and rollback.
- Text streams over SSE. Tool calls must occupy the entire reply. The initiating administrator must approve each write in the original session. Each approval can be used once. Pending approvals expire after 10 minutes or a process restart. Use session affinity with multiple instances.
- Administrators can roll back changes from `change_logs` snapshots. Review conflicts before retrying. Rollback records cannot themselves be rolled back. Older snapshots can only restore application routes they recorded.
- Operators can mark false positives and missed detections and send a log ID to the assistant. The log list refreshes and prompts for review if someone else has updated the verdict.
- Disabling `ai_audit_enabled` turns off the audit and rule generation endpoints, related templates, AI writes to rule text and report archiving. Chat and read tools remain available. Archiving and deleting reports requires an administrator.

### Custom LLM Configuration

- Supports the built-in model, OpenAI-compatible services and Anthropic. API responses mask keys. Per-model settings take precedence over global generation defaults. OpenAI-compatible requests select `max_tokens` or `max_completion_tokens` for the model.
- Multiple configs, default switching, enable toggle, connection testing

### Application-Level Access Control

- **Maintenance mode**: one-click maintenance page (503) with custom message
- **IP ACL**: IPv4/IPv6 CIDR allow/deny lists with whitelist/blacklist semantics
- **Basic Auth**: bcrypt-hashed credentials, multiple accounts supported
- **Path routing**: longest-prefix segment-boundary matching + `rewrite_prefix`, priority-based upstream dispatch
- **Header rewriting**: request/response header set/remove with high-risk header blacklist
- **Log recording** supports all, selected or no request headers. Authentication, cookie and session headers are always masked. Applications can mask additional headers. Review the sensitivity of request data before enabling truncated body logging.

### GeoIP Geolocation

- Integrated MaxMind GeoLite2 City database for automatic client IP geolocation in logs
- Administrators can upload a City `.mmdb` file up to 100 MiB or download it with a MaxMind account ID and license key. Optionally inject `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` at runtime. See [MaxMind database updates](https://dev.maxmind.com/geoip/updating-databases/).
- The default path is `data/geoip/GeoLite2-City.mmdb`. Compose uses the `neoaiwaf-geoip` volume. Mount `/app/data/geoip` in standalone containers. If you set `WAF_GEOIP_DB_PATH`, make its parent directory writable. Failed validation leaves the previous database in place.
- Configurable GeoIP column in the log center

### UI & Experience

- Dark SOC command-center aesthetic (dark-only), information density first
- **i18n**: Simplified Chinese / English, one-click switch in the sidebar, persisted locally
- **Mobile-ready**: drawer navigation, horizontally scrollable tables, single-column forms
- **Log center**: 10 configurable columns (localStorage persisted), inline verdict marking, detail drawer, refresh button

### Production Deployment

- **Compose high-performance mode (recommended)**: OpenResty (nginx+Lua) as the sole 80/443 entry; the Lua access phase synchronously calls `/__waf/inspect`; allowed traffic proxies straight to the upstream without Node forwarding
- **All-in-one container**: the Node gateway serves 80/443 directly with built-in HTTPS (self-signed certs auto-generated if missing)
- Non-root runtime, fail-close edge, health check `GET /__waf/health`

---

## Screenshots

### Security Posture (Dashboard)

![Dashboard](docs/screenshots/dashboard.png)

### Application Onboarding

![Apps](docs/screenshots/apps.png)

### Rule Management

![Rules](docs/screenshots/rules.png)

### Log Center

![Logs](docs/screenshots/logs.png)

### AI Security Assistant

![AI Assistant](docs/screenshots/chat.png)

### AI Audit

![Audit](docs/screenshots/audit.png)

### System Settings

![Settings](docs/screenshots/settings.png)

### User Management

![Users](docs/screenshots/users.png)

### Security Logs

![Security Logs](docs/screenshots/security-logs.png)

---

## Agent integration with MCP

Run `pnpm mcp:build` and launch the standalone `dist/mcp/stdio.cjs` with Node.js. The server connects to your console over HTTPS or local loopback and starts in read-only mode. Its 62 tools cover onboarding, route previews, rule debugging, log triage, AI sessions, audit reports, settings, and account management.

Provide `NEOAIWAF_URL` and `NEOAIWAF_SESSION` through the host environment. Writes require `NEOAIWAF_MCP_WRITE=true` and a client that requests explicit approval through MCP forms. See the [setup guide, Codex configuration and permissions matrix](docs/mcp.md) in Chinese.

---

## Quick Start

### Environment Variables

```bash
cp .env.example .env
# Required: COZE_SUPABASE_URL / COZE_SUPABASE_SERVICE_ROLE_KEY and other DB credentials
# Optional: WAF_INTERNAL_TOKEN (internal endpoint auth), WAF_DEMO_ENABLED=false (disable demo site)
```

### Development (Sandbox)

```bash
coze dev        # install deps and start (Next console 5000 + gateway 5100 + demo 5200)
```

Open `http://localhost:5000`. Seeded by default:

- **OWASP CRS 4.28.0 rule set** (default) and the NeoAIWAF curated rule set
- Demo app `demo-shop`: browse `http://localhost:5100/demo/` through the gateway

### Regression Checks (Gateway 5100)

```bash
# SQLi should return 403 (CRS 942100 libinjection)
curl "http://127.0.0.1:5100/demo/api/products?q=1%27%20OR%20%271%27%3D%271"
# XSS should return 403
curl "http://127.0.0.1:5100/demo/search?q=<script>alert(1)</script>"
# Benign traffic should return 200
curl "http://127.0.0.1:5100/demo/api/products?q=phone"
# Host-based domain routing
curl -H "Host: demo-shop.neoaiwaf.local" "http://127.0.0.1:5100/api/products"
```

### Docker Deployment

```bash
# Compose high-performance mode (OpenResty edge + Node services)
docker compose up -d --build

# Or all-in-one container
docker build -t neoaiwaf .
docker run -d -p 80:80 -p 443:443 -p 5000:5000 --env-file .env neoaiwaf
```

### Upgrade checks

Review alerts in global `detection` mode in staging before enforcing rules. Regex compatibility and scoring fixes can change the matches for existing rules. If an earlier sync removed default action `900001`, an administrator can force a resync of the affected official rule set and verify its scores and actions.

Restoring applications and their routes involves multiple database writes. If the process exits during rollback, review the `rolling_back` records, application status and routes before proceeding.

### Console image endpoint

The console disables Next.js server-side image optimization and allows no remote image sources. Rebuild the image and replace every console instance, including those mounted under application slugs. Reloading gateway settings leaves the Next.js build unchanged.

After deployment, check both `/_next/image` on the console and each mounted path, such as `/console/_next/image`. Anonymous requests should return 401. Requests with a valid session should reach Next.js and return 404. The login page and assets under `/_next/static/` should still load. Avoid blocking the same path for unrelated applications on a shared gateway.

---

## Directory Structure

```
├── src/
│   ├── server.ts                  # Process entry (Next console + WAF gateway + demo site)
│   ├── app/                       # Admin console (Next.js App Router)
│   │   ├── api/                   # REST: apps/rules/rulesets/logs/stats/settings/audit/
│   │   │                          # chat/changes/llm-configs/system/ai
│   │   └── */page.tsx             # Dashboard/Apps/Rules/Logs/Audit/Assistant/Settings
│   ├── mcp/                       # Agent stdio server, tools, authorization and approvals
│   ├── lib/
│   │   ├── gateway/               # WAF gateway (all-in-one proxy + /__waf/inspect)
│   │   ├── waf/                   # Engine: parser/operators/engine/store/seed/block-page/log
│   │   ├── ai/                    # AI tool registry + orchestrator (tool_call protocol/SSE)
│   │   ├── llm/                   # Multi-provider LLM layer
│   │   ├── i18n/                  # i18n (zh-CN/en-US packs + Provider)
│   │   └── demo-shop/             # Demo business site
│   └── storage/database/shared/   # Drizzle schema (run coze-coding-ai db upgrade after changes)
├── crs-data/                      # CRS 4.28.0 assets: crs-rules.json + 21 .data files
├── scripts/import-crs.mjs         # CRS tarball → crs-data importer (re-runnable)
├── docker/gateway/                # OpenResty edge (Dockerfile/nginx.conf/Lua)
├── AGENTS.md                      # Engineering guide (architecture/pitfalls/verification)
└── DESIGN.md                      # Visual design tokens (dark SOC style)
```

## Internationalization

- UI language: **top of the sidebar navigation**, Simplified Chinese / English, persisted in the browser
- Language packs live in `src/lib/i18n/`: `zh-CN.ts` is the baseline (type source); `en-US.ts` must stay structurally identical
- Adding copy: add the key to `zh-CN.ts` first, mirror it in `en-US.ts`, then reference it via the `t` object from `useI18n()`

## Tech Stack

Next.js 16 (App Router) · React 19 · TypeScript 5 · Tailwind CSS 4 · shadcn/ui · Drizzle + Supabase (Postgres) · OpenResty (production edge)

## License

MIT
