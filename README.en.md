# NeoAIWAF

> An AI-powered Web Application Firewall platform — built on a ModSecurity-compatible engine (CRS anomaly-scoring model) with official OWASP CRS 4.28.0 rules, onboarded as a reverse proxy, and operated through an AI security assistant for rule operations, log triage and audit reporting.

中文 | [English](README.en.md)

---

## Key Features

### Detection Engine (ModSecurity-Compatible)

- **SecRule-compatible engine**: TX variables, `%{tx.xxx}` macro expansion, `setvar` (set/inc/dec, `&TX` counting), `capture` groups, SecAction / SecDefaultAction / SecMarker, `skipAfter` anchors, chained rules
- **CRS collaborative detection (anomaly scoring)**: 901 initializes thresholds/scores → 9xx attack rules score per Paranoia Level → 949 aggregates `blocking_inbound_anomaly_score` and denies past threshold
- **Official OWASP CRS 4.28.0 rules**: 320/351 rules imported verbatim (91%) + 25 `.data` files (`@pmFromFile`), shipped as the default rule set
- Operators: `@rx @pm @pmFromFile @contains @streq @beginsWith @endsWith @within @gt @ge @lt @eq @detectSQLi @detectXSS @ipMatch @validateByteRange`, plus 20 `t:` transformations

### Onboarding & Topology

- **Three-service topology** (single process): admin console `5000` / WAF gateway `5100` (inspection + reverse proxy) / demo upstream `5200`
- Two-level routing: `Host` header → app domain (production, CNAME to gateway); first path segment → slug (preview)
- Modes: `protection` (block on hit) / `detection` (log only); a global engine switch can bypass inspection
- Hot reload: admin changes invalidate gateway caches via `POST /__waf/reload` (15s TTL as fallback)

### AI Security Assistant

- **Tool-based read/write** (21 tools): 11 read tools (logs/stats/apps/rules/rulesets/settings/LLM configs/changes) + 10 write tools (rule & app CRUD, settings, log verdicts, report archiving, change rollback)
- **Write confirmation**: every write operation pauses as a confirmation card and executes only after human approval; before/after snapshots are stored in `change_logs`
- **One-click rollback**: any write operation can be reverted from its snapshot, fully audited
- **Verdict loop**: mark false positives / missed detections in the log center → hand off to AI → AI suppresses the FP or adds coverage
- **Audit built into the assistant**: security audit reports are a built-in prompt template; the assistant analyzes logs/stats and archives the report
- Streaming (SSE): typewriter rendering with visible tool-call progress

### Custom LLM Configuration

- Providers: built-in default / OpenAI-compatible / Anthropic; base_url, API key (masked in API responses), model, temperature, max_tokens, top_p, extra JSON params
- Multiple configs, default switching, enable toggle, connection testing

### Application-Level Access Control

- **Maintenance mode**: one-click maintenance page (503) with custom message
- **IP ACL**: IPv4/IPv6 CIDR allow/deny lists with whitelist/blacklist semantics
- **Basic Auth**: bcrypt-hashed credentials, multiple accounts supported
- **Path routing**: longest-prefix segment-boundary matching + `rewrite_prefix`, priority-based upstream dispatch
- **Header rewriting**: request/response header set/remove with high-risk header blacklist
- **Log recording**: configurable header capture modes (all/none/list), sensitive header masking, request body truncation

### GeoIP Geolocation

- Integrated MaxMind GeoLite2 City database for automatic client IP geolocation in logs
- Upload `.mmdb` files manually or auto-download with a License Key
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

---

## Directory Structure

```
├── src/
│   ├── server.ts                  # Process entry (Next console + WAF gateway + demo site)
│   ├── app/                       # Admin console (Next.js App Router)
│   │   ├── api/                   # REST: apps/rules/rulesets/logs/stats/settings/audit/
│   │   │                          # chat/changes/llm-configs/system/ai
│   │   └── */page.tsx             # Dashboard/Apps/Rules/Logs/Audit/Assistant/Settings
│   ├── lib/
│   │   ├── gateway/               # WAF gateway (all-in-one proxy + /__waf/inspect)
│   │   ├── waf/                   # Engine: parser/operators/engine/store/seed/block-page/log
│   │   ├── ai/                    # AI tool registry + orchestrator (tool_call protocol/SSE)
│   │   ├── llm/                   # Multi-provider LLM layer
│   │   ├── i18n/                  # i18n (zh-CN/en-US packs + Provider)
│   │   └── demo-shop/             # Demo business site
│   └── storage/database/shared/   # Drizzle schema (run coze-coding-ai db upgrade after changes)
├── crs-data/                      # CRS 4.28.0 assets: crs-rules.json + 25 .data files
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
