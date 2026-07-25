import { sql } from "drizzle-orm";
import {
  pgTable,
  serial,
  text,
  varchar,
  timestamp,
  boolean,
  integer,
  real,
  jsonb,
  index,
  uniqueIndex,
} from "drizzle-orm/pg-core";

export const healthCheck = pgTable("health_check", {
  id: serial().notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true, mode: "string" }).defaultNow(),
});

// 反代接入的受保护应用
export const protectedApps = pgTable(
  "protected_apps",
  {
    id: varchar("id", { length: 36 }).primaryKey().default(sql`gen_random_uuid()`),
    name: varchar("name", { length: 128 }).notNull(),
    slug: varchar("slug", { length: 64 }).notNull(),
    domain: varchar("domain", { length: 255 }),
    upstreamUrl: text("upstream_url").notNull(),
    description: text("description"),
    enabled: boolean("enabled").notNull().default(true),
    mode: varchar("mode", { length: 16 }).notNull().default("protection"), // protection | detection
    ruleSetId: varchar("rule_set_id", { length: 36 }),
    // ---- 网关配置 ----
    /** 真实 IP 来源：remote(直连) | x-forwarded-for | x-real-ip | custom(自定义头) */
    realIpHeader: varchar("real_ip_header", { length: 32 }).notNull().default("remote"),
    /** real_ip_header=custom 时的自定义头名（如 cf-connecting-ip） */
    realIpCustomHeader: varchar("real_ip_custom_header", { length: 64 }),
    /** 是否透传 WebSocket（Upgrade 隧道） */
    wsEnabled: boolean("ws_enabled").notNull().default(false),
    /** Host 头改写：origin(透传) | upstream(上游地址) | custom(自定义) */
    hostMode: varchar("host_mode", { length: 16 }).notNull().default("origin"),
    customHost: varchar("custom_host", { length: 255 }),
    /** 上游超时（秒） */
    upstreamTimeoutSec: integer("upstream_timeout_sec").notNull().default(30),
    /** 检测请求体上限（KB） */
    maxBodyKb: integer("max_body_kb").notNull().default(1024),
    /** 应用级 HTTPS（按域名 SNI 选择证书，需网关启用 TLS） */
    tlsEnabled: boolean("tls_enabled").notNull().default(false),
    tlsCert: text("tls_cert"),
    tlsKey: text("tls_key"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("protected_apps_slug_uidx").on(table.slug),
    uniqueIndex("protected_apps_domain_uidx").on(table.domain),
    index("protected_apps_enabled_idx").on(table.enabled),
    index("protected_apps_rule_set_id_idx").on(table.ruleSetId),
  ]
);

// 规则集（版本管理）
export const ruleSets = pgTable(
  "rule_sets",
  {
    id: varchar("id", { length: 36 }).primaryKey().default(sql`gen_random_uuid()`),
    name: varchar("name", { length: 128 }).notNull(),
    version: varchar("version", { length: 32 }).notNull().default("1.0.0"),
    source: varchar("source", { length: 24 }).notNull().default("custom"), // builtin | ai | custom
    description: text("description"),
    status: varchar("status", { length: 16 }).notNull().default("active"), // active | draft | archived
    isDefault: boolean("is_default").notNull().default(false),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("rule_sets_status_idx").on(table.status)]
);

// WAF 规则（ModSecurity SecRule 子集）
export const wafRules = pgTable(
  "waf_rules",
  {
    id: varchar("id", { length: 36 }).primaryKey().default(sql`gen_random_uuid()`),
    ruleSetId: varchar("rule_set_id", { length: 36 })
      .notNull()
      .references(() => ruleSets.id, { onDelete: "cascade" }),
    ruleId: integer("rule_id").notNull(), // ModSecurity 数字规则 ID
    sortOrder: integer("sort_order").notNull().default(0), // 收录顺序（ModSecurity 语义：同 phase 内按收录顺序执行）
    name: varchar("name", { length: 255 }).notNull(),
    description: text("description"),
    category: varchar("category", { length: 48 }).notNull().default("custom"), // sqli | xss | rce | lfi | rfi | scanner | protocol | custom
    severity: varchar("severity", { length: 16 }).notNull().default("medium"), // critical | high | medium | low
    action: varchar("action", { length: 16 }).notNull().default("block"), // block | log
    enabled: boolean("enabled").notNull().default(true),
    variables: varchar("variables", { length: 255 }).notNull().default("ARGS"),
    operator: varchar("operator", { length: 64 }).notNull().default("@rx"),
    pattern: text("pattern").notNull(),
    secRule: text("sec_rule").notNull(), // 完整 SecRule 原文
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("waf_rules_rule_set_id_idx").on(table.ruleSetId),
    index("waf_rules_category_idx").on(table.category),
    index("waf_rules_enabled_idx").on(table.enabled),
    uniqueIndex("waf_rules_rule_set_rule_id_idx").on(table.ruleSetId, table.ruleId),
  ]
);

// 拦截事件与访问日志
export const wafLogs = pgTable(
  "waf_logs",
  {
    id: varchar("id", { length: 36 }).primaryKey().default(sql`gen_random_uuid()`),
    appId: varchar("app_id", { length: 36 }).references(() => protectedApps.id, {
      onDelete: "set null",
    }),
    requestId: varchar("request_id", { length: 36 }).notNull(),
    clientIp: varchar("client_ip", { length: 64 }),
    method: varchar("method", { length: 10 }),
    uri: text("uri"),
    userAgent: text("user_agent"),
    action: varchar("action", { length: 16 }).notNull(), // blocked | passed | detected
    matchedRuleId: integer("matched_rule_id"),
    matchedRuleName: text("matched_rule_name"),
    category: varchar("category", { length: 48 }),
    severity: varchar("severity", { length: 16 }),
    matchedData: text("matched_data"),
    statusCode: integer("status_code"),
    latencyMs: integer("latency_ms"),
    // 人工/AI 研判标记：false_positive 误报 | confirmed 确认攻击 | missed 漏报
    verdict: varchar("verdict", { length: 24 }),
    verdictNote: text("verdict_note"),
    verdictAt: timestamp("verdict_at", { withTimezone: true }),
    verdictBy: varchar("verdict_by", { length: 32 }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("waf_logs_app_id_idx").on(table.appId),
    index("waf_logs_action_idx").on(table.action),
    index("waf_logs_created_at_idx").on(table.createdAt),
    index("waf_logs_category_idx").on(table.category),
    index("waf_logs_client_ip_idx").on(table.clientIp),
    index("waf_logs_verdict_idx").on(table.verdict),
  ]
);

// AI 审计报告
export const auditReports = pgTable(
  "audit_reports",
  {
    id: varchar("id", { length: 36 }).primaryKey().default(sql`gen_random_uuid()`),
    title: varchar("title", { length: 255 }).notNull(),
    rangeHours: integer("range_hours").notNull().default(24),
    model: varchar("model", { length: 64 }),
    summary: text("summary"),
    report: text("report").notNull(),
    stats: jsonb("stats"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("audit_reports_created_at_idx").on(table.createdAt)]
);

// 平台配置
export const wafSettings = pgTable(
  "waf_settings",
  {
    id: varchar("id", { length: 36 }).primaryKey().default(sql`gen_random_uuid()`),
    key: varchar("key", { length: 128 }).notNull(),
    value: jsonb("value"),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [uniqueIndex("waf_settings_key_uidx").on(table.key)]
);

// AI 大模型配置（多 provider，设置页管理；未配置时回退平台默认模型）
export const llmConfigs = pgTable(
  "llm_configs",
  {
    id: varchar("id", { length: 36 }).primaryKey().default(sql`gen_random_uuid()`),
    name: varchar("name", { length: 128 }).notNull(),
    provider: varchar("provider", { length: 32 }).notNull().default("openai-compatible"), // openai-compatible | anthropic | coze-default
    baseUrl: varchar("base_url", { length: 512 }),
    apiKey: text("api_key"),
    model: varchar("model", { length: 128 }).notNull(),
    temperature: real("temperature"),
    maxTokens: integer("max_tokens"),
    topP: real("top_p"),
    extraParams: jsonb("extra_params"), // 其他 OpenAI 兼容参数（如 presence_penalty 等）
    isDefault: boolean("is_default").notNull().default(false),
    enabled: boolean("enabled").notNull().default(true),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("llm_configs_is_default_idx").on(table.isDefault)]
);

// AI 助手会话（历史对话持久化，按 chat_retention_days 惰性清理）
export const chatSessions = pgTable(
  "chat_sessions",
  {
    id: varchar("id", { length: 36 }).primaryKey().default(sql`gen_random_uuid()`),
    title: varchar("title", { length: 255 }).notNull().default("新会话"),
    messageCount: integer("message_count").notNull().default(0),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("chat_sessions_updated_at_idx").on(table.updatedAt)]
);

// AI 助手会话消息（仅记录面向用户的 user/assistant 文本，工具过程不回放）
export const chatMessages = pgTable(
  "chat_messages",
  {
    id: varchar("id", { length: 36 }).primaryKey().default(sql`gen_random_uuid()`),
    sessionId: varchar("session_id", { length: 36 })
      .notNull()
      .references(() => chatSessions.id, { onDelete: "cascade" }),
    role: varchar("role", { length: 16 }).notNull(), // user | assistant
    content: text("content").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [index("chat_messages_session_id_idx").on(table.sessionId)]
);

// 用户档案（auth.users 由 Supabase Auth 管理，本表承载业务角色与状态；首个注册用户自动成为 admin）
export const userProfiles = pgTable(
  "user_profiles",
  {
    userId: varchar("user_id", { length: 64 }).primaryKey(), // auth.users.id
    email: varchar("email", { length: 255 }).notNull(),
    fullName: varchar("full_name", { length: 128 }),
    role: varchar("role", { length: 16 }).notNull().default("analyst"), // admin | analyst
    status: varchar("status", { length: 16 }).notNull().default("active"), // active | disabled
    lastLoginAt: timestamp("last_login_at", { withTimezone: true }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("user_profiles_role_idx").on(table.role),
    index("user_profiles_status_idx").on(table.status),
  ]
);

// 安全日志（认证与用户管理审计：登录成功/失败、登出、注册、角色变更、禁用启用等）
export const securityLogs = pgTable(
  "security_logs",
  {
    id: varchar("id", { length: 36 }).primaryKey().default(sql`gen_random_uuid()`),
    userId: varchar("user_id", { length: 64 }), // 操作者（登录失败时可为空）
    email: varchar("email", { length: 255 }),
    event: varchar("event", { length: 32 }).notNull(), // login_success | login_failed | logout | register | user_role_change | user_status_change
    detail: text("detail"),
    ip: varchar("ip", { length: 64 }),
    userAgent: varchar("user_agent", { length: 512 }),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("security_logs_created_at_idx").on(table.createdAt),
    index("security_logs_event_idx").on(table.event),
    index("security_logs_user_id_idx").on(table.userId),
  ]
);

// AI 助手写操作变更记录（执行前快照，支持一键回滚）
export const changeLogs = pgTable(
  "change_logs",
  {
    id: varchar("id", { length: 36 }).primaryKey().default(sql`gen_random_uuid()`),
    tool: varchar("tool", { length: 64 }).notNull(), // create_rule | update_rule | delete_rule | update_app | update_settings ...
    targetType: varchar("target_type", { length: 32 }).notNull(), // rule | app | ruleset | settings | log
    targetId: varchar("target_id", { length: 64 }),
    description: text("description").notNull(), // 人类可读的变更说明
    beforeState: jsonb("before_state"), // 变更前快照（删除/修改类）
    afterState: jsonb("after_state"), // 变更后快照（新增/修改类）
    status: varchar("status", { length: 16 }).notNull().default("applied"), // applied | rolled_back
    source: varchar("source", { length: 24 }).notNull().default("ai-chat"),
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
    rolledBackAt: timestamp("rolled_back_at", { withTimezone: true }),
  },
  (table) => [
    index("change_logs_created_at_idx").on(table.createdAt),
    index("change_logs_status_idx").on(table.status),
  ]
);
