import { sql } from "drizzle-orm";
import {
  pgTable,
  serial,
  text,
  varchar,
  timestamp,
  boolean,
  integer,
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
    createdAt: timestamp("created_at", { withTimezone: true }).defaultNow().notNull(),
  },
  (table) => [
    index("waf_logs_app_id_idx").on(table.appId),
    index("waf_logs_action_idx").on(table.action),
    index("waf_logs_created_at_idx").on(table.createdAt),
    index("waf_logs_category_idx").on(table.category),
    index("waf_logs_client_ip_idx").on(table.clientIp),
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
