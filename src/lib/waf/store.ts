// 规则加载与编译缓存（DB -> 已解析规则链）

import { getSupabaseClient } from "@/storage/database/supabase-client";
import type { ParsedRule, ProtectedApp, WafRuleRow } from "./types";
import { parseRuleText } from "./parser";

interface CacheEntry {
  ruleChains: ParsedRule[][];
  ruleCount: number;
  defaultAction: "pass" | "deny";
  loadedAt: number;
}

const cache = new Map<string, CacheEntry>();
const CACHE_TTL_MS = 15_000;

/** 加载指定规则集下全部启用规则并编译（带短 TTL 缓存；按收录顺序聚合，含 SecDefaultAction） */
export async function loadCompiledRules(ruleSetId: string): Promise<{
  ruleChains: ParsedRule[][];
  ruleCount: number;
  defaultAction: "pass" | "deny";
  errors: string[];
}> {
  const cached = cache.get(ruleSetId);
  if (cached && Date.now() - cached.loadedAt < CACHE_TTL_MS) {
    return { ruleChains: cached.ruleChains, ruleCount: cached.ruleCount, defaultAction: cached.defaultAction, errors: [] };
  }

  const client = getSupabaseClient();
  const { data, error } = await client
    .from("waf_rules")
    .select("rule_id, name, sec_rule, enabled, sort_order")
    .eq("rule_set_id", ruleSetId)
    .eq("enabled", true)
    .order("sort_order", { ascending: true })
    .order("rule_id", { ascending: true })
    .limit(2000);
  if (error) throw new Error(`加载规则失败: ${error.message}`);

  const rows = (data ?? []) as Array<{
    rule_id: number;
    name: string;
    sec_rule: string;
    enabled: boolean;
    sort_order: number;
  }>;

  const ruleChains: ParsedRule[][] = [];
  const errors: string[] = [];
  let defaultAction: "pass" | "deny" = "deny";
  for (const row of rows) {
    try {
      const { rules, errors: parseErrors, defaultAction: rowDefault } = parseRuleText(row.sec_rule);
      if (parseErrors.length > 0) {
        errors.push(...parseErrors.map((e) => `规则 ${row.rule_id}: ${e}`));
      }
      if (rowDefault) defaultAction = rowDefault;
      ruleChains.push(...rules);
    } catch (err) {
      errors.push(`规则 ${row.rule_id} 编译失败: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  cache.set(ruleSetId, { ruleChains, ruleCount: ruleChains.length, defaultAction, loadedAt: Date.now() });
  return { ruleChains, ruleCount: ruleChains.length, defaultAction, errors };
}

/** 使规则集缓存失效（规则变更后调用） */
export function invalidateRuleCache(ruleSetId?: string): void {
  if (ruleSetId) {
    cache.delete(ruleSetId);
  } else {
    cache.clear();
  }
}

/** 获取应用应使用的规则集 ID（应用指定 -> 默认规则集） */
export async function resolveRuleSetId(appRuleSetId: string | null): Promise<string | null> {
  if (appRuleSetId) return appRuleSetId;
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("rule_sets")
    .select("id")
    .eq("is_default", true)
    .eq("status", "active")
    .limit(1)
    .maybeSingle();
  if (error) throw new Error(`查询默认规则集失败: ${error.message}`);
  return data?.id ?? null;
}

export type { WafRuleRow };

/* ---------------- 应用目录缓存（网关路由热生效） ---------------- */

export interface AppDirectory {
  byDomain: Map<string, ProtectedApp>;
  bySlug: Map<string, ProtectedApp>;
  loadedAt: number;
}

let appDirectoryCache: AppDirectory | null = null;
const APP_CACHE_TTL_MS = 15_000;

type AppRow = Pick<
  ProtectedApp,
  "id" | "name" | "slug" | "domain" | "upstream_url" | "enabled" | "mode" | "rule_set_id"
>;

/** 加载应用路由目录（按域名/slug索引，带短 TTL 缓存，reload 时即时失效） */
export async function loadAppDirectory(): Promise<AppDirectory> {
  if (appDirectoryCache && Date.now() - appDirectoryCache.loadedAt < APP_CACHE_TTL_MS) {
    return appDirectoryCache;
  }
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("protected_apps")
    .select(
      "id, name, slug, domain, upstream_url, enabled, mode, rule_set_id, real_ip_header, real_ip_custom_header, ws_enabled, host_mode, custom_host, upstream_timeout_sec, max_body_kb, tls_enabled, tls_cert, tls_key, log_config, basic_auth, ip_acl, maintenance, header_ops",
    )
    .limit(500);
  if (error) throw new Error(`加载应用目录失败: ${error.message}`);

  const byDomain = new Map<string, ProtectedApp>();
  const bySlug = new Map<string, ProtectedApp>();
  for (const app of (data ?? []) as AppRow[]) {
    if (app.domain) byDomain.set(app.domain.toLowerCase(), app as ProtectedApp);
    bySlug.set(app.slug, app as ProtectedApp);
  }
  appDirectoryCache = { byDomain, bySlug, loadedAt: Date.now() };
  return appDirectoryCache;
}

/** 使应用目录缓存失效（应用变更后调用） */
export function invalidateAppCache(): void {
  appDirectoryCache = null;
}

/* ---------------- 平台设置缓存（引擎开关等热生效） ---------------- */

export interface WafSettings {
  engineMode: "on" | "off";
  paranoiaLevel: number;
  anomalyThreshold: number;
  aiAuditEnabled: boolean;
  logRetentionDays: number;
  /** 自定义拦截页 HTML 模板（含 {{request_id}} {{rule_id}} {{rule_name}} 占位符），空值用内置默认 */
  blockPageHtml: string;
  /** 自定义维护模式页面 HTML 模板（含 {{app_name}} 占位符），空值用内置默认 */
  maintenancePageHtml: string;
  /** AI 助手最大工具调用轮数 */
  aiMaxToolRounds: number;
  /** AI 助手温度参数 */
  aiTemperature: number;
  /** AI 助手最大输出 token 数 */
  aiMaxTokens: number;
  /** AI 助手加载的上下文消息条数 */
  aiContextMessages: number;
  /** AI 助手自定义系统提示词（为空用内置默认） */
  aiSystemPrompt: string;
  /** AI 会话保留天数（0=永久） */
  chatRetentionDays: number;
}

let settingsCache: { settings: WafSettings; loadedAt: number } | null = null;
const SETTINGS_CACHE_TTL_MS = 15_000;

const DEFAULT_SETTINGS: WafSettings = {
  engineMode: "on",
  paranoiaLevel: 1,
  anomalyThreshold: 5,
  aiAuditEnabled: true,
  logRetentionDays: 30,
  blockPageHtml: "",
  maintenancePageHtml: "",
  aiMaxToolRounds: 8,
  aiTemperature: 0.3,
  aiMaxTokens: 4096,
  aiContextMessages: 30,
  aiSystemPrompt: "",
  chatRetentionDays: 7,
};

/** 加载平台设置（带短 TTL 缓存，reload 时即时失效） */
export async function loadWafSettings(): Promise<WafSettings> {
  if (settingsCache && Date.now() - settingsCache.loadedAt < SETTINGS_CACHE_TTL_MS) {
    return settingsCache.settings;
  }
  const client = getSupabaseClient();
  const { data, error } = await client.from("waf_settings").select("key, value").limit(100);
  if (error) throw new Error(`加载平台设置失败: ${error.message}`);

  const map = new Map<string, unknown>();
  for (const row of (data ?? []) as Array<{ key: string; value: unknown }>) {
    map.set(row.key, row.value);
  }
  const str = (key: string, fallback: string): string => {
    const v = map.get(key);
    return typeof v === "string" ? v : fallback;
  };
  const num = (key: string, fallback: number): number => {
    const v = Number(map.get(key));
    return Number.isFinite(v) && v > 0 ? v : fallback;
  };
  const settings: WafSettings = {
    engineMode: map.get("engine_mode") === "off" ? "off" : "on",
    paranoiaLevel: num("paranoia_level", DEFAULT_SETTINGS.paranoiaLevel),
    anomalyThreshold: num("anomaly_threshold", DEFAULT_SETTINGS.anomalyThreshold),
    aiAuditEnabled: map.get("ai_audit_enabled") !== false,
    logRetentionDays: num("log_retention_days", DEFAULT_SETTINGS.logRetentionDays),
    blockPageHtml: str("block_page_html", DEFAULT_SETTINGS.blockPageHtml),
    maintenancePageHtml: str("maintenance_page_html", DEFAULT_SETTINGS.maintenancePageHtml),
    aiMaxToolRounds: num("ai_max_tool_rounds", DEFAULT_SETTINGS.aiMaxToolRounds),
    aiTemperature: (() => { const v = Number(map.get("ai_temperature")); return Number.isFinite(v) && v >= 0 && v <= 2 ? v : DEFAULT_SETTINGS.aiTemperature; })(),
    aiMaxTokens: num("ai_max_tokens", DEFAULT_SETTINGS.aiMaxTokens),
    aiContextMessages: num("ai_context_messages", DEFAULT_SETTINGS.aiContextMessages),
    aiSystemPrompt: str("ai_system_prompt", DEFAULT_SETTINGS.aiSystemPrompt),
    chatRetentionDays: (() => { const v = Number(map.get("chat_retention_days")); return Number.isFinite(v) && v >= 0 ? v : DEFAULT_SETTINGS.chatRetentionDays; })(),
  };
  settingsCache = { settings, loadedAt: Date.now() };
  return settings;
}

/** 使平台设置缓存失效（设置变更后调用） */
export function invalidateSettingsCache(): void {
  settingsCache = null;
}
