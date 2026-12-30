// 规则加载与编译缓存（DB -> 已解析规则链）

import { AsyncCache } from "../async-cache";
import { readPages } from "@/storage/database/pages";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import type { ParsedRule, ProtectedApp, WafRuleRow } from "./types";
import { formDefaults, readForm } from "./settings-form";
import { parseEngineMode, type EngineMode } from "./mode";
import { parseRuleText } from "./parser";
import { prepareEvaluation } from "./engine";
import { clearPhraseCache } from "./operators";

const cache = new AsyncCache<Awaited<ReturnType<typeof compileRules>>>();
const defaultSetCache = new AsyncCache<string | null>();

/** 加载指定规则集下全部启用规则并编译（按收录顺序聚合，含 SecDefaultAction） */
export function loadCompiledRules(ruleSetId: string) {
  return cache.get(ruleSetId, () => compileRules(ruleSetId));
}

async function compileRules(ruleSetId: string) {
  const client = getSupabaseClient();
  const rows = await readPages("加载规则", (from, to) => client
    .from("waf_rules")
    .select("rule_id, sec_rule, action", from === 0 ? { count: "exact" } : {})
    .eq("rule_set_id", ruleSetId)
    .eq("enabled", true)
    .order("sort_order")
    .order("rule_id")
    .range(from, to));

  return compileRuleRows(rows);
}

export function compileRuleRows(rows: Array<{ rule_id: number; sec_rule: string; action: string }>) {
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
      // 一条 CRS 记录还可能包含 SecMarker。只覆盖同 ID 的规则链头，
      // 没有覆盖时保留原文中 block 继承默认动作、deny 显式阻断的区别。
      for (const [head] of rules) {
        if (head.marker || head.isSecAction || head.ruleId !== row.rule_id || head.action === row.action) continue;
        if (row.action !== "log" && row.action !== "block") continue;
        head.action = row.action;
        head.explicitBlock = row.action === "block";
        if (row.action === "log") head.log = true;
      }
      ruleChains.push(...rules);
    } catch (err) {
      errors.push(`规则 ${row.rule_id} 编译失败: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const plan = prepareEvaluation(ruleChains);
  errors.push(...plan.errors);
  return { ruleChains, plan, ruleCount: plan.sorted.length, defaultAction, errors } as const;
}

/** 使规则集缓存失效（规则变更后调用） */
export function invalidateRuleCache(ruleSetId?: string): void {
  defaultSetCache.clear();
  clearPhraseCache();
  if (ruleSetId) {
    cache.delete(ruleSetId);
  } else {
    cache.clear();
  }
}

/** 获取应用应使用的规则集 ID（应用指定 -> 默认规则集） */
export async function resolveRuleSetId(appRuleSetId: string | null): Promise<string | null> {
  if (appRuleSetId) return appRuleSetId;
  return defaultSetCache.get("default", fetchDefaultSetId);
}

async function fetchDefaultSetId(): Promise<string | null> {
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("rule_sets")
    .select("id")
    .eq("is_default", true)
    .eq("status", "active")
    .order("updated_at", { ascending: false })
    .order("id")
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

const appDirectoryCache = new AsyncCache<AppDirectory>();

export function loadAppDirectory(): Promise<AppDirectory> {
  return appDirectoryCache.get("apps", fetchAppDirectory);
}

async function fetchAppDirectory(): Promise<AppDirectory> {
  const client = getSupabaseClient();
  const apps = await readPages("加载应用目录", (from, to) => client
    .from("protected_apps")
    .select(
      "id, name, slug, domain, upstream_url, enabled, mode, rule_set_id, real_ip_header, real_ip_custom_header, ws_enabled, host_mode, custom_host, upstream_timeout_sec, max_body_kb, tls_enabled, tls_cert, tls_key, description, created_at, updated_at, log_config, basic_auth, ip_acl, maintenance, header_ops",
      from === 0 ? { count: "exact" } : {},
    )
    .order("id")
    .range(from, to));

  const byDomain = new Map<string, ProtectedApp>();
  const bySlug = new Map<string, ProtectedApp>();
  for (const app of apps) {
    if (app.domain) byDomain.set(app.domain.toLowerCase(), app);
    bySlug.set(app.slug, app);
  }
  return { byDomain, bySlug, loadedAt: Date.now() };
}

/** 使应用目录缓存失效（应用变更后调用） */
export function invalidateAppCache(): void {
  appDirectoryCache.clear();
}

/* ---------------- 平台设置缓存（引擎开关等热生效） ---------------- */

export interface WafSettings {
  engineMode: EngineMode;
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

const settingsCache = new AsyncCache<WafSettings>();

export function loadWafSettings(): Promise<WafSettings> {
  return settingsCache.get("settings", fetchWafSettings);
}

async function fetchWafSettings(): Promise<WafSettings> {
  const client = getSupabaseClient();
  const { data, error } = await client.from("waf_settings")
    .select("key, value").in("key", Object.keys(formDefaults));
  if (error) throw new Error("加载平台设置失败");
  const settings = readForm(Object.fromEntries((data ?? []).map(row => [row.key, row.value])));
  return {
    engineMode: parseEngineMode(settings.engine_mode) ?? "on",
    paranoiaLevel: settings.paranoia_level,
    anomalyThreshold: settings.anomaly_threshold,
    aiAuditEnabled: settings.ai_audit_enabled,
    logRetentionDays: settings.log_retention_days,
    blockPageHtml: settings.block_page_html,
    maintenancePageHtml: settings.maintenance_page_html,
    aiMaxToolRounds: settings.ai_max_tool_rounds,
    aiTemperature: settings.ai_temperature,
    aiMaxTokens: settings.ai_max_tokens,
    aiContextMessages: settings.ai_context_messages,
    aiSystemPrompt: settings.ai_system_prompt,
    chatRetentionDays: settings.chat_retention_days,
  };
}

/** 使平台设置缓存失效（设置变更后调用） */
export function invalidateSettingsCache(): void {
  settingsCache.clear();
}
