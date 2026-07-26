// AI 助手工具注册表：读工具直接执行，写工具带确认/快照/回滚
// 工具的 description 会注入系统提示词，模型按 tool_call 协议调用

import { getSupabaseClient } from "@/storage/database/supabase-client";
import { parseRuleText } from "@/lib/waf/parser";
import { triggerGatewayReload } from "@/lib/waf/reload";

export interface ToolDefinition {
  name: string;
  kind: "read" | "write";
  description: string;
  /** 参数说明（注入提示词，供模型构造参数） */
  params: string;
}

export interface ToolResult {
  ok: boolean;
  data?: unknown;
  error?: string;
}

export interface PreparedWrite {
  tool: string;
  args: Record<string, unknown>;
  /** 展示给用户的操作描述 */
  summary: string;
  /** 变更前快照（写入 change_logs.before_state） */
  before: unknown;
  targetType: string;
  targetId: string | null;
}

/**
 * 解析 AI 规则归集目标：默认归入「AI Generated Rules」规则集。
 * 集不存在则创建；草稿状态自动激活（是否参与检测仍由应用绑定决定）。
 */
async function resolveAiRuleSetId(): Promise<string> {
  const client = getSupabaseClient();
  const { data: existing, error } = await client
    .from("rule_sets")
    .select("id, status")
    .eq("source", "ai")
    .neq("status", "archived")
    .order("created_at", { ascending: true })
    .limit(1)
    .maybeSingle();
  if (error) throw new Error(`查询 AI 规则集失败: ${error.message}`);
  if (existing) {
    if (existing.status === "draft") {
      const { error: activateError } = await client
        .from("rule_sets")
        .update({ status: "active", updated_at: new Date().toISOString() })
        .eq("id", existing.id);
      if (activateError) throw new Error(`激活 AI 规则集失败: ${activateError.message}`);
    }
    return existing.id as string;
  }
  const { data: created, error: createError } = await client
    .from("rule_sets")
    .insert({
      name: "AI Generated Rules",
      version: "1.0.0",
      source: "ai",
      description: "AI 助手创建的规则统一归集于此，命名格式 AI-<rule_id>，可按创建时间排查。绑定到应用后参与检测。",
      status: "active",
      is_default: false,
    })
    .select("id")
    .single();
  if (createError) throw new Error(`创建 AI 规则集失败: ${createError.message}`);
  return created.id as string;
}

// ---------------- 工具清单 ----------------

export const TOOL_DEFINITIONS: ToolDefinition[] = [
  {
    name: "query_logs",
    kind: "read",
    description: "查询 WAF 访问/拦截日志，支持动作、攻击类别、研判标记、IP、关键词与时间范围过滤",
    params: `{"action"?: "blocked"|"passed"|"detected", "category"?: "sqli"|"xss"|"rce"|"lfi"|"rfi"|"scanner"|"protocol", "verdict"?: "false_positive"|"confirmed"|"missed", "client_ip"?: string, "keyword"?: string, "hours"?: number(默认24), "limit"?: number(默认20,最大100)}`,
  },
  {
    name: "get_log",
    kind: "read",
    description: "获取单条日志完整详情（含匹配数据、研判状态）",
    params: `{"id": string}`,
  },
  {
    name: "get_stats",
    kind: "read",
    description: "获取聚合统计：请求总量、拦截量、攻击类别分布、Top IP、时间趋势",
    params: `{"hours"?: number(默认24)}`,
  },
  {
    name: "list_apps",
    kind: "read",
    description: "列出全部受保护应用（名称、slug、域名、上游、模式、启停、绑定规则集）",
    params: `{}`,
  },
  {
    name: "get_app",
    kind: "read",
    description: "获取单个应用详情",
    params: `{"id_or_slug": string}`,
  },
  {
    name: "list_rulesets",
    kind: "read",
    description: "列出全部规则集（名称、来源、版本、规则数、是否默认）",
    params: `{}`,
  },
  {
    name: "list_rules",
    kind: "read",
    description: "查询规则，支持按规则集、类别、启停状态、关键词过滤",
    params: `{"ruleset_id"?: string, "category"?: string, "enabled"?: boolean, "keyword"?: string, "limit"?: number(默认30,最大200)}`,
  },
  {
    name: "get_rule",
    kind: "read",
    description: "获取单条规则完整详情（含 SecRule 原文）",
    params: `{"id_or_rule_id": string 或 number}`,
  },
  {
    name: "get_settings",
    kind: "read",
    description: "读取平台配置（引擎开关、阻断页、通知等全部 waf_settings）",
    params: `{}`,
  },
  {
    name: "list_changes",
    kind: "read",
    description: "查询 AI 助手执行过的写操作变更历史（可回滚项）",
    params: `{"limit"?: number(默认20)}`,
  },
  {
    name: "create_rule",
    kind: "write",
    description: "新建一条 ModSecurity SecRule 规则（默认归入「AI Generated Rules」规则集并统一命名，便于排查；仅当用户明确要求放入其他规则集时才传 ruleset_id）。sec_rule 必须是合法的 SecRule 文本（会被解析校验），规则 id 请使用 1000000-1999999 号段",
    params: `{"ruleset_id"?: string, "sec_rule": string, "name"?: string, "description"?: string, "severity"?: "critical"|"high"|"medium"|"low", "category"?: string, "action"?: "block"|"log", "enabled"?: boolean}`,
  },
  {
    name: "update_rule",
    kind: "write",
    description: "修改规则（原文/描述/级别/类别/动作/启停）。修改 sec_rule 会重新解析校验",
    params: `{"id": string, "sec_rule"?: string, "name"?: string, "description"?: string, "severity"?: string, "category"?: string, "action"?: "block"|"log", "enabled"?: boolean}`,
  },
  {
    name: "delete_rule",
    kind: "write",
    description: "删除指定规则",
    params: `{"id": string}`,
  },
  {
    name: "create_app",
    kind: "write",
    description: "接入新的受保护应用",
    params: `{"name": string, "slug": string(小写字母数字中划线), "upstream_url": string, "domain"?: string, "mode"?: "protection"|"detection", "ruleset_id"?: string, "description"?: string}`,
  },
  {
    name: "update_app",
    kind: "write",
    description: "修改应用配置（名称/上游/域名/模式/启停/规则集绑定）",
    params: `{"id": string, "name"?: string, "upstream_url"?: string, "domain"?: string|null, "mode"?: "protection"|"detection", "enabled"?: boolean, "ruleset_id"?: string, "description"?: string}`,
  },
  {
    name: "delete_app",
    kind: "write",
    description: "删除应用（其日志保留）",
    params: `{"id": string}`,
  },
  {
    name: "update_setting",
    kind: "write",
    description: "修改平台配置项。engine_mode 取值 on(拦截)/detection(仅记录)/off(旁路)；其他键先用 get_settings 查看现状",
    params: `{"key": string, "value": string 或 number 或 boolean 或 object}`,
  },
  {
    name: "mark_log",
    kind: "write",
    description: "对单条日志做研判标记：false_positive(误报)/confirmed(确认攻击)/missed(漏报)，传 null 清除标记",
    params: `{"id": string, "verdict": "false_positive"|"confirmed"|"missed"|null, "note"?: string}`,
  },
  {
    name: "rollback_change",
    kind: "write",
    description: "回滚一条此前执行过的写操作（按变更历史中的 change_id）。回滚后不可再次回滚该条",
    params: `{"change_id": string}`,
  },
  {
    name: "save_audit_report",
    kind: "write",
    description: "把已生成的安全审计报告保存到审计中心（报告全文用 markdown）。仅当用户要求生成或保存审计报告时使用",
    params: `{"title": string, "report": string, "range_hours"?: number, "summary"?: string}`,
  },
];

const toolMap = new Map(TOOL_DEFINITIONS.map((t) => [t.name, t]));

export function getToolDefinition(name: string): ToolDefinition | undefined {
  return toolMap.get(name);
}

// ---------------- 工具执行 ----------------

function clampLimit(v: unknown, def: number, max: number): number {
  const n = typeof v === "number" && Number.isFinite(v) ? Math.floor(v) : def;
  return Math.min(Math.max(n, 1), max);
}

function clampHours(v: unknown): number {
  const n = typeof v === "number" && Number.isFinite(v) ? Math.floor(v) : 24;
  return Math.min(Math.max(n, 1), 24 * 30);
}

/** 执行读工具 */
export async function executeReadTool(name: string, args: Record<string, unknown>): Promise<ToolResult> {
  const client = getSupabaseClient();
  try {
    switch (name) {
      case "query_logs": {
        const since = new Date(Date.now() - clampHours(args.hours) * 3600_000).toISOString();
        let q = client
          .from("waf_logs")
          .select("id, created_at, client_ip, method, uri, action, category, severity, matched_rule_id, matched_rule_name, matched_data, status_code, verdict, verdict_note")
          .gte("created_at", since)
          .order("created_at", { ascending: false })
          .limit(clampLimit(args.limit, 20, 100));
        if (typeof args.action === "string" && args.action) q = q.eq("action", args.action);
        if (typeof args.category === "string" && args.category) q = q.eq("category", args.category);
        if (typeof args.verdict === "string" && args.verdict) q = q.eq("verdict", args.verdict);
        if (typeof args.client_ip === "string" && args.client_ip) q = q.eq("client_ip", args.client_ip);
        if (typeof args.keyword === "string" && args.keyword) q = q.ilike("uri", `%${args.keyword}%`);
        const { data, error } = await q;
        if (error) throw new Error(error.message);
        return { ok: true, data: { total: data?.length ?? 0, items: data ?? [] } };
      }
      case "get_log": {
        const { data, error } = await client.from("waf_logs").select("*").eq("id", String(args.id ?? "")).maybeSingle();
        if (error) throw new Error(error.message);
        if (!data) return { ok: false, error: "日志不存在" };
        return { ok: true, data };
      }
      case "get_stats": {
        const since = new Date(Date.now() - clampHours(args.hours) * 3600_000).toISOString();
        const { data, error } = await client
          .from("waf_logs")
          .select("action, category, client_ip, severity, verdict")
          .gte("created_at", since);
        if (error) throw new Error(error.message);
        const rows = data ?? [];
        const byAction: Record<string, number> = {};
        const byCategory: Record<string, number> = {};
        const bySeverity: Record<string, number> = {};
        const byVerdict: Record<string, number> = {};
        const ipCount = new Map<string, number>();
        for (const r of rows) {
          byAction[r.action] = (byAction[r.action] ?? 0) + 1;
          if (r.category) byCategory[r.category] = (byCategory[r.category] ?? 0) + 1;
          if (r.severity) bySeverity[r.severity] = (bySeverity[r.severity] ?? 0) + 1;
          if (r.verdict) byVerdict[r.verdict] = (byVerdict[r.verdict] ?? 0) + 1;
          if (r.client_ip) ipCount.set(r.client_ip, (ipCount.get(r.client_ip) ?? 0) + 1);
        }
        const topIps = [...ipCount.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10)
          .map(([ip, count]) => ({ ip, count }));
        return { ok: true, data: { hours: clampHours(args.hours), total: rows.length, byAction, byCategory, bySeverity, byVerdict, topIps } };
      }
      case "list_apps": {
        const { data, error } = await client
          .from("protected_apps")
          .select("id, name, slug, domain, upstream_url, enabled, mode, rule_set_id, description, created_at")
          .order("created_at", { ascending: true });
        if (error) throw new Error(error.message);
        return { ok: true, data: { items: data ?? [] } };
      }
      case "get_app": {
        const v = String(args.id_or_slug ?? "");
        let q = client.from("protected_apps").select("*");
        q = v.includes("-") ? q.eq("id", v) : q.eq("slug", v);
        const { data, error } = await q.maybeSingle();
        if (error) throw new Error(error.message);
        if (!data) return { ok: false, error: "应用不存在" };
        return { ok: true, data };
      }
      case "list_rulesets": {
        const { data: sets, error } = await client
          .from("rule_sets")
          .select("id, name, version, source, status, is_default, description, created_at")
          .order("created_at", { ascending: true });
        if (error) throw new Error(error.message);
        const { data: counts, error: cErr } = await client.from("waf_rules").select("rule_set_id");
        if (cErr) throw new Error(cErr.message);
        const countMap = new Map<string, number>();
        for (const r of counts ?? []) countMap.set(r.rule_set_id, (countMap.get(r.rule_set_id) ?? 0) + 1);
        const items = (sets ?? []).map((s) => ({ ...s, rule_count: countMap.get(s.id) ?? 0 }));
        return { ok: true, data: { items } };
      }
      case "list_rules": {
        let q = client
          .from("waf_rules")
          .select("id, rule_id, name, category, severity, action, enabled, rule_set_id, description")
          .order("rule_id", { ascending: true })
          .limit(clampLimit(args.limit, 30, 200));
        if (typeof args.ruleset_id === "string" && args.ruleset_id) q = q.eq("rule_set_id", args.ruleset_id);
        if (typeof args.category === "string" && args.category) q = q.eq("category", args.category);
        if (typeof args.enabled === "boolean") q = q.eq("enabled", args.enabled);
        if (typeof args.keyword === "string" && args.keyword) q = q.ilike("name", `%${args.keyword}%`);
        const { data, error } = await q;
        if (error) throw new Error(error.message);
        return { ok: true, data: { total: data?.length ?? 0, items: data ?? [] } };
      }
      case "get_rule": {
        const v = args.id_or_rule_id;
        let q = client.from("waf_rules").select("*");
        if (typeof v === "number" || (typeof v === "string" && /^\d+$/.test(v))) q = q.eq("rule_id", Number(v));
        else q = q.eq("id", String(v ?? ""));
        const { data, error } = await q.limit(1).maybeSingle();
        if (error) throw new Error(error.message);
        if (!data) return { ok: false, error: "规则不存在" };
        return { ok: true, data };
      }
      case "get_settings": {
        const { data, error } = await client.from("waf_settings").select("key, value, updated_at").order("key");
        if (error) throw new Error(error.message);
        return { ok: true, data: { items: data ?? [] } };
      }
      case "list_changes": {
        const { data, error } = await client
          .from("change_logs")
          .select("id, tool, target_type, target_id, description, status, created_at, rolled_back_at")
          .order("created_at", { ascending: false })
          .limit(clampLimit(args.limit, 20, 50));
        if (error) throw new Error(error.message);
        return { ok: true, data: { items: data ?? [] } };
      }
      default:
        return { ok: false, error: `未知读工具: ${name}` };
    }
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "工具执行失败" };
  }
}

// ---------------- 写工具：prepare（快照 + 描述） ----------------

const SEVERITIES = ["critical", "high", "medium", "low"];

async function fetchRow(table: string, id: string): Promise<Record<string, unknown> | null> {
  const client = getSupabaseClient();
  const { data, error } = await client.from(table).select("*").eq("id", id).maybeSingle();
  if (error) throw new Error(error.message);
  return (data as Record<string, unknown> | null) ?? null;
}

function validateSecRule(secRule: string): { name: string; ruleId: number; variables: string; operator: string; pattern: string; category: string; severity: string; action: string } {
  const parsed = parseRuleText(secRule);
  if (parsed.errors.length > 0) throw new Error(`SecRule 解析失败: ${parsed.errors.join("；")}`);
  const chain = parsed.rules.find((c) => c.length > 0 && !c[0].marker);
  if (!chain) throw new Error("SecRule 文本中未包含有效规则（SecAction/SecMarker 请单独说明用途）");
  const head = chain[0];
  if (!head.ruleId) throw new Error("规则缺少 id 动作");
  if (head.ruleId < 1000 || head.ruleId > 9999999) throw new Error("规则 id 应在 1000-9999999 之间");
  return {
    name: head.msg || `规则 ${head.ruleId}`,
    ruleId: head.ruleId,
    variables: head.variables.map((v) => v.collection + (v.key ? `:${v.key}` : "")).join("|"),
    operator: head.operator,
    pattern: head.operatorArg,
    category: "custom",
    severity: head.severity?.toLowerCase() ?? "medium",
    action: head.action,
  };
}

/** 准备写操作：校验参数、读取变更前快照、生成确认描述 */
export async function prepareWriteTool(name: string, args: Record<string, unknown>): Promise<PreparedWrite> {
  const client = getSupabaseClient();
  switch (name) {
    case "create_rule": {
      const secRule = String(args.sec_rule ?? "").trim();
      if (!secRule) throw new Error("缺少 sec_rule");
      // 未指定规则集时统一归入 AI 规则集（写回 args，apply 阶段直接使用）
      const rulesetId = String(args.ruleset_id ?? "") || (await resolveAiRuleSetId());
      args.ruleset_id = rulesetId;
      const meta = validateSecRule(secRule);
      const rs = await fetchRow("rule_sets", rulesetId);
      if (!rs) throw new Error("目标规则集不存在");
      const { data: dup } = await client.from("waf_rules").select("id").eq("rule_set_id", rulesetId).eq("rule_id", meta.ruleId).maybeSingle();
      if (dup) throw new Error(`规则集内已存在 id=${meta.ruleId} 的规则`);
      return {
        tool: name, args, targetType: "rule", targetId: null, before: null,
        summary: `在规则集「${rs.name}」中新建规则 #${meta.ruleId}（${String(args.name ?? meta.name).slice(0, 60)}，${String(args.severity ?? meta.severity)}，动作 ${String(args.action ?? meta.action)}）`,
      };
    }
    case "update_rule": {
      const id = String(args.id ?? "");
      const before = await fetchRow("waf_rules", id);
      if (!before) throw new Error("规则不存在");
      if (typeof args.sec_rule === "string" && args.sec_rule.trim()) {
        const meta = validateSecRule(args.sec_rule.trim());
        const { data: dup } = await client.from("waf_rules").select("id").eq("rule_set_id", before.rule_set_id).eq("rule_id", meta.ruleId).neq("id", id).maybeSingle();
        if (dup) throw new Error(`规则集内已存在 id=${meta.ruleId} 的规则`);
      }
      const changes: string[] = [];
      if (args.enabled !== undefined && args.enabled !== before.enabled) changes.push(args.enabled ? "启用" : "停用");
      if (args.sec_rule) changes.push("修改规则原文");
      if (args.severity) changes.push(`级别→${args.severity}`);
      if (args.action) changes.push(`动作→${args.action}`);
      if (args.name) changes.push("改名");
      if (args.category) changes.push(`类别→${args.category}`);
      if (args.description !== undefined) changes.push("更新描述");
      return {
        tool: name, args, targetType: "rule", targetId: id, before,
        summary: `修改规则 #${before.rule_id}（${String(before.name).slice(0, 50)}）：${changes.join("、") || "字段更新"}`,
      };
    }
    case "delete_rule": {
      const id = String(args.id ?? "");
      const before = await fetchRow("waf_rules", id);
      if (!before) throw new Error("规则不存在");
      return {
        tool: name, args, targetType: "rule", targetId: id, before,
        summary: `删除规则 #${before.rule_id}（${String(before.name).slice(0, 60)}）`,
      };
    }
    case "create_app": {
      const appName = String(args.name ?? "").trim();
      const slug = String(args.slug ?? "").trim();
      const upstream = String(args.upstream_url ?? "").trim();
      if (!appName) throw new Error("缺少应用名称");
      if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(slug)) throw new Error("slug 仅允许小写字母、数字与中划线");
      if (!/^https?:\/\/.+/.test(upstream)) throw new Error("上游地址必须为 http(s):// 开头的合法 URL");
      if (args.mode && !["protection", "detection"].includes(String(args.mode))) throw new Error("模式仅支持 protection / detection");
      const { data: dup } = await client.from("protected_apps").select("id").eq("slug", slug).maybeSingle();
      if (dup) throw new Error(`slug「${slug}」已被占用`);
      return {
        tool: name, args, targetType: "app", targetId: null, before: null,
        summary: `接入新应用「${appName}」（/${slug}/ → ${upstream}，模式 ${String(args.mode ?? "protection")}）`,
      };
    }
    case "update_app": {
      const id = String(args.id ?? "");
      const before = await fetchRow("protected_apps", id);
      if (!before) throw new Error("应用不存在");
      if (args.mode && !["protection", "detection"].includes(String(args.mode))) throw new Error("模式仅支持 protection / detection");
      if (typeof args.upstream_url === "string" && args.upstream_url && !/^https?:\/\/.+/.test(args.upstream_url)) {
        throw new Error("上游地址必须为 http(s):// 开头的合法 URL");
      }
      const changes: string[] = [];
      if (args.mode) changes.push(`模式→${args.mode}`);
      if (args.enabled !== undefined && args.enabled !== before.enabled) changes.push(args.enabled ? "启用" : "停用");
      if (args.upstream_url) changes.push("修改上游");
      if (args.domain !== undefined) changes.push(`域名→${args.domain ?? "（清除）"}`);
      if (args.ruleset_id) changes.push("切换规则集");
      if (args.name) changes.push("改名");
      return {
        tool: name, args, targetType: "app", targetId: id, before,
        summary: `修改应用「${before.name}」：${changes.join("、") || "字段更新"}`,
      };
    }
    case "delete_app": {
      const id = String(args.id ?? "");
      const before = await fetchRow("protected_apps", id);
      if (!before) throw new Error("应用不存在");
      return {
        tool: name, args, targetType: "app", targetId: id, before,
        summary: `删除应用「${before.name}」（slug: ${before.slug}）`,
      };
    }
    case "update_setting": {
      const key = String(args.key ?? "").trim();
      if (!key) throw new Error("缺少配置键 key");
      // 仅允许修改白名单内的配置项，防止 AI 误改/恶意修改关键配置
      const ALLOWED_SETTING_KEYS = new Set([
        "engine_mode", "chat_retention_days", "block_page_title", "block_page_message",
      ]);
      if (!ALLOWED_SETTING_KEYS.has(key)) {
        throw new Error(`配置项 "${key}" 不在允许修改的白名单内（允许：${[...ALLOWED_SETTING_KEYS].join(", ")}）`);
      }
      if (key === "engine_mode" && !["on", "detection", "off"].includes(String(args.value))) {
        throw new Error("engine_mode 仅支持 on / detection / off");
      }
      const { data: row } = await client.from("waf_settings").select("*").eq("key", key).maybeSingle();
      return {
        tool: name, args, targetType: "settings", targetId: key, before: row ?? null,
        summary: `修改平台配置 ${key}：${JSON.stringify(row?.value ?? null)} → ${JSON.stringify(args.value)}`,
      };
    }
    case "mark_log": {
      const id = String(args.id ?? "");
      const before = await fetchRow("waf_logs", id);
      if (!before) throw new Error("日志不存在");
      const verdict = args.verdict;
      if (verdict !== null && !["false_positive", "confirmed", "missed"].includes(String(verdict))) {
        throw new Error("verdict 仅支持 false_positive / confirmed / missed / null");
      }
      const label = verdict === null ? "清除标记" : verdict === "false_positive" ? "标记误报" : verdict === "confirmed" ? "确认攻击" : "标记漏报";
      return {
        tool: name, args, targetType: "log", targetId: id, before: { verdict: before.verdict, verdict_note: before.verdict_note },
        summary: `日志研判：${label}（${before.method} ${String(before.uri ?? "").slice(0, 60)}）${args.note ? `，备注：${String(args.note).slice(0, 50)}` : ""}`,
      };
    }
    case "rollback_change": {
      const changeId = String(args.change_id ?? "");
      const change = await fetchRow("change_logs", changeId);
      if (!change) throw new Error("变更记录不存在");
      if (change.status !== "applied") throw new Error("该变更已被回滚，不能重复回滚");
      return {
        tool: name, args, targetType: String(change.target_type), targetId: (change.target_id as string) ?? null, before: change,
        summary: `回滚变更：${String(change.description).slice(0, 80)}`,
      };
    }
    case "save_audit_report": {
      const title = String(args.title ?? "").trim();
      const report = String(args.report ?? "").trim();
      if (!title) throw new Error("缺少报告标题 title");
      if (report.length < 100) throw new Error("报告内容过短（少于 100 字符），请先生成完整审计报告再保存");
      const rangeHours = typeof args.range_hours === "number" && Number.isFinite(args.range_hours)
        ? Math.min(Math.max(Math.floor(args.range_hours), 1), 24 * 30)
        : 24;
      return {
        tool: name, args, targetType: "audit_report", targetId: null, before: null,
        summary: `保存安全审计报告「${title.slice(0, 60)}」（统计窗口 ${rangeHours}h，正文 ${report.length} 字符）`,
      };
    }
    default:
      throw new Error(`未知写工具: ${name}`);
  }
}

// ---------------- 写工具：apply（执行 + 记录 + 热生效） ----------------

async function recordChange(p: PreparedWrite, after: unknown): Promise<string> {
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("change_logs")
    .insert({
      tool: p.tool,
      target_type: p.targetType,
      target_id: p.targetId,
      description: p.summary,
      before_state: (p.before ?? null) as never,
      after_state: (after ?? null) as never,
      status: "applied",
      source: "ai-chat",
    })
    .select("id")
    .single();
  if (error) throw new Error(`变更记录写入失败: ${error.message}`);
  return data.id as string;
}

/** 执行已确认的写操作，返回 { changeId, result } */
export async function applyWriteTool(p: PreparedWrite): Promise<{ changeId: string; result: ToolResult }> {
  const client = getSupabaseClient();
  const args = p.args;
  let after: unknown = null;
  let targetId = p.targetId;

  switch (p.tool) {
    case "create_rule": {
      const secRule = String(args.sec_rule).trim();
      const meta = validateSecRule(secRule);
      const severity = SEVERITIES.includes(String(args.severity ?? "")) ? String(args.severity) : meta.severity;
      // AI 规则统一命名格式：AI-<rule_id>（未显式命名时）
      const ruleName = String(args.name ?? `AI-${meta.ruleId}`).slice(0, 255);
      const { data, error } = await client
        .from("waf_rules")
        .insert({
          rule_set_id: String(args.ruleset_id),
          rule_id: meta.ruleId,
          name: ruleName,
          description: String(args.description ?? meta.name),
          category: String(args.category ?? meta.category),
          severity,
          action: args.action === "log" ? "log" : meta.action,
          enabled: args.enabled !== false,
          variables: meta.variables.slice(0, 255),
          operator: meta.operator,
          pattern: meta.pattern,
          sec_rule: secRule,
        })
        .select("id, rule_id, name")
        .single();
      if (error) throw new Error(error.message);
      after = data;
      targetId = data.id as string;
      break;
    }
    case "update_rule": {
      const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
      if (typeof args.sec_rule === "string" && args.sec_rule.trim()) {
        const meta = validateSecRule(args.sec_rule.trim());
        patch.sec_rule = args.sec_rule.trim();
        patch.rule_id = meta.ruleId;
        patch.variables = meta.variables.slice(0, 255);
        patch.operator = meta.operator;
        patch.pattern = meta.pattern;
        if (!args.name) patch.name = meta.name.slice(0, 255);
        if (!args.action) patch.action = meta.action;
        if (!args.severity) patch.severity = meta.severity;
      }
      for (const k of ["name", "description", "category"] as const) {
        if (typeof args[k] === "string") patch[k] = args[k];
      }
      if (typeof args.severity === "string" && SEVERITIES.includes(args.severity)) patch.severity = args.severity;
      if (args.action === "block" || args.action === "log") patch.action = args.action;
      if (typeof args.enabled === "boolean") patch.enabled = args.enabled;
      const { data, error } = await client.from("waf_rules").update(patch).eq("id", String(args.id)).select("id, rule_id, name, enabled").single();
      if (error) throw new Error(error.message);
      after = { ...patch, id: data.id };
      break;
    }
    case "delete_rule": {
      const { error } = await client.from("waf_rules").delete().eq("id", String(args.id));
      if (error) throw new Error(error.message);
      after = null;
      break;
    }
    case "create_app": {
      const { data, error } = await client
        .from("protected_apps")
        .insert({
          name: String(args.name).trim(),
          slug: String(args.slug).trim(),
          upstream_url: String(args.upstream_url).trim(),
          domain: args.domain ? String(args.domain) : null,
          mode: args.mode === "detection" ? "detection" : "protection",
          rule_set_id: args.ruleset_id ? String(args.ruleset_id) : null,
          description: String(args.description ?? ""),
          enabled: true,
        })
        .select("id, name, slug")
        .single();
      if (error) throw new Error(error.message);
      after = data;
      targetId = data.id as string;
      break;
    }
    case "update_app": {
      const patch: Record<string, unknown> = { updated_at: new Date().toISOString() };
      for (const k of ["name", "upstream_url", "description", "mode", "ruleset_id"] as const) {
        if (args[k] !== undefined && args[k] !== null) patch[k] = args[k];
      }
      if (args.domain !== undefined) patch.domain = args.domain === null ? null : String(args.domain);
      if (typeof args.enabled === "boolean") patch.enabled = args.enabled;
      const { data, error } = await client.from("protected_apps").update(patch).eq("id", String(args.id)).select("id, name, slug, enabled, mode").single();
      if (error) throw new Error(error.message);
      after = { ...patch, id: data.id };
      break;
    }
    case "delete_app": {
      const { error } = await client.from("protected_apps").delete().eq("id", String(args.id));
      if (error) throw new Error(error.message);
      after = null;
      break;
    }
    case "update_setting": {
      const key = String(args.key);
      const value = args.value as never;
      const { data, error } = await client
        .from("waf_settings")
        .upsert({ key, value, updated_at: new Date().toISOString() }, { onConflict: "key" })
        .select("key, value")
        .single();
      if (error) throw new Error(error.message);
      after = data;
      break;
    }
    case "mark_log": {
      const verdict = args.verdict === null ? null : String(args.verdict);
      const patch = {
        verdict,
        verdict_note: args.note ? String(args.note) : null,
        verdict_at: verdict ? new Date().toISOString() : null,
      };
      const { data, error } = await client.from("waf_logs").update(patch).eq("id", String(args.id)).select("id, verdict").single();
      if (error) throw new Error(error.message);
      after = patch;
      break;
    }
    case "rollback_change": {
      const change = p.before as Record<string, unknown>;
      const rollbackResult = await executeRollback(change);
      after = rollbackResult;
      // 更新原变更记录状态
      await client
        .from("change_logs")
        .update({ status: "rolled_back", rolled_back_at: new Date().toISOString() })
        .eq("id", String(args.change_id));
      break;
    }
    case "save_audit_report": {
      const report = String(args.report);
      const { data, error } = await client
        .from("audit_reports")
        .insert({
          title: String(args.title).slice(0, 255),
          report,
          range_hours: typeof args.range_hours === "number" ? Math.min(Math.max(Math.floor(args.range_hours), 1), 24 * 30) : 24,
          summary: args.summary ? String(args.summary).slice(0, 500) : report.replace(/[#*`>\-]/g, "").slice(0, 200),
          model: "ai-chat",
        })
        .select("id, title")
        .single();
      if (error) throw new Error(error.message);
      after = data;
      targetId = data.id as string;
      break;
    }
    default:
      throw new Error(`未知写工具: ${p.tool}`);
  }

  const changeId = await recordChange({ ...p, targetId }, after);
  // 网关热生效（mark_log/save_audit_report 不影响检测链路，无需 reload）
  if (p.tool !== "mark_log" && p.tool !== "save_audit_report") {
    await triggerGatewayReload(`ai-tool:${p.tool}`);
  }
  return { changeId, result: { ok: true, data: { change_id: changeId, applied: p.summary } } };
}

/** 执行回滚：按变更类型反向应用快照 */
async function executeRollback(change: Record<string, unknown>): Promise<unknown> {
  const client = getSupabaseClient();
  const tool = String(change.tool);
  const before = change.before_state as Record<string, unknown> | null;
  const after = change.after_state as Record<string, unknown> | null;

  switch (tool) {
    case "create_rule": {
      const id = (after?.id as string) ?? (change.target_id as string);
      const { error } = await client.from("waf_rules").delete().eq("id", id);
      if (error) throw new Error(error.message);
      return { rolled_back: "create_rule", deleted_rule_id: id };
    }
    case "update_rule": {
      if (!before) throw new Error("缺少变更前快照，无法回滚");
      const { error } = await client.from("waf_rules").update({
        name: before.name, description: before.description, category: before.category,
        severity: before.severity, action: before.action, enabled: before.enabled,
        variables: before.variables, operator: before.operator, pattern: before.pattern,
        sec_rule: before.sec_rule, rule_id: before.rule_id,
        updated_at: new Date().toISOString(),
      }).eq("id", String(before.id));
      if (error) throw new Error(error.message);
      return { rolled_back: "update_rule", rule_id: before.id };
    }
    case "delete_rule": {
      if (!before) throw new Error("缺少变更前快照，无法回滚");
      const { error } = await client.from("waf_rules").insert({
        id: before.id, rule_set_id: before.rule_set_id, rule_id: before.rule_id,
        name: before.name, description: before.description, category: before.category,
        severity: before.severity, action: before.action, enabled: before.enabled,
        variables: before.variables, operator: before.operator, pattern: before.pattern,
        sec_rule: before.sec_rule, sort_order: before.sort_order ?? 0,
      });
      if (error) throw new Error(error.message);
      return { rolled_back: "delete_rule", restored_rule_id: before.id };
    }
    case "create_app": {
      const id = (after?.id as string) ?? (change.target_id as string);
      const { error } = await client.from("protected_apps").delete().eq("id", id);
      if (error) throw new Error(error.message);
      return { rolled_back: "create_app", deleted_app_id: id };
    }
    case "update_app": {
      if (!before) throw new Error("缺少变更前快照，无法回滚");
      const { error } = await client.from("protected_apps").update({
        name: before.name, domain: before.domain, upstream_url: before.upstream_url,
        mode: before.mode, enabled: before.enabled, rule_set_id: before.rule_set_id,
        description: before.description, updated_at: new Date().toISOString(),
      }).eq("id", String(before.id));
      if (error) throw new Error(error.message);
      return { rolled_back: "update_app", app_id: before.id };
    }
    case "delete_app": {
      if (!before) throw new Error("缺少变更前快照，无法回滚");
      const { error } = await client.from("protected_apps").insert({
        id: before.id, name: before.name, slug: before.slug, domain: before.domain,
        upstream_url: before.upstream_url, mode: before.mode, enabled: before.enabled,
        rule_set_id: before.rule_set_id, description: before.description,
      });
      if (error) throw new Error(error.message);
      return { rolled_back: "delete_app", restored_app_id: before.id };
    }
    case "update_setting": {
      const key = String(change.target_id);
      if (before) {
        const { error } = await client.from("waf_settings")
          .update({ value: before.value as never, updated_at: new Date().toISOString() })
          .eq("key", key);
        if (error) throw new Error(error.message);
      } else {
        const { error } = await client.from("waf_settings").delete().eq("key", key);
        if (error) throw new Error(error.message);
      }
      return { rolled_back: "update_setting", key };
    }
    case "mark_log": {
      const targetId = String(change.target_id);
      const { error } = await client.from("waf_logs").update({
        verdict: (before?.verdict as string) ?? null,
        verdict_note: (before?.verdict_note as string) ?? null,
        verdict_at: before?.verdict ? new Date().toISOString() : null,
      }).eq("id", targetId);
      if (error) throw new Error(error.message);
      return { rolled_back: "mark_log", log_id: targetId };
    }
    case "save_audit_report": {
      const id = (after?.id as string) ?? String(change.target_id);
      const { error } = await client.from("audit_reports").delete().eq("id", id);
      if (error) throw new Error(error.message);
      return { rolled_back: "save_audit_report", deleted_report_id: id };
    }
    default:
      throw new Error(`不支持回滚的变更类型: ${tool}`);
  }
}
