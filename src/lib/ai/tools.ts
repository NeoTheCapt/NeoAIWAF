// AI 助手工具注册表：读工具直接执行，写工具带确认/快照/回滚
// 工具的 description 会注入系统提示词，模型按 tool_call 协议调用

import { getSupabaseClient } from "@/storage/database/supabase-client";
import { readPages } from "@/storage/database/pages";
import { literalPattern } from "@/lib/admin-list-query";
import { appColumns, appDetailColumns, appLookupColumn, logColumns, logDetailColumns, logForModel, visibleSettings } from "./read-policy";
import { confirmRuleTarget, planRuleTarget, type RuleTarget } from "./rule-target";
import { aiSetting, appPatch, finishChange, requireChangedRow, restoreApp, reversePatch, rollbackOnce } from "./changes";
import { invalidateSettingsCache } from "@/lib/waf/store";
import { auditCounts, auditWindow } from "./audit-counts";
import { readRule, ruleOptions, rulePatch } from "@/lib/waf/rule-input";
import { triggerGatewayReload } from "@/lib/waf/reload";
import { verdictPatch } from "@/lib/waf/verdict";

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
  ruleTarget?: RuleTarget;
  targetType: string;
  targetId: string | null;
}

/** 准备确认卡时只查询。创建或激活规则集只在批准后进行。 */
async function readRuleTarget(args: Record<string, unknown>): Promise<RuleTarget> {
  const id = String(args.ruleset_id ?? "").trim();
  const query = getSupabaseClient().from("rule_sets").select("id, name, status");
  const { data, error } = await (id
    ? query.eq("id", id)
    : query.eq("source", "ai").neq("status", "archived").order("created_at").order("id").limit(1)
  ).maybeSingle();
  if (error) throw new Error("查询目标规则集失败");
  return planRuleTarget(data, !!id);
}

async function resolveApprovedRuleSet(p: PreparedWrite): Promise<string> {
  if (!p.ruleTarget) throw new Error("缺少已确认的目标规则集");
  const client = getSupabaseClient();
  return confirmRuleTarget(p.ruleTarget, await readRuleTarget(p.args), {
    async activate(id) {
      const { error } = await client.from("rule_sets")
        .update({ status: "active", updated_at: new Date().toISOString() })
        .eq("id", id).eq("status", "draft").eq("source", "ai").select("id").single();
      if (error) throw new Error("激活 AI 规则集失败，请重新确认");
    },
    async create() {
      const { data, error } = await client.from("rule_sets").insert({
        name: "AI Generated Rules", version: "1.0.0", source: "ai",
        description: "AI 助手创建的规则统一归集于此，绑定到应用后参与检测。",
        status: "active", is_default: false,
      }).select("id").single();
      if (error) throw new Error("创建 AI 规则集失败");
      return data.id;
    },
  });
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
    description: "获取单条日志的规则命中信息和研判状态，不返回原始请求头和请求体",
    params: `{"id": string}`,
  },
  {
    name: "get_stats",
    kind: "read",
    description: "获取指定时间内的请求和动作总量。分类、级别、研判和 Top IP 来自最近的安全事件样本，引用时注明样本量",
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
    description: "读取引擎模式、检测阈值、保留期限及 AI 数值配置",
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
    description: "修改 engine_mode（on 拦截、detection 仅记录、off 旁路）或 chat_retention_days（0-365 的整数，0 为永久）",
    params: `{"key": "engine_mode"|"chat_retention_days", "value": string 或 number}`,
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
          .select(logColumns, { count: "exact" })
          .gte("created_at", since)
          .order("created_at", { ascending: false }).order("id", { ascending: false })
          .limit(clampLimit(args.limit, 20, 100));
        if (typeof args.action === "string" && args.action) q = q.eq("action", args.action);
        if (typeof args.category === "string" && args.category) q = q.eq("category", args.category);
        if (typeof args.verdict === "string" && args.verdict) q = q.eq("verdict", args.verdict);
        if (typeof args.client_ip === "string" && args.client_ip) q = q.eq("client_ip", args.client_ip);
        if (typeof args.keyword === "string" && args.keyword) q = q.ilike("uri", literalPattern(args.keyword));
        const { data, count, error } = await q;
        if (error) throw new Error(error.message);
        return { ok: true, data: { total: count ?? 0, items: (data ?? []).map(logForModel) } };
      }
      case "get_log": {
        const { data, error } = await client.from("waf_logs").select(logDetailColumns).eq("id", String(args.id ?? "")).maybeSingle();
        if (error) throw new Error(error.message);
        if (!data) return { ok: false, error: "日志不存在" };
        return { ok: true, data: logForModel(data) };
      }
      case "get_stats": {
        const hours = clampHours(args.hours);
        const window = auditWindow(hours);
        const [events, passed, sample] = await Promise.all([
          auditCounts(client, window),
          client.from("waf_logs").select("id", { count: "exact", head: true })
            .eq("action", "passed").gte("created_at", window.since).lt("created_at", window.until),
          client.from("waf_logs").select("category, client_ip, severity, verdict")
            .in("action", ["blocked", "detected"]).gte("created_at", window.since).lt("created_at", window.until)
            .order("created_at", { ascending: false }).order("id", { ascending: false }).limit(1000),
        ]);
        if (passed.error || passed.count === null) throw new Error(passed.error?.message ?? "放行计数缺失");
        if (sample.error) throw new Error(sample.error.message);
        const rows = sample.data ?? [];
        const byAction = { blocked: events.blocked, detected: events.detected, passed: passed.count };
        const byCategory: Record<string, number> = {};
        const bySeverity: Record<string, number> = {};
        const byVerdict: Record<string, number> = {};
        const ipCount = new Map<string, number>();
        for (const r of rows) {
          if (r.category) byCategory[r.category] = (byCategory[r.category] ?? 0) + 1;
          if (r.severity) bySeverity[r.severity] = (bySeverity[r.severity] ?? 0) + 1;
          if (r.verdict) byVerdict[r.verdict] = (byVerdict[r.verdict] ?? 0) + 1;
          if (r.client_ip) ipCount.set(r.client_ip, (ipCount.get(r.client_ip) ?? 0) + 1);
        }
        const topIps = [...ipCount.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10)
          .map(([ip, count]) => ({ ip, count }));
        return { ok: true, data: {
          hours, ...window, total: events.event_count + passed.count, byAction,
          sample_size: rows.length, byCategory, bySeverity, byVerdict, topIps,
        } };
      }
      case "list_apps": {
        const items = await readPages("查询应用", (from, to) => client.from("protected_apps")
          .select(appColumns, from === 0 ? { count: "exact" } : {})
          .order("created_at").order("id").range(from, to));
        return { ok: true, data: { items } };
      }
      case "get_app": {
        const v = String(args.id_or_slug ?? "").trim();
        const { data, error } = await client.from("protected_apps").select(appDetailColumns)
          .eq(appLookupColumn(v), v).maybeSingle();
        if (error) throw new Error(error.message);
        if (!data) return { ok: false, error: "应用不存在" };
        return { ok: true, data };
      }
      case "list_rulesets": {
        const [sets, counts] = await Promise.all([
          readPages("查询规则集", (from, to) => client.from("rule_sets")
            .select("id, name, version, source, status, is_default, description, created_at", from === 0 ? { count: "exact" } : {})
            .order("created_at").order("id").range(from, to)),
          readPages("统计规则", (from, to) => client.from("waf_rules")
            .select("rule_set_id", from === 0 ? { count: "exact" } : {})
            .order("rule_set_id").order("id").range(from, to)),
        ]);
        const countMap = new Map<string, number>();
        for (const r of counts) countMap.set(r.rule_set_id, (countMap.get(r.rule_set_id) ?? 0) + 1);
        const items = sets.map((s) => ({ ...s, rule_count: countMap.get(s.id) ?? 0 }));
        return { ok: true, data: { items } };
      }
      case "list_rules": {
        let q = client
          .from("waf_rules")
          .select("id, rule_id, name, category, severity, action, enabled, rule_set_id, description", { count: "exact" })
          .order("rule_id").order("id")
          .limit(clampLimit(args.limit, 30, 200));
        if (typeof args.ruleset_id === "string" && args.ruleset_id) q = q.eq("rule_set_id", args.ruleset_id);
        if (typeof args.category === "string" && args.category) q = q.eq("category", args.category);
        if (typeof args.enabled === "boolean") q = q.eq("enabled", args.enabled);
        if (typeof args.keyword === "string" && args.keyword) q = q.ilike("name", literalPattern(args.keyword));
        const { data, count, error } = await q;
        if (error) throw new Error(error.message);
        return { ok: true, data: { total: count ?? 0, items: data ?? [] } };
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
        const { data, error } = await client.from("waf_settings").select("key, value, updated_at").in("key", visibleSettings).order("key");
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

async function fetchRow(table: string, id: string): Promise<Record<string, unknown> | null> {
  const client = getSupabaseClient();
  const { data, error } = await client.from(table).select("*").eq("id", id).maybeSingle();
  if (error) throw new Error(error.message);
  return (data as Record<string, unknown> | null) ?? null;
}

function newRule(args: Record<string, unknown>) {
  const fields = readRule(args.sec_rule);
  if (fields.rule_id < 1000 || fields.rule_id > 9999999) throw new Error("规则 id 应在 1000-9999999 之间");
  return {
    ...fields,
    name: `AI-${fields.rule_id}`,
    description: fields.name,
    enabled: true,
    ...ruleOptions(args),
  };
}

/** 准备写操作：校验参数、读取变更前快照、生成确认描述 */
export async function prepareWriteTool(name: string, args: Record<string, unknown>): Promise<PreparedWrite> {
  const client = getSupabaseClient();
  switch (name) {
    case "create_rule": {
      const meta = newRule(args);
      const ruleTarget = await readRuleTarget(args);
      if (ruleTarget.id) {
        const { data: dup, error } = await client.from("waf_rules").select("id")
          .eq("rule_set_id", ruleTarget.id).eq("rule_id", meta.rule_id).maybeSingle();
        if (error) throw new Error("无法检查规则编号是否重复");
        if (dup) throw new Error(`规则集内已存在 id=${meta.rule_id} 的规则`);
      }
      const prefix = ruleTarget.action === "create" ? "创建并启用规则集" :
        ruleTarget.action === "activate" ? "激活规则集" : "在规则集";
      return {
        tool: name, args, targetType: "rule", targetId: null, before: null, ruleTarget,
        summary: `${prefix}「${ruleTarget.name}」${ruleTarget.action === "use" ? "中" : "，并"}新建规则 #${meta.rule_id}（${meta.name.slice(0, 60)}，${meta.severity}，动作 ${meta.action}，${meta.enabled ? "启用" : "停用"}）`,
      };
    }
    case "update_rule": {
      const id = String(args.id ?? "");
      const before = await fetchRow("waf_rules", id);
      if (!before) throw new Error("规则不存在");
      const patch = rulePatch(args);
      if (patch.rule_id !== undefined) {
        if (patch.rule_id < 1000 || patch.rule_id > 9999999) throw new Error("规则 id 应在 1000-9999999 之间");
        const { data: dup, error } = await client.from("waf_rules").select("id")
          .eq("rule_set_id", before.rule_set_id).eq("rule_id", patch.rule_id).neq("id", id).maybeSingle();
        if (error) throw new Error("无法检查规则编号是否重复");
        if (dup) throw new Error(`规则集内已存在 id=${patch.rule_id} 的规则`);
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
      appPatch(args);
      if (!upstream) throw new Error("上游地址不能为空");
      const { data: dup, error } = await client.from("protected_apps").select("id").eq("slug", slug).maybeSingle();
      if (error) throw new Error("查询应用失败");
      if (dup) throw new Error(`slug「${slug}」已被占用`);
      return {
        tool: name, args, targetType: "app", targetId: null, before: null,
        summary: `接入新应用「${appName}」（/${slug}/ → ${upstream}，模式 ${String(args.mode ?? "protection")}）`,
      };
    }
    case "update_app": {
      const id = String(args.id ?? "");
      const { data: before, error } = await client.from("protected_apps")
        .select("id, name, domain, upstream_url, mode, enabled, rule_set_id, description, updated_at")
        .eq("id", id).maybeSingle();
      if (error) throw new Error("无法读取应用配置");
      if (!before) throw new Error("应用不存在");
      appPatch(args);
      const changes: string[] = [];
      if (args.mode) changes.push(`模式→${args.mode}`);
      if (args.enabled !== undefined && args.enabled !== before.enabled) changes.push(args.enabled ? "启用" : "停用");
      if (args.upstream_url) changes.push("修改上游");
      if (args.domain !== undefined) changes.push(`域名→${args.domain ?? "（清除）"}`);
      if (args.ruleset_id !== undefined) changes.push(args.ruleset_id ? "切换规则集" : "使用默认规则集");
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
      const setting = aiSetting(args);
      const { key, value } = setting;
      const { data: row, error } = await client.from("waf_settings").select("key,value,updated_at").eq("key", key).maybeSingle();
      if (error) throw new Error("读取原配置失败，已取消变更");
      return {
        tool: name, args: setting, targetType: "settings", targetId: key, before: row ?? null,
        summary: `修改平台配置 ${key}：${JSON.stringify(row?.value ?? null)} → ${JSON.stringify(value)}`,
      };
    }
    case "mark_log": {
      const { verdict } = verdictPatch(args, "ai");
      const id = String(args.id ?? "");
      const { data: before, error } = await client.from("waf_logs")
        .select("method, uri, verdict, verdict_note, verdict_at, verdict_by").eq("id", id).maybeSingle();
      if (error) throw new Error("无法读取日志研判信息");
      if (!before) throw new Error("日志不存在");
      const label = verdict === null ? "清除标记" : verdict === "false_positive" ? "标记误报" : verdict === "confirmed" ? "确认攻击" : "标记漏报";
      return {
        tool: name, args, targetType: "log", targetId: id, before: { verdict: before.verdict, verdict_note: before.verdict_note, verdict_at: before.verdict_at, verdict_by: before.verdict_by },
        summary: `日志研判：${label}（${before.method} ${String(before.uri ?? "").slice(0, 60)}）${args.note ? `，备注：${String(args.note).slice(0, 50)}` : ""}`,
      };
    }
    case "rollback_change": {
      const changeId = String(args.change_id ?? "");
      const change = await fetchRow("change_logs", changeId);
      if (!change) throw new Error("变更记录不存在");
      if (change.tool === "rollback_change") throw new Error("回滚记录不能再次回滚");
      if (change.status !== "applied") throw new Error("该变更已处理或正在回滚");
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
      const rangeHours = clampHours(args.range_hours);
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
      const fields = newRule(args);
      const rulesetId = await resolveApprovedRuleSet(p);
      const { data, error } = await client.from("waf_rules")
        .insert({ ...fields, rule_set_id: rulesetId })
        .select("id, rule_id, name, updated_at")
        .single();
      if (error) throw new Error(error.message);
      after = data;
      targetId = data.id as string;
      break;
    }
    case "update_rule": {
      const patch = { ...rulePatch(args), updated_at: new Date().toISOString() };
      const data = requireChangedRow(await client.from("waf_rules").update(patch)
        .eq("id", String(args.id)).eq("updated_at", (p.before as Record<string, unknown>).updated_at)
        .select("id, updated_at").maybeSingle(), "修改规则");
      after = { ...patch, ...data };
      break;
    }
    case "delete_rule": {
      requireChangedRow(await client.from("waf_rules").delete()
        .eq("id", String(args.id)).eq("updated_at", (p.before as Record<string, unknown>).updated_at)
        .select("id").maybeSingle(), "删除规则");
      after = null;
      break;
    }
    case "create_app": {
      const { data, error } = await client.from("protected_apps")
        .insert({ mode: "protection", ...appPatch(args), slug: String(args.slug).trim(), enabled: true })
        .select("id, name, slug, updated_at").single();
      if (error) throw new Error(error.message);
      after = data;
      targetId = data.id as string;
      break;
    }
    case "update_app": {
      const patch = { ...appPatch(args), updated_at: new Date().toISOString() };
      const data = requireChangedRow(await client.from("protected_apps").update(patch)
        .eq("id", String(args.id)).eq("updated_at", (p.before as Record<string, unknown>).updated_at)
        .select("id, updated_at").maybeSingle(), "修改应用");
      after = { ...patch, ...data };
      break;
    }
    case "delete_app": {
      const id = String(args.id);
      const routes = await readPages("保存应用路由快照", (from, to) => client.from("app_routes")
        .select("*", from === 0 ? { count: "exact" } : {}).eq("app_id", id).order("id").range(from, to));
      const before = p.before as Record<string, unknown>;
      const { data, error } = await client.from("protected_apps").delete()
        .eq("id", id).eq("updated_at", before.updated_at).select("id").maybeSingle();
      if (error) throw new Error(error.message);
      if (!data) throw new Error("应用已变更或删除，请重新确认操作");
      p = { ...p, before: { ...before, app_routes: routes } };
      break;
    }
    case "update_setting": {
      const { key, value } = aiSetting(args);
      const before = p.before as Record<string, unknown> | null;
      const settings = client.from("waf_settings");
      const write = before
        ? settings.update({ value, updated_at: new Date().toISOString() }).eq("key", key).eq("updated_at", before.updated_at)
        : settings.insert({ key, value });
      const data = requireChangedRow(await write.select("key, value, updated_at").maybeSingle(), "修改配置");
      invalidateSettingsCache();
      after = data;
      break;
    }
    case "mark_log": {
      const patch = verdictPatch(args, "ai");
      const before = p.before as Record<string, unknown>;
      const update = client.from("waf_logs").update(patch).eq("id", String(args.id));
      if (before.verdict_at == null) update.is("verdict_at", null);
      else update.eq("verdict_at", before.verdict_at);
      after = requireChangedRow(await update.select("verdict, verdict_note, verdict_at, verdict_by").maybeSingle(), "更新研判");
      break;
    }
    case "rollback_change": {
      const change = p.before as Record<string, unknown>;
      after = await rollbackOnce(async (from, to) => {
        const { data, error } = await client.from("change_logs")
          .update({ status: to, rolled_back_at: to === "rolled_back" ? new Date().toISOString() : null })
          .eq("id", String(args.change_id)).eq("status", from).select("id").maybeSingle();
        if (error) throw new Error("变更状态更新失败");
        return !!data;
      }, () => executeRollback(change));
      // 原记录已保留快照，回滚记录只需引用它。
      p = { ...p, before: { change_id: change.id } };
      break;
    }
    case "save_audit_report": {
      const report = String(args.report);
      const rangeHours = clampHours(args.range_hours);
      const stats = await auditCounts(client, auditWindow(rangeHours));
      const { data, error } = await client
        .from("audit_reports")
        .insert({
          title: String(args.title).slice(0, 255),
          report,
          range_hours: rangeHours,
          stats,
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

  const needsReload = p.targetType !== "log" && p.targetType !== "audit_report";
  const changeId = await finishChange(() => recordChange({ ...p, targetId }, after),
    needsReload ? () => triggerGatewayReload(`ai-tool:${p.tool}`) : undefined);
  return { changeId, result: { ok: true, data: { change_id: changeId, applied: p.summary } } };
}

/** 执行回滚：按变更类型反向应用快照 */
async function executeRollback(change: Record<string, unknown>): Promise<unknown> {
  const client = getSupabaseClient();
  const tool = String(change.tool);
  const before = change.before_state as Record<string, unknown> | null;
  const after = change.after_state as Record<string, unknown> | null;

  switch (tool) {
    case "create_rule":
    case "create_app": {
      const isApp = tool === "create_app";
      const table = isApp ? "protected_apps" : "waf_rules";
      const id = String(after?.id ?? change.target_id);
      if (isApp) {
        const { error, count } = await client.from("app_routes")
          .select("id", { count: "exact", head: true }).eq("app_id", id);
        if (error || count === null) throw new Error("无法确认应用路由状态，已取消回滚");
        if (count > 0) throw new Error("应用创建后已添加路由，不能直接回滚创建操作");
      }
      let version = after?.updated_at;
      // 老版本的创建快照只有 ID。仅在记录自创建后一直未修改时允许撤销。
      if (!version) {
        const row = requireChangedRow(await client.from(table).select("created_at,updated_at")
          .eq("id", id).maybeSingle(), "查询创建记录");
        if (!row.created_at || row.created_at !== row.updated_at) throw new Error("目标创建后已修改，不能直接回滚");
        version = row.updated_at;
      }
      requireChangedRow(await client.from(table).delete().eq("id", id)
        .eq("updated_at", version).select("id").maybeSingle(), "撤销创建");
      return { rolled_back: tool, [isApp ? "deleted_app_id" : "deleted_rule_id"]: id };
    }
    case "update_rule":
    case "update_app": {
      const { patch, id, version } = reversePatch(tool, before, after);
      const isApp = tool === "update_app";
      requireChangedRow(await client.from(isApp ? "protected_apps" : "waf_rules")
        .update({ ...patch, updated_at: new Date().toISOString() }).eq("id", id)
        .eq("updated_at", version).select("id").maybeSingle(), "回滚修改");
      return { rolled_back: tool, [isApp ? "app_id" : "rule_id"]: id };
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
    case "delete_app": {
      if (!before) throw new Error("缺少变更前快照，无法回滚");
      const id = String(before.id);
      const restoredAt = new Date().toISOString();
      await restoreApp(before, {
        async insertApp(app) {
          const { error } = await client.from("protected_apps").insert({ ...app, updated_at: restoredAt });
          if (error) throw new Error("恢复应用失败，请核对应用标识是否已被占用");
        },
        async insertRoutes(routes) {
          const { error } = await client.from("app_routes").insert(routes);
          if (error) throw new Error("恢复应用路由失败");
        },
        async enable() {
          const { error } = await client.from("protected_apps").update({ enabled: true })
            .eq("id", id).eq("updated_at", restoredAt).select("id").single();
          if (error) throw new Error("恢复应用启用状态失败");
        },
        async removeDisabled() {
          const { error } = await client.from("protected_apps").delete()
            .eq("id", id).eq("enabled", false).eq("updated_at", restoredAt).select("id").single();
          if (error) throw new Error("清理未完成的恢复操作失败");
        },
      });
      return { rolled_back: "delete_app", restored_app_id: before.id };
    }
    case "update_setting": {
      const key = String(change.target_id);
      if (!after || after.key !== key) throw new Error("缺少配置变更快照");
      let version = after.updated_at;
      if (!version) {
        const row = requireChangedRow(await client.from("waf_settings").select("value,updated_at")
          .eq("key", key).maybeSingle(), "读取配置");
        if (row.value !== after.value) throw new Error("配置已修改，不能直接回滚");
        version = row.updated_at;
      }
      const settings = client.from("waf_settings");
      const write = before ? settings.update({ value: before.value, updated_at: new Date().toISOString() }) : settings.delete();
      requireChangedRow(await write.eq("key", key).eq("updated_at", version)
        .select("key").maybeSingle(), "回滚配置");
      invalidateSettingsCache();
      return { rolled_back: "update_setting", key };
    }
    case "mark_log": {
      const targetId = String(change.target_id);
      if (!before || !after || !Object.hasOwn(after, "verdict_at")) throw new Error("缺少研判快照");
      const update = client.from("waf_logs").update({
        verdict: (before?.verdict as string) ?? null,
        verdict_note: (before?.verdict_note as string) ?? null,
        verdict_at: before?.verdict_at ?? null,
        verdict_by: before?.verdict_by ?? null,
      }).eq("id", targetId);
      if (after.verdict_at == null) update.is("verdict_at", null);
      else update.eq("verdict_at", after.verdict_at);
      requireChangedRow(await update.select("id").maybeSingle(), "回滚研判");
      return { rolled_back: "mark_log", log_id: targetId };
    }
    case "save_audit_report": {
      const id = (after?.id as string) ?? String(change.target_id);
      requireChangedRow(await client.from("audit_reports").delete().eq("id", id)
        .select("id").maybeSingle(), "撤销报告归档");
      return { rolled_back: "save_audit_report", deleted_report_id: id };
    }
    default:
      throw new Error(`不支持回滚的变更类型: ${tool}`);
  }
}
