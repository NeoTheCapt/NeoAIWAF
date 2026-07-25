// 规则：列表（过滤/分页）/ 创建（解析 SecRule 入库）

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { parseRuleText, inferCategory } from "@/lib/waf/parser";
import { invalidateRuleCache } from "@/lib/waf/store";
import { triggerGatewayReload } from "@/lib/waf/reload";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  try {
    const sp = request.nextUrl.searchParams;
    const setId = sp.get("set_id");
    const category = sp.get("category");
    const severity = sp.get("severity");
    const enabled = sp.get("enabled");
    const q = sp.get("q");
    const page = Math.max(1, parseInt(sp.get("page") ?? "1", 10) || 1);
    const pageSize = Math.min(200, Math.max(1, parseInt(sp.get("page_size") ?? "50", 10) || 50));

    const client = getSupabaseClient();
    let query = client
      .from("waf_rules")
      .select(
        "id, rule_set_id, rule_id, name, description, category, severity, action, enabled, variables, operator, pattern, sec_rule, created_at",
        { count: "exact" }
      )
      .order("rule_id", { ascending: true })
      .range((page - 1) * pageSize, page * pageSize - 1);

    if (setId) query = query.eq("rule_set_id", setId);
    if (category) query = query.eq("category", category);
    if (severity) query = query.eq("severity", severity);
    if (enabled === "true" || enabled === "false") query = query.eq("enabled", enabled === "true");
    if (q) query = query.ilike("name", `%${q}%`);

    const { data, error, count } = await query;
    if (error) throw new Error(`查询规则失败: ${error.message}`);
    return ok({ items: data ?? [], total: count ?? 0, page, page_size: pageSize });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "查询失败", 500);
  }
}

export async function POST(request: NextRequest) {
  try {
    const body = (await request.json()) as {
      rule_set_id?: string;
      sec_rule?: string;
      enabled?: boolean;
      action_override?: "block" | "log";
    };
    if (!body.rule_set_id) return fail("缺少 rule_set_id");
    if (!body.sec_rule?.trim()) return fail("SecRule 内容不能为空");

    const { rules, errors } = parseRuleText(body.sec_rule);
    if (errors.length > 0) return fail(`规则解析失败: ${errors[0]}`);
    if (rules.length !== 1 || rules[0].length !== 1) {
      return fail("单条创建仅支持一条非链式 SecRule");
    }
    const parsed = rules[0][0];

    const client = getSupabaseClient();
    // 同集内 rule_id 唯一性校验
    const { data: dup, error: dupError } = await client
      .from("waf_rules")
      .select("id")
      .eq("rule_set_id", body.rule_set_id)
      .eq("rule_id", parsed.ruleId)
      .limit(1);
    if (dupError) throw new Error(`校验规则 ID 失败: ${dupError.message}`);
    if (dup && dup.length > 0) return fail(`规则 ID ${parsed.ruleId} 在该规则集中已存在`);

    const { data, error } = await client
      .from("waf_rules")
      .insert({
        rule_set_id: body.rule_set_id,
        rule_id: parsed.ruleId,
        name: parsed.msg,
        description: null,
        category: inferCategory(parsed),
        severity: parsed.severity,
        action: body.action_override ?? parsed.action,
        enabled: body.enabled ?? true,
        variables: parsed.variables
          .map((v) => (v.key ? `${v.collection}:${v.key}` : v.collection))
          .join("|"),
        operator: parsed.operator,
        pattern: parsed.operatorArg,
        sec_rule: body.sec_rule.trim(),
      })
      .select()
      .single();
    if (error) throw new Error(`创建规则失败: ${error.message}`);
    invalidateRuleCache(body.rule_set_id);
    void triggerGatewayReload("规则创建");
    return ok(data);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "创建失败", 500);
  }
}
