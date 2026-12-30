// 规则：列表（过滤/分页）/ 创建（解析 SecRule 入库）

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { readRule, ruleOptions } from "@/lib/waf/rule-input";
import { literalPattern } from "@/lib/admin-list-query";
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
      .order("id", { ascending: true })
      .range((page - 1) * pageSize, page * pageSize - 1);

    if (setId) query = query.eq("rule_set_id", setId);
    if (category) query = query.eq("category", category);
    if (severity) query = query.eq("severity", severity);
    if (enabled === "true" || enabled === "false") query = query.eq("enabled", enabled === "true");
    if (q) query = query.ilike("name", literalPattern(q));

    const { data, error, count, status } = await query;
    if (status === 416) return fail("页码超出范围", 416);
    if (error) throw new Error(`查询规则失败: ${error.message}`);
    return ok({ items: data ?? [], total: count ?? 0, page, page_size: pageSize });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "查询失败", 500);
  }
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json().catch(() => null) as Record<string, unknown> | null;
    if (!body || typeof body.rule_set_id !== "string" || !body.rule_set_id.trim()) return fail("缺少 rule_set_id");
    const setId = body.rule_set_id.trim();
    let parsed;
    try {
      parsed = { ...readRule(body.sec_rule), ...ruleOptions({ action: body.action_override, enabled: body.enabled }) };
    } catch (err) {
      return fail(err instanceof Error ? err.message : "规则格式无效");
    }

    const { data, error } = await getSupabaseClient().from("waf_rules")
      .insert({ rule_set_id: setId, ...parsed }).select().single();
    if (error?.code === "23505") return fail("同一规则集内的规则编号不可重复", 409);
    if (error) throw new Error("创建规则失败");
    invalidateRuleCache(setId);
    void triggerGatewayReload("规则创建");
    return ok(data);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "创建失败", 500);
  }
}
