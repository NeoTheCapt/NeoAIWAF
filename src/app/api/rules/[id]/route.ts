// 规则：更新（启停/编辑）/ 删除

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { parseRuleText, inferCategory } from "@/lib/waf/parser";
import { invalidateRuleCache } from "@/lib/waf/store";
import { triggerGatewayReload } from "@/lib/waf/reload";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

export async function GET(_request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const client = getSupabaseClient();
    const { data, error } = await client
      .from("waf_rules")
      .select("*")
      .eq("id", id)
      .maybeSingle();
    if (error) return fail(`查询失败: ${error.message}`, 500);
    if (!data) return fail("规则不存在", 404);
    return ok(data);
  } catch (err) {
    return fail(`查询失败: ${err instanceof Error ? err.message : "未知错误"}`, 500);
  }
}

export async function PATCH(request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const body = (await request.json()) as Record<string, unknown>;

    const client = getSupabaseClient();
    const { data: existing, error: queryError } = await client
      .from("waf_rules")
      .select("id, rule_set_id, rule_id")
      .eq("id", id)
      .maybeSingle();
    if (queryError) throw new Error(`查询规则失败: ${queryError.message}`);
    if (!existing) return fail("规则不存在", 404);

    const patch: Record<string, unknown> = {};
    if ("enabled" in body) patch.enabled = Boolean(body.enabled);
    if ("action" in body) {
      if (!["block", "log"].includes(body.action as string)) return fail("action 仅支持 block / log");
      patch.action = body.action;
    }
    if ("severity" in body) {
      if (!["critical", "high", "medium", "low"].includes(body.severity as string)) {
        return fail("severity 不合法");
      }
      patch.severity = body.severity;
    }
    if ("name" in body) patch.name = String(body.name);
    if ("description" in body) patch.description = body.description;

    // 更新 SecRule 原文时重新解析派生字段
    if ("sec_rule" in body && typeof body.sec_rule === "string") {
      const { rules, errors } = parseRuleText(body.sec_rule);
      if (errors.length > 0) return fail(`规则解析失败: ${errors[0]}`);
      if (rules.length !== 1 || rules[0].length !== 1) {
        return fail("仅支持单条非链式 SecRule");
      }
      const parsed = rules[0][0];
      patch.rule_id = parsed.ruleId;
      patch.name = parsed.msg;
      patch.category = inferCategory(parsed);
      patch.severity = parsed.severity;
      patch.action = parsed.action;
      patch.variables = parsed.variables
        .map((v) => (v.key ? `${v.collection}:${v.key}` : v.collection))
        .join("|");
      patch.operator = parsed.operator;
      patch.pattern = parsed.operatorArg;
      patch.sec_rule = body.sec_rule.trim();
    }
    if (Object.keys(patch).length === 0) return fail("没有可更新的字段");
    patch.updated_at = new Date().toISOString();

    const { data, error } = await client
      .from("waf_rules")
      .update(patch)
      .eq("id", id)
      .select()
      .maybeSingle();
    if (error) throw new Error(`更新规则失败: ${error.message}`);
    invalidateRuleCache(existing.rule_set_id);
    void triggerGatewayReload("规则更新");
    return ok(data);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "更新失败", 500);
  }
}

export async function DELETE(_request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const client = getSupabaseClient();
    const { data: existing, error: queryError } = await client
      .from("waf_rules")
      .select("id, rule_set_id")
      .eq("id", id)
      .maybeSingle();
    if (queryError) throw new Error(`查询规则失败: ${queryError.message}`);
    if (!existing) return fail("规则不存在", 404);

    const { error } = await client.from("waf_rules").delete().eq("id", id);
    if (error) throw new Error(`删除规则失败: ${error.message}`);
    invalidateRuleCache(existing.rule_set_id);
    void triggerGatewayReload("规则删除");
    return ok({ deleted: true });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "删除失败", 500);
  }
}
