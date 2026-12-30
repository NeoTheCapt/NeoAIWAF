// 规则：更新（启停/编辑）/ 删除

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { rulePatch } from "@/lib/waf/rule-input";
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
    const body = await request.json().catch(() => null) as Record<string, unknown> | null;
    if (!body || typeof body !== "object" || Array.isArray(body)) return fail("规则格式错误");
    let patch: ReturnType<typeof rulePatch>;
    try {
      patch = rulePatch(body);
    } catch (err) {
      return fail(err instanceof Error ? err.message : "规则格式无效");
    }

    const { data, error } = await getSupabaseClient().from("waf_rules")
      .update({ ...patch, updated_at: new Date().toISOString() }).eq("id", id).select().maybeSingle();
    if (error?.code === "23505") return fail("同一规则集内的规则编号不可重复", 409);
    if (error) throw new Error("更新规则失败");
    if (!data) return fail("规则不存在", 404);
    invalidateRuleCache(data.rule_set_id);
    void triggerGatewayReload("规则更新");
    return ok(data);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "更新失败", 500);
  }
}

export async function DELETE(_request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const { data, error } = await getSupabaseClient().from("waf_rules")
      .delete().eq("id", id).select("rule_set_id").maybeSingle();
    if (error) throw new Error("删除规则失败");
    if (!data) return fail("规则不存在", 404);
    invalidateRuleCache(data.rule_set_id);
    void triggerGatewayReload("规则删除");
    return ok({ deleted: true });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "删除失败", 500);
  }
}
