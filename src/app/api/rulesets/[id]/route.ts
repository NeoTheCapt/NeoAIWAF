// 规则集：更新（含激活/归档）/ 删除

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { invalidateRuleCache } from "@/lib/waf/store";
import { triggerGatewayReload } from "@/lib/waf/reload";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

// 规则集详情（含规则统计）
export async function GET(_request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const client = getSupabaseClient();
    const { data, error } = await client.from("rule_sets").select("*").eq("id", id).single();
    if (error || !data) return fail("规则集不存在", 404);
    const { count: ruleCount } = await client
      .from("waf_rules")
      .select("id", { count: "exact", head: true })
      .eq("rule_set_id", id);
    const { count: enabledCount } = await client
      .from("waf_rules")
      .select("id", { count: "exact", head: true })
      .eq("rule_set_id", id)
      .eq("enabled", true);
    return ok({ ...data, rule_count: ruleCount ?? 0, enabled_rule_count: enabledCount ?? 0 });
  } catch (e) {
    return fail(e instanceof Error ? e.message : "查询失败", 500);
  }
}

export async function PATCH(request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const body = (await request.json()) as Record<string, unknown>;
    const allowed = ["name", "version", "description", "status", "is_default"] as const;
    const patch: Record<string, unknown> = {};
    for (const key of allowed) {
      if (key in body) patch[key] = body[key];
    }
    if (patch.status && !["active", "draft", "archived"].includes(patch.status as string)) {
      return fail("状态仅支持 active / draft / archived");
    }
    if (Object.keys(patch).length === 0) return fail("没有可更新的字段");
    patch.updated_at = new Date().toISOString();

    const client = getSupabaseClient();
    if (patch.is_default === true) {
      const { error: unsetError } = await client
        .from("rule_sets")
        .update({ is_default: false })
        .neq("id", id);
      if (unsetError) throw new Error(`重置默认规则集失败: ${unsetError.message}`);
    }

    const { data, error } = await client
      .from("rule_sets")
      .update(patch)
      .eq("id", id)
      .select()
      .maybeSingle();
    if (error) throw new Error(`更新规则集失败: ${error.message}`);
    if (!data) return fail("规则集不存在", 404);
    invalidateRuleCache(id);
    void triggerGatewayReload("规则集更新");
    return ok(data);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "更新失败", 500);
  }
}

export async function DELETE(_request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const client = getSupabaseClient();
    const { data: set, error: queryError } = await client
      .from("rule_sets")
      .select("id, is_default")
      .eq("id", id)
      .maybeSingle();
    if (queryError) throw new Error(`查询规则集失败: ${queryError.message}`);
    if (!set) return fail("规则集不存在", 404);
    if (set.is_default) return fail("默认规则集不可删除");

    // 解除应用绑定
    const { error: unbindError } = await client
      .from("protected_apps")
      .update({ rule_set_id: null })
      .eq("rule_set_id", id);
    if (unbindError) throw new Error(`解除应用绑定失败: ${unbindError.message}`);

    const { error } = await client.from("rule_sets").delete().eq("id", id);
    if (error) throw new Error(`删除规则集失败: ${error.message}`);
    invalidateRuleCache(id);
    void triggerGatewayReload("规则集删除");
    return ok({ deleted: true });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "删除失败", 500);
  }
}
