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
    if ("status" in patch && !["active", "draft", "archived"].includes(String(patch.status))) {
      return fail("状态仅支持 active / draft / archived");
    }
    if ("is_default" in patch && typeof patch.is_default !== "boolean") return fail("默认标记必须为布尔值");
    if (Object.keys(patch).length === 0) return fail("没有可更新的字段");
    patch.updated_at = new Date().toISOString();

    const client = getSupabaseClient();
    const { data: current, error: readError } = await client.from("rule_sets")
      .select("status, is_default, updated_at").eq("id", id).maybeSingle();
    if (readError) throw new Error(`读取规则集失败: ${readError.message}`);
    if (!current) return fail("规则集不存在", 404);
    if (current.is_default && patch.is_default === false) return fail("请先切换到其他默认规则集");
    if ((patch.is_default ?? current.is_default) && (patch.status ?? current.status) !== "active") {
      return fail("默认规则集必须保持激活状态");
    }

    const { data, error } = await client
      .from("rule_sets")
      .update(patch)
      .eq("id", id)
      .eq("updated_at", current.updated_at)
      .eq("is_default", current.is_default)
      .select()
      .maybeSingle();
    if (error) throw new Error(`更新规则集失败: ${error.message}`);
    if (!data) return fail("规则集已变更，请刷新后重试", 409);
    if (patch.is_default === true) {
      const { error: unsetError } = await client.from("rule_sets")
        .update({ is_default: false })
        .eq("is_default", true)
        .neq("id", id)
        .lte("updated_at", data.updated_at);
      if (unsetError) return fail("新默认规则集已保存，旧默认项未能取消，请刷新后重试", 500);
    }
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
