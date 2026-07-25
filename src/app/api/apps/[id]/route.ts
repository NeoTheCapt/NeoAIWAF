// 受保护应用：更新 / 删除

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { triggerGatewayReload } from "@/lib/waf/reload";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

export async function PATCH(request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const body = (await request.json()) as Record<string, unknown>;
    const allowed = [
      "name",
      "domain",
      "upstream_url",
      "description",
      "enabled",
      "mode",
      "rule_set_id",
    ] as const;
    const patch: Record<string, unknown> = {};
    for (const key of allowed) {
      if (key in body) patch[key] = body[key];
    }
    if (patch.mode && !["protection", "detection"].includes(patch.mode as string)) {
      return fail("模式仅支持 protection / detection");
    }
    if (patch.domain && !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{2,5})?$/.test(patch.domain as string)) {
      return fail("业务域名格式不合法（示例：shop.example.com）");
    }
    if (typeof patch.domain === "string") {
      patch.domain = patch.domain.trim().toLowerCase() || null;
    }
    if (Object.keys(patch).length === 0) return fail("没有可更新的字段");
    patch.updated_at = new Date().toISOString();

    const client = getSupabaseClient();
    const { data, error } = await client
      .from("protected_apps")
      .update(patch)
      .eq("id", id)
      .select()
      .maybeSingle();
    if (error) throw new Error(`更新应用失败: ${error.message}`);
    if (!data) return fail("应用不存在", 404);
    void triggerGatewayReload("应用更新");
    return ok(data);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "更新失败", 500);
  }
}

export async function DELETE(_request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const client = getSupabaseClient();
    const { data, error } = await client
      .from("protected_apps")
      .delete()
      .eq("id", id)
      .select("id");
    if (error) throw new Error(`删除应用失败: ${error.message}`);
    if (!data || data.length === 0) return fail("应用不存在", 404);
    void triggerGatewayReload("应用删除");
    return ok({ deleted: true });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "删除失败", 500);
  }
}
