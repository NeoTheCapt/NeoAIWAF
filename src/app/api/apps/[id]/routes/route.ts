import { NextRequest } from "next/server";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { isUpstreamBase } from "@/lib/waf/app-config";
import { replaceRoutes } from "../../replace-routes";
import { ok, fail } from "@/lib/api";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { triggerGatewayReload } from "@/lib/waf/reload";

interface RouteInput {
  path_prefix: string;
  upstream_url: string;
  rewrite_prefix?: string | null;
  priority?: number;
  enabled?: boolean;
}

/**
 * GET /api/apps/[id]/routes - 应用路径路由规则列表（按前缀长度降序，同长按 priority 降序）
 */
export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    const client = getSupabaseClient();
    const { data, error } = await client
      .from("app_routes")
      .select("*")
      .eq("app_id", id)
      .order("path_prefix", { ascending: false })
      .order("priority", { ascending: false });
    if (error) return fail(`查询路由规则失败：${error.message}`);
    return ok({ items: data ?? [] });
  } catch (error) {
    return fail(error instanceof Error ? error.message : "查询路由规则失败");
  }
}

/**
 * PUT /api/apps/[id]/routes - 全量替换应用路由规则（数组为空即清空）
 * 匹配语义（网关侧）：按前缀段边界匹配，最长前缀优先，同长 priority 大者优先；未命中走应用默认 upstream。
 */
export async function PUT(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    const guard = await requireAdmin(request);
    if (isGuardFail(guard)) return guard.response;
    const client = getSupabaseClient();
    const { data: app, error: appError } = await client.from("protected_apps").select("id").eq("id", id).maybeSingle();
    if (appError) throw new Error(`查询应用失败：${appError.message}`);
    if (!app) return fail("应用不存在", 404);

    const body = (await request.json().catch(() => null)) as { items?: RouteInput[] } | null;
    if (!body || !Array.isArray(body.items)) return fail("items 必须为数组");
    if (body.items.length > 50) return fail("单应用路由规则最多 50 条");

    const rows: Array<RouteInput & { app_id: string }> = [];
    for (const [i, item] of body.items.entries()) {
      if (!item || typeof item !== "object") return fail(`第 ${i + 1} 条：路由格式错误`);
      const pathPrefix = String(item.path_prefix ?? "").trim();
      const upstreamUrl = String(item.upstream_url ?? "").trim();
      if (!pathPrefix.startsWith("/")) return fail(`第 ${i + 1} 条：path_prefix 必须以 / 开头`);
      if (pathPrefix.length > 200) return fail(`第 ${i + 1} 条：path_prefix 过长`);
      if (!isUpstreamBase(upstreamUrl)) return fail(`第 ${i + 1} 条：上游需为 HTTP(S) 基地址`);
      if (item.enabled !== undefined && typeof item.enabled !== "boolean") return fail(`第 ${i + 1} 条：启用状态无效`);
      if (item.rewrite_prefix != null && typeof item.rewrite_prefix !== "string") return fail(`第 ${i + 1} 条：重写前缀格式错误`);
      const rewritePrefix = item.rewrite_prefix?.trim() || null;
      if (rewritePrefix && rewritePrefix.length > 512) return fail(`第 ${i + 1} 条：重写前缀过长`);
      if (rewritePrefix && !rewritePrefix.startsWith("/")) return fail(`第 ${i + 1} 条：rewrite_prefix 必须以 / 开头`);
      rows.push({
        app_id: id,
        path_prefix: pathPrefix.replace(/\/+$/, "") || "/",
        upstream_url: upstreamUrl.replace(/\/+$/, ""),
        rewrite_prefix: rewritePrefix ? rewritePrefix.replace(/\/+$/, "") || "/" : null,
        priority: Number.isFinite(item.priority) ? Math.trunc(Number(item.priority)) : 0,
        enabled: item.enabled ?? true,
      });
    }

    await replaceRoutes({
      async currentIds() {
        const { data, error, count } = await client.from("app_routes")
          .select("id", { count: "exact" }).eq("app_id", id);
        if (error || data?.length !== count) throw new Error("读取原路由失败，已取消替换");
        return data.map(r => r.id);
      },
      async insert() {
        if (!rows.length) return [];
        const { data, error } = await client.from("app_routes").insert(rows).select("id");
        if (error) throw new Error(`写入路由规则失败：${error.message}`);
        return data.map(r => r.id);
      },
      async remove(ids) {
        const { error } = await client.from("app_routes").delete().eq("app_id", id).in("id", ids);
        if (error) throw new Error(`删除路由规则失败：${error.message}`);
      },
    });
    await triggerGatewayReload("路由规则更新");
    return ok({ count: rows.length });
  } catch (error) {
    return fail(error instanceof Error ? error.message : "更新路由规则失败", 500);
  }
}

export const POST = PUT;
