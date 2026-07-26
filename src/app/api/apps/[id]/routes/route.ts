import { NextRequest } from "next/server";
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
    const client = getSupabaseClient();
    const { data: app } = await client.from("protected_apps").select("id").eq("id", id).maybeSingle();
    if (!app) return fail("应用不存在", 404);

    const body = (await request.json().catch(() => null)) as { items?: RouteInput[] } | null;
    if (!body || !Array.isArray(body.items)) return fail("items 必须为数组");
    if (body.items.length > 50) return fail("单应用路由规则最多 50 条");

    const rows = [];
    for (const [i, item] of body.items.entries()) {
      const pathPrefix = String(item.path_prefix ?? "").trim();
      const upstreamUrl = String(item.upstream_url ?? "").trim();
      if (!pathPrefix.startsWith("/")) return fail(`第 ${i + 1} 条：path_prefix 必须以 / 开头`);
      if (pathPrefix.length > 200) return fail(`第 ${i + 1} 条：path_prefix 过长`);
      if (!/^https?:\/\//.test(upstreamUrl)) return fail(`第 ${i + 1} 条：upstream_url 必须是 http(s) 地址`);
      const rewritePrefix = item.rewrite_prefix?.trim() || null;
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

    const { error: delError } = await client.from("app_routes").delete().eq("app_id", id);
    if (delError) return fail(`替换路由规则失败：${delError.message}`);
    if (rows.length > 0) {
      const { error: insError } = await client.from("app_routes").insert(rows);
      if (insError) return fail(`写入路由规则失败：${insError.message}`);
    }
    triggerGatewayReload("路由规则更新");
    return ok({ count: rows.length });
  } catch (error) {
    return fail(error instanceof Error ? error.message : "更新路由规则失败");
  }
}
