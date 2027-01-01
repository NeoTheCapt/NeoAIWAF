import { NextRequest } from "next/server";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { compareAppRoutes, parseRouteUpdate } from "@/lib/waf/route-input";
import { appIssueResponse } from "../../validation";
import { replaceRoutes, RouteConflict, routeVersion, RouteWriteUncertain } from "../../replace-routes";
import { ok, fail } from "@/lib/api";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { triggerGatewayReload } from "@/lib/waf/reload";

// 同一进程内屏蔽替换中的中间结果。不同实例间还会核对数据库行集合。
const writing = new Set<string>();

/**
 * GET /api/apps/[id]/routes - 应用路径路由规则列表（按前缀长度降序，同长按 priority 降序）
 */
export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    if (writing.has(id)) return appIssueResponse({ error: "routesConflict" }, 409);
    const client = getSupabaseClient();
    const { data, error, count } = await client
      .from("app_routes")
      .select("*", { count: "exact" })
      .eq("app_id", id);
    if (error) return fail(`查询路由规则失败：${error.message}`);
    if (!data || data.length !== count) return fail("路由列表不完整，请重新加载", 500);
    if (writing.has(id)) return appIssueResponse({ error: "routesConflict" }, 409);
    return ok({ items: data.sort(compareAppRoutes), version: routeVersion(data.map(row => row.id)) });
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
    const update = parseRouteUpdate(await request.json().catch(() => null));
    if ("error" in update) return appIssueResponse(update);
    const client = getSupabaseClient();
    const { data: app, error: appError } = await client.from("protected_apps").select("id").eq("id", id).maybeSingle();
    if (appError) throw new Error(`查询应用失败：${appError.message}`);
    if (!app) return fail("应用不存在", 404);

    const rows = update.items.map(item => ({ ...item, app_id: id, id: crypto.randomUUID() }));
    if (writing.has(id)) throw new RouteConflict();
    writing.add(id);
    let needsReload = false;
    try {
      async function currentIds() {
        const { data, error, count } = await client.from("app_routes")
          .select("id", { count: "exact" }).eq("app_id", id);
        if (error || !data || data.length !== count) throw new Error("读取路由失败，已取消替换");
        return data.map(r => r.id);
      }
      const version = await replaceRoutes({
        currentIds,
        async insert() {
          if (!rows.length) return [];
          const ids = rows.map(row => row.id);
          // 使用事先分配的行 ID。即使插入后回包中断，也能确认本次写入是否已经提交。
          needsReload = true;
          const inserted = await client.from("app_routes").insert(rows).then(({ error }) => !error, () => false);
          if (!inserted) {
            const live = new Set(await currentIds().catch(() => { throw new RouteWriteUncertain(); }));
            if (!ids.some(key => live.has(key))) throw new Error("写入路由规则失败");
            if (!ids.every(key => live.has(key))) throw new RouteWriteUncertain();
          }
          return ids;
        },
        async remove(ids) {
          needsReload = true;
          const { error, count } = await client.from("app_routes")
            .delete({ count: "exact" }).eq("app_id", id).in("id", ids);
          if (error) throw new Error("删除路由规则失败");
          if (count !== ids.length) throw new RouteConflict();
        },
      }, update.expected_version);
      return ok({ count: rows.length, version });
    } finally {
      writing.delete(id);
      // 删除失败并撤销新增行期间，网关可能已读到两批路由。只要发起过写入就使缓存失效。
      if (needsReload) await triggerGatewayReload("路由规则更新");
    }
  } catch (error) {
    if (error instanceof RouteConflict) return appIssueResponse({ error: "routesConflict" }, 409);
    if (error instanceof RouteWriteUncertain) return appIssueResponse({ error: "routesUncertain" }, 503);
    return fail(error instanceof Error ? error.message : "更新路由规则失败", 500);
  }
}

export const POST = PUT;
