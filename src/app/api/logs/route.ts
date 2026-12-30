// 日志查询：多条件过滤 + 分页

import { logHeaders, maskMatchedData } from "@/lib/waf/log-privacy";
import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { buildLogQuery, LogFilterError } from "./query";
import { ok, fail } from "@/lib/api";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  try {
    const sp = request.nextUrl.searchParams;
    const page = Math.max(1, parseInt(sp.get("page") ?? "1", 10) || 1);
    const pageSize = Math.min(100, Math.max(1, parseInt(sp.get("page_size") ?? "20", 10) || 20));

    const { data, error, count, status } = await buildLogQuery(sp, "list")
      .range((page - 1) * pageSize, page * pageSize - 1);
    if (status === 416) return fail("页码超出范围", 416);
    if (error) throw new Error(`查询日志失败: ${error.message}`);

    // 关联应用名称（两步查询，避免 PostgREST 内嵌陷阱）
    const rows = data ?? [];
    const appIds = [...new Set(rows.map((r) => r.app_id).filter(Boolean))] as string[];
    const appNameMap = new Map<string, { name: string; slug: string }>();
    if (appIds.length > 0) {
      const { data: apps } = await getSupabaseClient()
        .from("protected_apps")
        .select("id, name, slug")
        .in("id", appIds);
      for (const a of apps ?? []) appNameMap.set(a.id, { name: a.name, slug: a.slug });
    }
    const items = rows.map((r) => ({
      ...r,
      headers: logHeaders(r.headers),
      matched_data: maskMatchedData(r.matched_data),
      app_name: r.app_id ? (appNameMap.get(r.app_id)?.name ?? null) : null,
      app_slug: r.app_id ? (appNameMap.get(r.app_id)?.slug ?? null) : null,
    }));
    return ok({ items, total: count ?? 0, page, page_size: pageSize });
  } catch (err) {
    if (err instanceof LogFilterError) return fail(err.message);
    return fail(err instanceof Error ? err.message : "查询失败", 500);
  }
}
