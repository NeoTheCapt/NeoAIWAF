import { adminListParams, adminSearch } from "@/lib/admin-list-query";
import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { getSupabaseClient } from "@/storage/database/supabase-client";

/** GET /api/admin/security-logs — 安全日志分页查询（仅管理员） */
export async function GET(request: NextRequest) {
  const guardResult = await requireAdmin(request);
  if (isGuardFail(guardResult)) return guardResult.response;

  const params = request.nextUrl.searchParams;
  const { page, pageSize, keyword } = adminListParams(params, "security");
  const event = params.get("event");

  try {
    let query = getSupabaseClient()
      .from("security_logs")
      .select("*", { count: "exact" })
      .order("created_at", { ascending: false })
      .order("id", { ascending: false })
      .range((page - 1) * pageSize, page * pageSize - 1);

    if (event) query = query.eq("event", event);
    if (keyword) query = query.or(adminSearch(keyword, "security"));

    const { data, error, count, status } = await query;
    if (status === 416) return fail("页码超出范围", 416);
    if (error) return fail(`查询安全日志失败：${error.message}`, 500);
    return ok({ items: data ?? [], total: count ?? 0, page, pageSize, page_size: pageSize });
  } catch {
    return fail("查询安全日志失败", 500);
  }
}
