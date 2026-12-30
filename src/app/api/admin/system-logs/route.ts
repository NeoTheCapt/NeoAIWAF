import { adminListParams, literalPattern } from "@/lib/admin-list-query";
import { NextRequest } from "next/server";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { ok, fail } from "@/lib/api";
import { getSupabaseClient } from "@/storage/database/supabase-client";

export async function GET(request: NextRequest) {
  const auth = await requireAdmin(request);
  if (isGuardFail(auth)) return auth.response;

  const params = request.nextUrl.searchParams;
  const { page, pageSize, keyword } = adminListParams(params, "system");
  const level = params.get("level") || "";
  const category = params.get("category") || "";
  const startDate = params.get("start_date") || "";
  const endDate = params.get("end_date") || "";

  try {
    const supabase = getSupabaseClient();

    let query = supabase
      .from("system_logs")
      .select("id, level, category, message, metadata, created_at", { count: "exact" })
      .order("created_at", { ascending: false })
      .order("id", { ascending: false })
      .range((page - 1) * pageSize, page * pageSize - 1);

    if (level) query = query.eq("level", level);
    if (category) query = query.eq("category", category);
    if (startDate) query = query.gte("created_at", startDate);
    if (endDate) query = query.lte("created_at", endDate);
    if (keyword) query = query.ilike("message", literalPattern(keyword));

    const { data, error, count, status } = await query;
    if (status === 416) return fail("页码超出范围", 416);
    if (error) return fail(`查询系统日志失败: ${error.message}`, 500);
    return ok({ items: data ?? [], total: count ?? 0, page, page_size: pageSize });
  } catch (err) {
    return fail(`查询系统日志失败: ${err instanceof Error ? err.message : String(err)}`, 500);
  }
}
