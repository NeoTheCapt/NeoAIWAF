import { NextRequest } from "next/server";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { ok, fail } from "@/lib/api";
import { getSupabaseClient } from "@/storage/database/supabase-client";

const PAGE_SIZE_DEFAULT = 50;
const PAGE_SIZE_MAX = 200;

export async function GET(request: NextRequest) {
  const auth = await requireAdmin(request);
  if (isGuardFail(auth)) return auth.response;

  const params = request.nextUrl.searchParams;
  const page = Math.max(1, Number(params.get("page")) || 1);
  const pageSize = Math.min(PAGE_SIZE_MAX, Math.max(1, Number(params.get("page_size")) || PAGE_SIZE_DEFAULT));
  const level = params.get("level") || "";
  const category = params.get("category") || "";
  const q = (params.get("q") || "").trim();
  const startDate = params.get("start_date") || "";
  const endDate = params.get("end_date") || "";

  try {
    const supabase = getSupabaseClient();

    let query = supabase
      .from("system_logs")
      .select("*", { count: "exact" })
      .order("created_at", { ascending: false })
      .range((page - 1) * pageSize, page * pageSize - 1);

    if (level) query = query.eq("level", level);
    if (category) query = query.eq("category", category);
    if (startDate) query = query.gte("created_at", startDate);
    if (endDate) query = query.lte("created_at", endDate);
    if (q) {
      const escaped = q.replace(/[%_\\]/g, "\\$&");
      query = query.or(`message.ilike.%${escaped}%,source.ilike.%${escaped}%`);
    }

    const { data, error, count } = await query;

    if (error) return fail(`查询系统日志失败: ${error.message}`, 500);

    return ok({
      items: (data || []).map((r: Record<string, unknown>) => ({
        id: r.id,
        level: r.level,
        category: r.category,
        message: r.message,
        source: r.source,
        metadata: r.metadata,
        created_at: r.created_at,
      })),
      total: count ?? 0,
      page,
      page_size: pageSize,
    });
  } catch (err) {
    return fail(`查询系统日志失败: ${err instanceof Error ? err.message : String(err)}`, 500);
  }
}
