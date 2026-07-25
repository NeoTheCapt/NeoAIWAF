import { NextRequest } from "next/server";
import { ok } from "@/lib/api";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { getSupabaseClient } from "@/storage/database/supabase-client";

/** GET /api/admin/security-logs — 安全日志分页查询（仅管理员） */
export async function GET(request: NextRequest) {
  const guardResult = await requireAdmin(request);
  if (isGuardFail(guardResult)) return guardResult.response;

  const params = request.nextUrl.searchParams;
  const page = Math.max(1, Number(params.get("page") ?? "1") || 1);
  const pageSize = Math.min(100, Math.max(1, Number(params.get("page_size") ?? "20") || 20));
  const event = params.get("event");
  const keyword = params.get("keyword");

  let query = getSupabaseClient()
    .from("security_logs")
    .select("*", { count: "exact" })
    .order("created_at", { ascending: false })
    .range((page - 1) * pageSize, page * pageSize - 1);

  if (event) query = query.eq("event", event);
  if (keyword) query = query.or(`email.ilike.%${keyword}%,detail.ilike.%${keyword}%,ip.ilike.%${keyword}%`);

  const { data, error, count } = await query;
  if (error) return ok({ items: [], total: 0, page, pageSize });

  return ok({ items: data ?? [], total: count ?? 0, page, pageSize });
}
