// 变更历史查询（AI 写操作记录，含回滚状态）

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { fail, ok } from "@/lib/api";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  try {
    const client = getSupabaseClient();
    const limit = Math.min(Number(request.nextUrl.searchParams.get("limit")) || 50, 100);
    const { data, error } = await client
      .from("change_logs")
      .select("id, tool, target_type, target_id, description, status, source, created_at, rolled_back_at")
      .order("created_at", { ascending: false })
      .limit(limit);
    if (error) return fail(error.message, 500);
    return ok({ items: data ?? [] });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "查询失败", 500);
  }
}
