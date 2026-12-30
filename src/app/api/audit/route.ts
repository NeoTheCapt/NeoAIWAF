// 审计报告：列表 / 详情查询（通过 ?id= 查单条）

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { isGuardFail, requireAdmin } from "@/lib/auth/guard";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  try {
    const client = getSupabaseClient();
    const id = request.nextUrl.searchParams.get("id");
    if (id) {
      const { data, error } = await client
        .from("audit_reports")
        .select("*")
        .eq("id", id)
        .maybeSingle();
      if (error) throw new Error(`查询报告失败: ${error.message}`);
      if (!data) return fail("报告不存在", 404);
      return ok(data);
    }

    const { data, error } = await client
      .from("audit_reports")
      .select("id, title, range_hours, summary, stats, created_at")
      .order("created_at", { ascending: false })
      .limit(50);
    if (error) throw new Error(`查询报告列表失败: ${error.message}`);
    return ok({ items: data ?? [] });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "查询失败", 500);
  }
}

export async function DELETE(request: NextRequest) {
  const auth = await requireAdmin(request);
  if (isGuardFail(auth)) return auth.response;
  try {
    const id = request.nextUrl.searchParams.get("id");
    if (!id) return fail("缺少报告 ID");
    const client = getSupabaseClient();
    const { data, error } = await client.from("audit_reports").delete().eq("id", id).select("id").maybeSingle();
    if (error) throw new Error(`删除报告失败: ${error.message}`);
    if (!data) return fail("报告不存在", 404);
    return ok({ deleted: true });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "删除失败", 500);
  }
}
