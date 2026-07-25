import { NextRequest } from "next/server";
import { ok } from "@/lib/api";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { getSupabaseClient } from "@/storage/database/supabase-client";

/** GET /api/admin/users — 用户列表（仅管理员） */
export async function GET(request: NextRequest) {
  const guardResult = await requireAdmin(request);
  if (isGuardFail(guardResult)) return guardResult.response;

  const client = getSupabaseClient();
  const { data, error } = await client
    .from("user_profiles")
    .select("user_id,email,full_name,role,status,last_login_at,created_at")
    .order("created_at", { ascending: true });

  if (error) return ok({ items: [] });
  return ok({ items: data ?? [] });
}
