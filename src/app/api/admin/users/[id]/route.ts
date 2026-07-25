import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { requireAdmin, isGuardFail, invalidateAuthCache } from "@/lib/auth/guard";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { writeSecurityLog, extractClientInfo } from "@/lib/auth/security-log";

const ROLES = new Set(["admin", "analyst"]);
const STATUSES = new Set(["active", "disabled"]);

/** PATCH /api/admin/users/[id] — 修改角色或状态（仅管理员；不可操作自己，避免自我锁死） */
export async function PATCH(request: NextRequest, context: { params: Promise<{ id: string }> }) {
  const guardResult = await requireAdmin(request);
  if (isGuardFail(guardResult)) return guardResult.response;

  const { id } = await context.params;
  if (id === guardResult.ctx.userId) {
    return fail("不能修改自己的角色或状态，请由其他管理员操作", 400);
  }

  const body = (await request.json().catch(() => ({}))) as { role?: string; status?: string };
  const updates: Record<string, unknown> = {};
  if (body.role !== undefined) {
    if (!ROLES.has(body.role)) return fail("无效的角色，允许: admin, analyst");
    updates.role = body.role;
  }
  if (body.status !== undefined) {
    if (!STATUSES.has(body.status)) return fail("无效的状态，允许: active, disabled");
    updates.status = body.status;
  }
  if (Object.keys(updates).length === 0) return fail("没有可更新的字段");

  const client = getSupabaseClient();
  const { data: target } = await client
    .from("user_profiles")
    .select("user_id,email,role,status")
    .eq("user_id", id)
    .maybeSingle();
  if (!target) return fail("用户不存在", 404);

  updates.updated_at = new Date().toISOString();
  const { data: updated, error } = await client
    .from("user_profiles")
    .update(updates)
    .eq("user_id", id)
    .select("user_id,email,full_name,role,status,last_login_at,created_at")
    .single();

  if (error) return fail(error.message, 500);

  // 使身份缓存整体失效，角色/禁用立即生效
  invalidateAuthCache();

  const { ip, userAgent } = extractClientInfo(request.headers);
  if (body.role && body.role !== target.role) {
    await writeSecurityLog({
      event: "user_role_change",
      userId: guardResult.ctx.userId,
      email: guardResult.ctx.email,
      detail: `将 ${target.email} 的角色由 ${target.role} 调整为 ${body.role}`,
      ip,
      userAgent,
    });
  }
  if (body.status && body.status !== target.status) {
    await writeSecurityLog({
      event: "user_status_change",
      userId: guardResult.ctx.userId,
      email: guardResult.ctx.email,
      detail: `${body.status === "disabled" ? "禁用" : "启用"}了账号 ${target.email}`,
      ip,
      userAgent,
    });
  }

  return ok(updated);
}
