import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { writeSecurityLog, extractClientInfo } from "@/lib/auth/security-log";

/**
 * POST /api/auth/session
 * 登录/注册成功后由前端调用：校验 x-session token，同步 user_profiles（首个用户自动成为 admin），
 * 记录 login_success / register 安全日志，返回业务档案（含角色）。
 * 被禁用账号返回 403，前端据此强制登出。
 */
export async function POST(request: NextRequest) {
  const token = request.headers.get("x-session");
  if (!token) return fail("缺少会话令牌", 401);

  const userClient = getSupabaseClient(token);
  const { data, error } = await userClient.auth.getUser();
  if (error || !data.user) return fail("会话校验失败，请重新登录", 401);

  const user = data.user;
  const email = user.email ?? "";
  const fullName = (user.user_metadata?.full_name as string | undefined) ?? null;
  const { ip, userAgent } = extractClientInfo(request.headers);

  const svc = getSupabaseClient();
  const { data: existing } = await svc
    .from("user_profiles")
    .select("*")
    .eq("user_id", user.id)
    .maybeSingle();

  if (existing) {
    if (existing.status !== "active") {
      await writeSecurityLog({
        event: "login_failed",
        userId: user.id,
        email,
        detail: "账号已被禁用，登录被拒绝",
        ip,
        userAgent,
      });
      return fail("账号已被禁用，请联系管理员", 403);
    }

    // 资料有变化则同步，同时刷新最近登录时间
    const updates: Record<string, unknown> = { last_login_at: new Date().toISOString() };
    if (email && email !== existing.email) updates.email = email;
    if (fullName && fullName !== existing.full_name) updates.full_name = fullName;
    await svc.from("user_profiles").update(updates).eq("user_id", user.id);

    await writeSecurityLog({ event: "login_success", userId: user.id, email, ip, userAgent });

    return ok({
      userId: user.id,
      email: (updates.email as string | undefined) ?? existing.email,
      fullName: (updates.full_name as string | null | undefined) ?? existing.full_name,
      role: existing.role,
      isNewUser: false,
    });
  }

  // 首次同步：判断是否为平台第一个用户（首个用户自动成为 admin）
  const { count } = await svc.from("user_profiles").select("user_id", { count: "exact", head: true });
  const role = (count ?? 0) === 0 ? "admin" : "analyst";

  const { data: created, error: insertError } = await svc
    .from("user_profiles")
    .insert({
      user_id: user.id,
      email,
      full_name: fullName,
      role,
      status: "active",
      last_login_at: new Date().toISOString(),
    })
    .select()
    .single();

  if (insertError) return fail(insertError.message, 500);

  await writeSecurityLog({
    event: "register",
    userId: user.id,
    email,
    detail: role === "admin" ? "首个注册用户，授予管理员角色" : "新用户注册",
    ip,
    userAgent,
  });

  return ok({
    userId: user.id,
    email: created.email,
    fullName: created.full_name,
    role: created.role,
    isNewUser: true,
  });
}

/**
 * DELETE /api/auth/session
 * 登出：校验 token 后记录 logout 安全日志（实际 token 吊销由前端 supabase.auth.signOut 完成）。
 */
export async function DELETE(request: NextRequest) {
  const token = request.headers.get("x-session");
  if (!token) return fail("缺少会话令牌", 401);

  const userClient = getSupabaseClient(token);
  const { data, error } = await userClient.auth.getUser();
  if (error || !data.user) return fail("会话校验失败", 401);

  const { ip, userAgent } = extractClientInfo(request.headers);
  await writeSecurityLog({
    event: "logout",
    userId: data.user.id,
    email: data.user.email ?? null,
    ip,
    userAgent,
  });

  return ok({ loggedOut: true });
}
