import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { getVerifiedUser, invalidateAuthCache, isGuardFail, requireAuth } from "@/lib/auth/guard";
import { writeSecurityLog, extractClientInfo } from "@/lib/auth/security-log";

const unavailable = () => fail("会话服务暂时不可用，请稍后重试", 503);

/** 恢复已有会话，不修改上次登录时间或重复写入登录审计。 */
export async function GET(request: NextRequest) {
  const auth = await requireAuth(request);
  if (isGuardFail(auth)) return auth.response;
  return ok({ ...auth.ctx, status: "active", isNewUser: false }, { headers: { "Cache-Control": "no-store" } });
}

/** 主动登录时同步档案。只有明确查到空表才能走首个账号的初始化逻辑。 */
export async function POST(request: NextRequest) {
  const token = request.headers.get("x-session");
  if (!token) return fail("缺少会话令牌", 401);
  try {
    const user = await getVerifiedUser(token);
    if (!user) return fail("会话校验失败，请重新登录", 401);

    const email = user.email ?? "";
    const name = user.user_metadata?.full_name;
    const fullName = typeof name === "string" ? name.trim().slice(0, 128) : "";
    const info = { userId: user.id, email, ...extractClientInfo(request.headers) };
    const svc = getSupabaseClient();
    const columns = "email,full_name,role,status";
    const { data: existing, error } = await svc.from("user_profiles")
      .select(columns).eq("user_id", user.id).maybeSingle();
    if (error) return unavailable();

    const lastLogin = new Date().toISOString();
    let profile;
    if (existing) {
      const disabled = async () => {
        invalidateAuthCache([token]);
        await writeSecurityLog({ event: "login_failed", ...info, detail: "账号已被禁用，登录被拒绝" });
        return fail("账号已被禁用，请联系管理员", 403);
      };
      if (existing.status !== "active") return disabled();
      const updates: Record<string, string> = { last_login_at: lastLogin };
      if (email && email !== existing.email) updates.email = email;
      if (fullName && fullName !== existing.full_name) updates.full_name = fullName;
      const result = await svc.from("user_profiles").update(updates)
        .eq("user_id", user.id).eq("status", "active").select(columns).maybeSingle();
      if (result.error) return unavailable();
      if (!result.data) return disabled();
      profile = result.data;
      await writeSecurityLog({ event: "login_success", ...info });
    } else {
      const { count, error: countError } = await svc.from("user_profiles")
        .select("user_id", { count: "exact", head: true });
      if (countError || count === null) return unavailable();
      const role = count === 0 ? "admin" : "analyst";
      const result = await svc.from("user_profiles").insert({
        user_id: user.id, email, full_name: fullName || null,
        role, status: "active", last_login_at: lastLogin,
      }).select(columns).single();
      if (result.error || !result.data) return unavailable();
      profile = result.data;
      await writeSecurityLog({
        event: "register", ...info,
        detail: role === "admin" ? "首个注册用户，授予管理员角色" : "新用户注册",
      });
    }

    invalidateAuthCache([token]);
    return ok({
      userId: user.id,
      email: profile.email,
      fullName: profile.full_name,
      role: profile.role,
      status: profile.status,
      isNewUser: !existing,
    });
  } catch {
    return unavailable();
  }
}

/** 客户端调用 Supabase signOut 前，记下本次退出并清理身份缓存。 */
export async function DELETE(request: NextRequest) {
  const token = request.headers.get("x-session");
  if (!token) return fail("缺少会话令牌", 401);
  invalidateAuthCache([token]);
  try {
    const user = await getVerifiedUser(token);
    if (!user) return fail("会话校验失败", 401);
    await writeSecurityLog({
      event: "logout", userId: user.id, email: user.email ?? null,
      ...extractClientInfo(request.headers),
    });
    return ok({ loggedOut: true });
  } catch {
    return unavailable();
  }
}
