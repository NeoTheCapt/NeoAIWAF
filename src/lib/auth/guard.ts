import { NextRequest, NextResponse } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { AsyncCache } from "@/lib/async-cache";
import { fail } from "@/lib/api";

export interface AuthContext {
  userId: string;
  email: string;
  fullName: string | null;
  role: "admin" | "analyst";
}

// 并发请求共用校验，缓存仅保留成功的身份，限制长期运行时的占用。
const authCache = new AsyncCache<AuthContext | undefined>(5_000, 512);

export async function getVerifiedUser(token: string) {
  const { data, error } = await getSupabaseClient(token).auth.getUser();
  if (error) {
    if (error.status === 400 || error.status === 401 || error.status === 403) return null;
    throw new Error("身份验证服务暂时不可用");
  }
  return data.user;
}

/** 无会话或账号已禁用返回 null。服务异常交给 requireAuth 返回 503。 */
async function resolveAuth(request: NextRequest): Promise<AuthContext | null> {
  const token = request.headers.get("x-session");
  if (!token) return null;

  const context = await authCache.get(token, async () => {
    const user = await getVerifiedUser(token);
    if (!user) return undefined;
    const { data: profile, error } = await getSupabaseClient()
      .from("user_profiles")
      .select("email,full_name,role,status")
      .eq("user_id", user.id)
      .maybeSingle();
    if (error) throw new Error("用户档案查询失败");
    if (profile?.status !== "active") return undefined;
    return {
      userId: user.id,
      email: profile.email,
      fullName: profile.full_name,
      role: profile.role === "admin" ? "admin" : "analyst",
    };
  });
  return context ?? null;
}

/** 使指定 token 的缓存失效（改角色/禁用用户后调用） */
export function invalidateAuthCache(userIdTokens?: string[]): void {
  if (!userIdTokens) {
    authCache.clear();
    return;
  }
  for (const t of userIdTokens) authCache.delete(t);
}

export interface GuardOk {
  ctx: AuthContext;
}
export interface GuardFail {
  response: NextResponse;
}

/** 要求登录：失败返回 401 */
export async function requireAuth(request: NextRequest): Promise<GuardOk | GuardFail> {
  try {
    const ctx = await resolveAuth(request);
    if (!ctx) return { response: fail("未登录或登录已过期，请重新登录", 401) };
    return { ctx };
  } catch {
    return { response: fail("身份验证服务暂时不可用，请稍后重试", 503) };
  }
}

/** 要求管理员：未登录 401，非管理员 403 */
export async function requireAdmin(request: NextRequest): Promise<GuardOk | GuardFail> {
  const result = await requireAuth(request);
  if ("response" in result) return result;
  if (result.ctx.role !== "admin") return { response: fail("需要管理员权限", 403) };
  return result;
}

export function isGuardFail(result: GuardOk | GuardFail): result is GuardFail {
  return "response" in result;
}
