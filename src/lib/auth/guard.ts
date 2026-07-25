import { NextRequest, NextResponse } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { fail } from "@/lib/api";

export interface AuthContext {
  userId: string;
  email: string;
  fullName: string | null;
  role: "admin" | "analyst";
}

interface CachedAuth {
  ctx: AuthContext;
  expireAt: number;
}

// token → 身份 内存缓存（15s），避免每个 API 请求都打两次 Supabase
const authCache = new Map<string, CachedAuth>();
const AUTH_CACHE_TTL_MS = 15_000;

/** 从 x-session 头解析登录身份；未登录/被禁用返回 null */
export async function resolveAuth(request: NextRequest): Promise<AuthContext | null> {
  const token = request.headers.get("x-session");
  if (!token) return null;

  const cached = authCache.get(token);
  if (cached && cached.expireAt > Date.now()) return cached.ctx;

  try {
    const userClient = getSupabaseClient(token);
    const { data, error } = await userClient.auth.getUser();
    if (error || !data.user) return null;

    const svc = getSupabaseClient();
    const { data: profile } = await svc
      .from("user_profiles")
      .select("email,full_name,role,status")
      .eq("user_id", data.user.id)
      .maybeSingle();

    // 无档案（未经过 /api/auth/session 同步）或被禁用 → 视为未登录
    if (!profile || profile.status !== "active") return null;

    const ctx: AuthContext = {
      userId: data.user.id,
      email: profile.email as string,
      fullName: (profile.full_name as string | null) ?? null,
      role: profile.role === "admin" ? "admin" : "analyst",
    };
    authCache.set(token, { ctx, expireAt: Date.now() + AUTH_CACHE_TTL_MS });
    return ctx;
  } catch {
    return null;
  }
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
  const ctx = await resolveAuth(request);
  if (!ctx) return { response: fail("未登录或登录已过期，请重新登录", 401) };
  return { ctx };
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
