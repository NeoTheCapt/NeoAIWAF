import crypto from "crypto";
import { NextRequest } from "next/server";
import { fail, ok } from "@/lib/api";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { writeSecurityLog, extractClientInfo } from "@/lib/auth/security-log";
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

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** POST /api/admin/users — 管理员创建用户（注册通道已关闭，这是新增账号的唯一入口） */
export async function POST(request: NextRequest) {
  const guardResult = await requireAdmin(request);
  if (isGuardFail(guardResult)) return guardResult.response;
  const { ctx } = guardResult;

  const body = (await request.json().catch(() => ({}))) as {
    email?: string;
    password?: string;
    full_name?: string;
    role?: string;
  };
  const email = (body.email ?? "").trim().toLowerCase();
  const fullName = (body.full_name ?? "").trim();
  const role = body.role === "admin" ? "admin" : "analyst";

  if (!EMAIL_RE.test(email)) return fail("邮箱格式不正确", 400);
  if (body.password && body.password.length < 6) return fail("密码长度至少 6 位", 400);

  const generated = body.password ? null : `${crypto.randomBytes(12).toString("base64url")}Aa1!`;
  const password = body.password ?? generated!;

  const svc = getSupabaseClient();
  const { data, error } = await svc.auth.admin.createUser({
    email,
    password,
    email_confirm: true,
    user_metadata: { full_name: fullName },
  });
  if (error || !data.user) {
    return fail(`创建用户失败: ${error?.message ?? "未知错误"}`, 400);
  }

  await svc.from("user_profiles").insert({
    user_id: data.user.id,
    email,
    full_name: fullName,
    role,
  });

  const { ip, userAgent } = extractClientInfo(request.headers);
  await writeSecurityLog({
    event: "user_create",
    userId: ctx.userId,
    email: ctx.email,
    detail: `创建用户 ${email}（角色 ${role}）`,
    ip,
    userAgent,
  });

  return ok({
    user: { user_id: data.user.id, email, full_name: fullName, role, status: "active" },
    generated_password: generated,
  });
}

