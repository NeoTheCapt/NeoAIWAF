import crypto from "crypto";
import { adminListParams, adminSearch } from "@/lib/admin-list-query";
import { readPages } from "@/storage/database/pages";
import { NextRequest } from "next/server";
import { fail, ok } from "@/lib/api";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { writeSecurityLog, extractClientInfo } from "@/lib/auth/security-log";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { saveNewProfile } from "@/lib/auth/new-profile";

/** GET /api/admin/users — 用户列表（仅管理员） */
export async function GET(request: NextRequest) {
  const guardResult = await requireAdmin(request);
  if (isGuardFail(guardResult)) return guardResult.response;

  const params = request.nextUrl.searchParams;
  const { page, pageSize, keyword } = adminListParams(params, "users");
  try {
    const client = getSupabaseClient();
    const list = (from: number, to: number, count: boolean) => {
      let query = client.from("user_profiles")
        .select("user_id,email,full_name,role,status,last_login_at,created_at", count ? { count: "exact" } : {})
        .order("created_at").order("user_id").range(from, to);
      if (keyword) query = query.or(adminSearch(keyword, "users"));
      return query;
    };
    // 保留无分页参数时的完整列表响应，控制台按页请求。
    if (!params.has("page") && !params.has("page_size") && !params.has("limit")) {
      const items = await readPages("查询用户", (from, to) => list(from, to, from === 0));
      return ok({ items, total: items.length });
    }
    const { data, error, status, count } = await list((page - 1) * pageSize, page * pageSize - 1, true);
    if (status === 416) return fail("页码超出范围", 416);
    if (error || count === null) return fail("查询用户列表失败", 500);
    return ok({ items: data ?? [], total: count, page, page_size: pageSize });
  } catch {
    return fail("查询用户列表失败", 500);
  }
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** POST /api/admin/users — 管理员创建用户（注册通道已关闭，这是新增账号的唯一入口） */
export async function POST(request: NextRequest) {
  const guardResult = await requireAdmin(request);
  if (isGuardFail(guardResult)) return guardResult.response;
  const { ctx } = guardResult;

  const body = await request.json().catch(() => null) as {
    email?: string; full_name?: string; password?: string; role?: string;
  } | null;
  if (!body || typeof body.email !== "string" ||
      (body.full_name != null && typeof body.full_name !== "string") ||
      (body.password != null && typeof body.password !== "string")) {
    return fail("用户信息格式错误");
  }
  if (body.role != null && body.role !== "admin" && body.role !== "analyst") return fail("用户角色无效");
  const email = body.email.trim().toLowerCase();
  const fullName = body.full_name?.trim() ?? "";
  if (fullName.length > 128) return fail("姓名最多 128 个字符");
  const role = body.role === "admin" ? "admin" : "analyst";

  if (email.length > 255 || !EMAIL_RE.test(email)) return fail("邮箱格式不正确", 400);
  if (body.password && body.password.length < 6) return fail("密码长度至少 6 位", 400);

  const generated = body.password ? null : `${crypto.randomBytes(12).toString("base64url")}Aa1!`;
  const password = body.password || generated!;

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

  try {
    await saveNewProfile(svc, { user_id: data.user.id, email, full_name: fullName, role });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "用户档案保存失败，请核对账号状态", 500);
  }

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

