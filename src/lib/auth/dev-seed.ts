import crypto from "crypto";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { saveNewProfile } from "./new-profile";

/**
 * 初始管理员与 DEV 测试账号种子。
 *
 * - 任意环境：若系统内尚无任何用户（user_profiles 为空），创建初始管理员账号，
 *   密码强随机生成，仅以 WARN 日志打印一次（请登录后立即修改）。
 * - DEV 环境（COZE_PROJECT_ENV=DEV）：额外确保 dev_admin / dev_user 两个演示账号存在。
 *
 * 该流程幂等：账号已存在则跳过，不会重置已有密码。
 */

function randomPassword(): string {
  const base = crypto.randomBytes(12).toString("base64url");
  return `${base}Aa1!`;
}

async function findAuthUserByEmail(
  svc: ReturnType<typeof getSupabaseClient>,
  email: string
): Promise<{ id: string } | null> {
  const perPage = 200;
  for (let page = 1; ; page++) {
    const { data, error } = await svc.auth.admin.listUsers({ page, perPage });
    if (error) throw new Error("查询现有账号失败，已取消初始化");
    const found = data.users.find(user => user.email?.toLowerCase() === email.toLowerCase());
    if (found) return { id: found.id };
    if (data.users.length < perPage || !data.nextPage) return null;
  }
}

async function ensureAccount(opts: {
  email: string;
  fullName: string;
  role: "admin" | "analyst";
}): Promise<{ created: boolean; password?: string }> {
  const svc = getSupabaseClient();

  const existing = await findAuthUserByEmail(svc, opts.email);
  if (existing) {
    // 确保 profile 存在且角色正确
    const { error } = await svc.from("user_profiles").upsert(
      { user_id: existing.id, email: opts.email, full_name: opts.fullName, role: opts.role },
      { onConflict: "user_id", ignoreDuplicates: true }
    );
    if (error) throw new Error("初始化用户档案失败");
    return { created: false };
  }

  const password = randomPassword();
  const { data, error } = await svc.auth.admin.createUser({
    email: opts.email,
    password,
    email_confirm: true,
    user_metadata: { full_name: opts.fullName },
  });
  if (error || !data.user) {
    console.error(`[auth-seed] 创建账号 ${opts.email} 失败: ${error?.message ?? "未知错误"}`);
    return { created: false };
  }
  await saveNewProfile(svc, {
    user_id: data.user.id,
    email: opts.email,
    full_name: opts.fullName,
    role: opts.role,
  });
  return { created: true, password };
}

export async function ensureAuthSeed(): Promise<void> {
  try {
    const svc = getSupabaseClient();
    const isDev = process.env.COZE_PROJECT_ENV === "DEV";

    if (isDev) {
      const admin = await ensureAccount({ email: "dev_admin@coze.dev", fullName: "Dev Admin", role: "admin" });
      if (admin.created) {
        console.warn(`[DEV] 测试账号已创建 dev_admin@coze.dev (admin)，初始密码: ${admin.password} —— 请尽快登录后修改`);
      }
      const analyst = await ensureAccount({ email: "dev_user@coze.dev", fullName: "Dev Analyst", role: "analyst" });
      if (analyst.created) {
        console.warn(`[DEV] 测试账号已创建 dev_user@coze.dev (analyst)，初始密码: ${analyst.password} —— 请尽快登录后修改`);
      }
      return;
    }

    // 非 DEV：系统无任何用户时创建初始管理员（注册已关闭，这是进入系统的唯一入口）
    const { count, error } = await svc
      .from("user_profiles")
      .select("user_id", { count: "exact", head: true });
    if (error || count === null) throw new Error("用户档案计数失败，已取消初始化");
    if (count > 0) return;

    const initial = await ensureAccount({
      email: "admin@neoaiwaf.local",
      fullName: "Administrator",
      role: "admin",
    });
    if (initial.created) {
      console.warn("============================================================");
      console.warn(`[初始管理员] admin@neoaiwaf.local 初始密码: ${initial.password}`);
      console.warn("[初始管理员] 此密码仅显示一次，请立即登录并修改密码！");
      console.warn("============================================================");
    }
  } catch (err) {
    console.error(`[auth-seed] 初始化失败: ${err instanceof Error ? err.message : String(err)}`);
  }
}
