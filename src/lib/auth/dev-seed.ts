import { randomBytes } from "crypto";
import { getSupabaseClient } from "@/storage/database/supabase-client";

/**
 * DEV 环境测试账号种子（强门控：仅 COZE_PROJECT_ENV === 'DEV' 时执行）。
 * - 账号不存在 → 生成一次性强随机密码创建（email_confirm 直过），密码明文仅输出到服务启动日志，不落盘、不进 git
 * - 账号已存在 → 跳过（沿用初始密码）
 * - 非 DEV 环境调用直接拒绝（双重保险）
 */
export async function seedDevTestAccounts(): Promise<void> {
  if (process.env.COZE_PROJECT_ENV !== "DEV") {
    return;
  }

  const accounts: Array<{ email: string; fullName: string; role: "admin" | "analyst" }> = [
    { email: "dev_admin@coze.dev", fullName: "Dev Admin", role: "admin" },
    { email: "dev_user@coze.dev", fullName: "Dev Analyst", role: "analyst" },
  ];

  const svc = getSupabaseClient();

  for (const account of accounts) {
    try {
      const { data: profile } = await svc
        .from("user_profiles")
        .select("user_id")
        .eq("email", account.email)
        .maybeSingle();
      if (profile) continue; // 已存在，跳过

      const password = randomBytes(12).toString("base64url") + "Aa1!";
      const { data, error } = await svc.auth.admin.createUser({
        email: account.email,
        password,
        email_confirm: true,
        user_metadata: { full_name: account.fullName },
      });
      if (error || !data.user) {
        console.warn(`[dev-seed] 创建测试账号 ${account.email} 失败: ${error?.message ?? "unknown"}`);
        continue;
      }

      await svc.from("user_profiles").insert({
        user_id: data.user.id,
        email: account.email,
        full_name: account.fullName,
        role: account.role,
        status: "active",
      });

      // 一次性明文仅输出到启动日志（不写文件、不进 git）
      console.log(`[dev-seed] DEV 测试账号已创建: ${account.email} (${account.role}) 初始密码: ${password} —— 请首次登录后尽快修改`);
    } catch (err) {
      console.warn(`[dev-seed] 测试账号 ${account.email} 处理异常:`, err instanceof Error ? err.message : err);
    }
  }
}
