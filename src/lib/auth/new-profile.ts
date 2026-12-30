import type { getSupabaseClient } from "@/storage/database/supabase-client";

interface NewProfile {
  user_id: string;
  email: string;
  full_name: string;
  role: "admin" | "analyst";
}

type SavedProfile = Pick<NewProfile, "email" | "role"> & { status: string };

/** 写入超时不代表事务未提交。只有成功查询且确认没有档案，才撤销刚创建的账号。 */
export function profileRecovery(expected: Pick<NewProfile, "email" | "role">, result: {
  data: SavedProfile | null;
  error: unknown;
}) {
  if (result.error) return "review";
  const saved = result.data;
  if (!saved) return "remove";
  return saved.email === expected.email && saved.role === expected.role && saved.status === "active"
    ? "saved" : "review";
}

/** 只用于同一请求刚刚创建的 Auth 用户，已有用户不进入补偿流程。 */
export async function saveNewProfile(client: ReturnType<typeof getSupabaseClient>, profile: NewProfile) {
  const { error } = await client.from("user_profiles").insert(profile);
  if (!error) return;
  const result = await client.from("user_profiles").select("email,role,status")
    .eq("user_id", profile.user_id).maybeSingle();
  const action = profileRecovery(profile, result);
  if (action === "saved") return;
  if (action === "review") throw new Error("无法确认用户档案状态，请管理员核对账号后再操作");
  const cleanup = await client.auth.admin.deleteUser(profile.user_id);
  if (cleanup.error) throw new Error("用户档案保存失败，账号未能回滚，请管理员核对账号状态");
  throw new Error("用户档案保存失败，已撤销本次创建，请重试");
}
