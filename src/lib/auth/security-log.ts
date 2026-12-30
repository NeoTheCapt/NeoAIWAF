import { getSupabaseClient } from "@/storage/database/supabase-client";

export type SecurityEvent =
  | "login_success"
  | "login_failed"
  | "logout"
  | "register"
  | "user_create"
  | "user_role_change"
  | "user_status_change";

export interface SecurityLogEntry {
  event: SecurityEvent;
  userId?: string | null;
  email?: string | null;
  detail?: string | null;
  ip?: string | null;
  userAgent?: string | null;
}

/** 写入安全日志（失败静默，不阻断主流程） */
export async function writeSecurityLog(entry: SecurityLogEntry): Promise<void> {
  try {
    const client = getSupabaseClient();
    await client.from("security_logs").insert({
      user_id: entry.userId ?? null,
      email: entry.email?.slice(0, 255) ?? null,
      event: entry.event,
      detail: entry.detail ?? null,
      ip: entry.ip?.slice(0, 64) ?? null,
      user_agent: entry.userAgent?.slice(0, 512) ?? null,
    });
  } catch {
    // 安全日志写入失败不影响业务
  }
}

/** 从请求头提取客户端 IP 与 UA */
export function extractClientInfo(headers: Headers): { ip: string | null; userAgent: string | null } {
  const forwarded = headers.get("x-forwarded-for");
  const ip = forwarded ? forwarded.split(",")[0].trim() : headers.get("x-real-ip");
  return { ip, userAgent: headers.get("user-agent") };
}
