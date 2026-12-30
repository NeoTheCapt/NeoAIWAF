import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { writeSecurityLog, extractClientInfo } from "@/lib/auth/security-log";

/**
 * POST /api/auth/event
 * 公开安全事件上报（仅限无需身份的 login_failed——登录失败发生在获得会话之前）。
 */
export async function POST(request: NextRequest) {
  const body = (await request.json().catch(() => ({}))) as { event?: string; email?: string };

  if (body?.event !== "login_failed") {
    return fail("不支持的事件类型", 400);
  }

  if (body.email != null && (typeof body.email !== "string" || body.email.length > 255)) {
    return fail("邮箱格式错误");
  }

  const { ip, userAgent } = extractClientInfo(request.headers);
  await writeSecurityLog({
    event: "login_failed",
    email: body.email?.trim() || null,
    detail: "邮箱或密码错误",
    ip,
    userAgent,
  });

  return ok({ recorded: true });
}
