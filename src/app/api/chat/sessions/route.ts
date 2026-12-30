// AI 助手会话：列表（惰性清理过期）/ 新建

import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { cleanupExpiredSessions, createSession, listSessions } from "@/lib/ai/chat-store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  try {
    await cleanupExpiredSessions();
    const sessions = await listSessions();
    return ok({ items: sessions });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "查询失败", 500);
  }
}

export async function POST(request: NextRequest) {
  try {
    const body: unknown = request.body ? await request.json().catch(() => null) : {};
    if (!body || typeof body !== "object" || Array.isArray(body)) return fail("会话参数格式错误");
    const title = "title" in body ? body.title : "";
    if (typeof title !== "string") return fail("会话标题必须是字符串");
    const session = await createSession(title.trim() || "新会话");
    return ok(session);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "创建失败", 500);
  }
}
