// AI 助手会话：详情（含消息）/ 删除

import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { deleteSession, getSession, getSessionMessages } from "@/lib/ai/chat-store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

export async function GET(_request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const session = await getSession(id);
    if (!session) return fail("会话不存在或已过期清理", 404);
    const messages = await getSessionMessages(id, 200);
    return ok({ ...session, messages });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "查询失败", 500);
  }
}

export async function DELETE(_request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const deleted = await deleteSession(id);
    if (!deleted) return fail("会话不存在", 404);
    return ok({ deleted: true });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "删除失败", 500);
  }
}
