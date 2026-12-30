// 变更回滚（管理端直接触发，与 AI 助手 rollback_change 工具同一执行路径）

import { NextRequest } from "next/server";
import { applyWriteTool, prepareWriteTool } from "@/lib/ai/tools";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { fail, ok } from "@/lib/api";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const auth = await requireAdmin(request);
  if (isGuardFail(auth)) return auth.response;
  try {
    const { id } = await params;
    const prepared = await prepareWriteTool("rollback_change", { change_id: id });
    const { changeId, result } = await applyWriteTool(prepared);
    return ok({ change_id: changeId, ...(result.data as Record<string, unknown>) });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "回滚失败", 400);
  }
}
