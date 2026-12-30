// AI 助手写操作确认：用户批准/拒绝后执行并继续生成总结（SSE 事件流）

import { NextRequest } from "next/server";
import { chatResponse } from "@/lib/ai/chat-events";
import { resumeAfterConfirmation } from "@/lib/ai/orchestrator";
import { consumeConfirmation, getPendingConfirmation } from "@/lib/ai/confirmations";
import { appendMessage, getSession } from "@/lib/ai/chat-store";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { generationDisabled, requiresAiGeneration } from "@/lib/ai/features";
import { loadWafSettings } from "@/lib/waf/store";
import { fail } from "@/lib/api";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: NextRequest) {
  try {
    // 写操作确认需管理员权限
    const auth = await requireAdmin(request);
    if (isGuardFail(auth)) return auth.response;
    const authCtx = auth.ctx;

    const body = (await request.json().catch(() => null)) as { confirmation_id?: string; approved?: boolean; session_id?: string };
    if (typeof body?.confirmation_id !== "string" || !body.confirmation_id) {
      return Response.json({ success: false, error: "缺少 confirmation_id" }, { status: 400 });
    }
    if (typeof body.approved !== "boolean") {
      return Response.json({ success: false, error: "请明确选择批准或拒绝" }, { status: 400 });
    }
    const pending = getPendingConfirmation(body.confirmation_id);
    if (!pending) {
      return Response.json({ success: false, error: "确认请求不存在或已过期，请重新发起操作" }, { status: 404 });
    }
    // 校验确认操作的发起者与当前用户一致
    if (pending.userId !== authCtx.userId) {
      return Response.json({ success: false, error: "无权确认他人发起的操作" }, { status: 403 });
    }

    // 挂起时确定写入的会话，确认请求不得重新指定其他会话。
    const sessionId = pending.sessionId;
    if (body.session_id != null && body.session_id !== sessionId) {
      return Response.json({ success: false, error: "确认请求与原会话不一致" }, { status: 409 });
    }
    if (sessionId && !(await getSession(sessionId))) {
      return Response.json({ success: false, error: "会话不存在或已过期" }, { status: 404 });
    }
    if (body.approved && requiresAiGeneration(pending.prepared.tool, pending.prepared.args)
      && !(await loadWafSettings()).aiAuditEnabled) return fail(generationDisabled, 403);
    // 查询会话期间可能已被另一个请求处理，消费确认项前再次核对。
    if (!consumeConfirmation(pending)) {
      return Response.json({ success: false, error: "确认请求已处理或已过期" }, { status: 409 });
    }

    return chatResponse(resumeAfterConfirmation(request, pending, body.approved === true), {
      save: sessionId ? (text) => appendMessage(sessionId, "assistant", text) : undefined,
    });
  } catch (err) {
    return Response.json(
      { success: false, error: err instanceof Error ? err.message : "请求失败" },
      { status: 500 },
    );
  }
}
