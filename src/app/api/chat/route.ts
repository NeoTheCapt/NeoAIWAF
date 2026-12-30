// AI 安全助手：工具编排对话（SSE 事件流）
// 事件协议：session / delta / tool / confirmation_required / change_applied / done / error
// 会话持久化：携带 session_id 续聊（上下文取库内历史）；不带则自动创建会话。
// 仅落库面向用户的 user/assistant 文本，工具调用过程不回放。

import { NextRequest } from "next/server";
import type { ChatMessage } from "@/lib/llm/provider";
import { chatResponse } from "@/lib/ai/chat-events";
import { runOrchestration } from "@/lib/ai/orchestrator";
import { requireAuth, isGuardFail, type AuthContext } from "@/lib/auth/guard";
import { generationDisabled } from "@/lib/ai/features";
import { loadWafSettings } from "@/lib/waf/store";
import { fail } from "@/lib/api";
import {
  appendMessage,
  cleanupExpiredSessions,
  createSession,
  getSession,
  getSessionMessages,
} from "@/lib/ai/chat-store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: NextRequest) {
  try {
    // 获取当前用户身份（用于绑定确认操作）
    const auth = await requireAuth(request);
    if (isGuardFail(auth)) return auth.response;

    const body = (await request.json().catch(() => null)) as {
      session_id?: string;
      message?: string;
      messages?: unknown;
      template?: string;
    };

    if (!body || typeof body !== "object" || Array.isArray(body)
        || (body.message != null && typeof body.message !== "string")
        || (body.session_id != null && typeof body.session_id !== "string")) {
      return fail("对话参数格式错误");
    }

    // 兼容旧模式：仅传 messages 数组（不落库）
    if (!body.message && Array.isArray(body.messages)) {
      return streamLegacy(request, body.messages, auth.ctx);
    }

    const content = (body.message ?? "").trim();
    if (!content) {
      return Response.json({ success: false, error: "message 不能为空" }, { status: 400 });
    }

    const aiSettings = await loadWafSettings();
    if (!aiSettings.aiAuditEnabled && (body.template === "audit" || body.template === "secrule")) {
      return fail(generationDisabled, 403);
    }
    await cleanupExpiredSessions();

    // 解析/创建会话
    let sessionId = typeof body.session_id === "string" ? body.session_id : "";
    if (sessionId) {
      const session = await getSession(sessionId);
      if (!session) {
        return Response.json({ success: false, error: "会话不存在或已过期清理" }, { status: 404 });
      }
    } else {
      const session = await createSession("新会话");
      sessionId = session.id;
    }

    // 上下文：库内历史（可配置条数）+ 本轮用户消息
    const historyRows = body.session_id ? await getSessionMessages(sessionId, aiSettings.aiContextMessages) : [];
    const history: ChatMessage[] = historyRows.map((m) => ({ role: m.role, content: m.content }));
    history.push({ role: "user", content });
    await appendMessage(sessionId, "user", content);

    return chatResponse(runOrchestration(request, history, auth.ctx, sessionId), {
      sessionId,
      save: (text) => appendMessage(sessionId, "assistant", text),
    });
  } catch (err) {
    return Response.json(
      { success: false, error: err instanceof Error ? err.message : "请求失败" },
      { status: 500 },
    );
  }
}

/** 旧协议兼容：前端直传 messages 数组，不落库 */
function streamLegacy(request: NextRequest, raw: unknown[], actor: AuthContext): Response {
  const messages: ChatMessage[] = raw
    .filter((m): m is { role: string; content: string } =>
      typeof m === "object" && m !== null &&
      typeof (m as { role?: unknown }).role === "string" &&
      typeof (m as { content?: unknown }).content === "string")
    .map((m) => ({ role: m.role, content: m.content }))
    .filter((m): m is { role: "system" | "user" | "assistant"; content: string } =>
      m.role === "system" || m.role === "user" || m.role === "assistant")
    .slice(-30);

  return chatResponse(runOrchestration(request, messages, actor));
}
