// AI 助手写操作确认：用户批准/拒绝后执行并继续生成总结（SSE 事件流）

import { NextRequest } from "next/server";
import { encodeEvent, getPendingConfirmation, removePendingConfirmation, resumeAfterConfirmation, type ChatEvent } from "@/lib/ai/orchestrator";
import { appendMessage, getSession } from "@/lib/ai/chat-store";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: NextRequest) {
  try {
    const body = (await request.json()) as { confirmation_id?: string; approved?: boolean; session_id?: string };
    if (!body.confirmation_id) {
      return Response.json({ success: false, error: "缺少 confirmation_id" }, { status: 400 });
    }
    const pending = getPendingConfirmation(body.confirmation_id);
    if (!pending) {
      return Response.json({ success: false, error: "确认请求不存在或已过期，请重新发起操作" }, { status: 404 });
    }
    removePendingConfirmation(body.confirmation_id);

    // 携带 session_id 时把确认后的总结落库（该会话需仍存在）
    const sessionId = typeof body.session_id === "string" ? body.session_id : "";
    const persist = sessionId ? ((await getSession(sessionId)) ? sessionId : "") : "";

    const stream = new ReadableStream<Uint8Array>({
      async start(controller) {
        const encoder = new TextEncoder();
        const emit = (event: ChatEvent) => controller.enqueue(encoder.encode(encodeEvent(event)));
        let assistantText = "";
        try {
          for await (const event of resumeAfterConfirmation(request, pending, body.approved === true)) {
            if (event.type === "delta") assistantText += event.content;
            emit(event);
          }
          if (persist && assistantText.trim()) {
            await appendMessage(persist, "assistant", assistantText.trim());
          }
        } catch (err) {
          emit({
            type: "error",
            message: err instanceof Error ? err.message : "确认处理失败",
          });
        } finally {
          controller.close();
        }
      },
    });

    return new Response(stream, {
      headers: {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
        "X-Accel-Buffering": "no",
      },
    });
  } catch (err) {
    return Response.json(
      { success: false, error: err instanceof Error ? err.message : "请求失败" },
      { status: 500 },
    );
  }
}
