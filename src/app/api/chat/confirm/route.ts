// AI 助手写操作确认：用户批准/拒绝后执行并继续生成总结（SSE 事件流）

import { NextRequest } from "next/server";
import { encodeEvent, getPendingConfirmation, removePendingConfirmation, resumeAfterConfirmation } from "@/lib/ai/orchestrator";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: NextRequest) {
  try {
    const body = (await request.json()) as { confirmation_id?: string; approved?: boolean };
    if (!body.confirmation_id) {
      return Response.json({ success: false, error: "缺少 confirmation_id" }, { status: 400 });
    }
    const pending = getPendingConfirmation(body.confirmation_id);
    if (!pending) {
      return Response.json({ success: false, error: "确认请求不存在或已过期，请重新发起操作" }, { status: 404 });
    }
    removePendingConfirmation(body.confirmation_id);

    const stream = new ReadableStream<Uint8Array>({
      async start(controller) {
        const encoder = new TextEncoder();
        try {
          for await (const event of resumeAfterConfirmation(request, pending, body.approved === true)) {
            controller.enqueue(encoder.encode(encodeEvent(event)));
          }
        } catch (err) {
          controller.enqueue(encoder.encode(encodeEvent({
            type: "error",
            message: err instanceof Error ? err.message : "确认处理失败",
          })));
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
