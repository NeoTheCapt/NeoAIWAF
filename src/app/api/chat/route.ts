// AI 安全助手：工具编排对话（SSE 事件流）
// 事件协议：delta / tool / confirmation_required / change_applied / done / error

import { NextRequest } from "next/server";
import type { ChatMessage } from "@/lib/llm/provider";
import { encodeEvent, runOrchestration } from "@/lib/ai/orchestrator";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: NextRequest) {
  try {
    const body = (await request.json()) as { messages?: unknown; model?: string };
    const raw = body.messages;
    if (!Array.isArray(raw) || raw.length === 0) {
      return Response.json({ success: false, error: "messages 不能为空" }, { status: 400 });
    }
    const messages: ChatMessage[] = raw
      .filter((m): m is { role: string; content: string } =>
        typeof m === "object" && m !== null &&
        typeof (m as { role?: unknown }).role === "string" &&
        typeof (m as { content?: unknown }).content === "string")
      .map((m) => ({ role: m.role, content: m.content }))
      .filter((m): m is { role: "system" | "user" | "assistant"; content: string } =>
        m.role === "system" || m.role === "user" || m.role === "assistant")
      .slice(-30);

    const stream = new ReadableStream<Uint8Array>({
      async start(controller) {
        const encoder = new TextEncoder();
        try {
          for await (const event of runOrchestration(request, messages)) {
            controller.enqueue(encoder.encode(encodeEvent(event)));
          }
        } catch (err) {
          controller.enqueue(encoder.encode(encodeEvent({
            type: "error",
            message: err instanceof Error ? err.message : "对话编排失败",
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
