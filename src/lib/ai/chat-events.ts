import { dataLines } from "../sse";

export type ChatEvent =
  | { type: "session"; session_id: string }
  | { type: "delta"; content: string }
  | { type: "tool"; name: string; status: "running" | "done" | "error"; summary?: string }
  | { type: "confirmation_required"; confirmation_id: string; tool: string; summary: string; args: Record<string, unknown> }
  | { type: "change_applied"; change_id: string; summary: string; can_rollback?: boolean }
  | { type: "done" }
  | { type: "error"; message: string };

/** 仅在回复保存成功后通知客户端本轮完成。 */
export function chatResponse(
  events: AsyncIterable<ChatEvent>,
  options: { sessionId?: string; save?: (text: string) => Promise<void> } = {},
): Response {
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    cancel() { cancelled = true; },
    async start(controller) {
      const encoder = new TextEncoder();
      function emit(event: ChatEvent) {
        if (!cancelled) controller.enqueue(encoder.encode(`data: ${JSON.stringify(event)}\n\n`));
      }
      let text = "";
      try {
        if (options.sessionId) emit({ type: "session", session_id: options.sessionId });
        for await (const event of events) {
          if (cancelled) return;
          if (event.type === "delta" && options.save) text += event.content;
          if (event.type === "done" && text.trim()) await options.save?.(text.trim());
          emit(event);
          if (event.type === "done" || event.type === "error") return;
        }
        emit({ type: "error", message: "对话未正常结束" });
      } catch (err) {
        emit({ type: "error", message: err instanceof Error ? err.message : "对话处理失败" });
      } finally {
        if (!cancelled) controller.close();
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
}

export async function consumeChat(
  response: Response,
  onEvent: (event: ChatEvent) => void,
  interrupted: string,
  signal: AbortSignal,
): Promise<void> {
  if (!response.ok || !response.body) {
    const json = await response.json().catch(() => null);
    throw new Error(json?.error ?? `HTTP ${response.status}`);
  }
  for await (const payload of dataLines(response)) {
    if (signal.aborted) return;
    let event: ChatEvent;
    try {
      event = JSON.parse(payload) as ChatEvent;
    } catch {
      throw new Error(interrupted);
    }
    if (event.type === "done") return;
    if (event.type === "error") throw new Error(event.message || interrupted);
    onEvent(event);
  }
  if (!signal.aborted) throw new Error(interrupted);
}
