import { dataEvents } from "../sse";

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

export const validChatId = (value: unknown): value is string => typeof value === "string" && /^[a-zA-Z0-9_-]{1,128}$/.test(value);

/** UI 和 MCP 共用事件校验，渲染及挂起操作前先确认数据可用。 */
function isChatEvent(value: unknown): value is ChatEvent {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const event = value as Record<string, unknown>;
  switch (event.type) {
    case "session": return validChatId(event.session_id);
    case "delta": return typeof event.content === "string";
    case "tool": return typeof event.name === "string" && !!event.name.trim()
      && (event.status === "running" || event.status === "done" || event.status === "error")
      && (event.summary === undefined || typeof event.summary === "string");
    case "confirmation_required": return validChatId(event.confirmation_id)
      && typeof event.tool === "string" && !!event.tool.trim() && typeof event.summary === "string"
      && !!event.args && typeof event.args === "object" && !Array.isArray(event.args);
    case "change_applied": return validChatId(event.change_id) && typeof event.summary === "string"
      && (event.can_rollback === undefined || typeof event.can_rollback === "boolean");
    case "error": return typeof event.message === "string";
    case "done": return true;
    default: return false;
  }
}

export async function consumeChat(
  response: Response,
  onEvent: (event: ChatEvent) => void,
  interrupted: string,
  signal: AbortSignal,
  // 新会话传 null，续聊传原 ID。旧版无持久化的调用不传此参数。
  sessionId?: string | null,
): Promise<void> {
  if (!response.ok || !response.body) {
    const json = await response.json().catch(() => null);
    throw new Error(typeof json?.error === "string" ? json.error : `HTTP ${response.status}`);
  }
  let pending: Extract<ChatEvent, { type: "confirmation_required" }> | undefined;
  for await (const { json: event } of dataEvents(response, signal)) {
    if (signal.aborted) return;
    if (!isChatEvent(event)) throw new Error(interrupted);
    if (event.type === "error") throw new Error(event.message || interrupted);
    if (event.type === "session") {
      if (sessionId && sessionId !== event.session_id) throw new Error(interrupted);
      sessionId = event.session_id;
    }
    if (sessionId === null) throw new Error(interrupted);
    if (event.type === "done") {
      if (pending) onEvent(pending);
      return;
    }
    if (pending) throw new Error(interrupted);
    // 只有完整结束的回合才能发起确认。已执行的变更仍要即时通知，防止总结中断后重复执行。
    if (event.type === "confirmation_required") pending = event;
    else onEvent(event);
  }
  if (!signal.aborted) throw new Error(interrupted);
}
