import type { ChatEvent } from "./chat-events";

export interface ToolCall {
  tool: string;
  args: Record<string, unknown>;
  text: string;
}

const marker = "```tool_call";

/**
 * 只缓冲可能以工具协议开头的内容。确认是普通回答后，剩余片段直接发送。
 * 正文中引用的示例不执行，工具调用必须是完整回复且仅含一个 JSON 对象。
 */
export async function* streamReply(
  stream: AsyncIterable<string>,
): AsyncGenerator<Extract<ChatEvent, { type: "delta" }>, ToolCall | null> {
  let pending = "";
  let plain = false;
  let tool = false;
  for await (const text of stream) {
    if (!text) continue;
    if (plain) {
      yield { type: "delta", content: text };
      continue;
    }
    pending += text;
    if (tool) continue;
    const start = pending.trimStart();
    if (start.startsWith(marker)) {
      tool = true;
    } else if (!marker.startsWith(start)) {
      plain = true;
      yield { type: "delta", content: pending };
      pending = "";
    }
  }
  if (plain) return null;
  if (!pending.trim()) throw new Error("模型未返回有效文本，请重试");
  if (!tool) {
    yield { type: "delta", content: pending };
    return null;
  }
  const content = pending.trim();
  if (!content.endsWith("```")) throw new Error("模型工具调用不完整，未执行操作");
  let payload: unknown;
  try {
    payload = JSON.parse(content.slice(marker.length, -3));
  } catch {
    throw new Error("模型工具调用格式错误，未执行操作");
  }
  if (!payload || typeof payload !== "object" || !("tool" in payload)
    || typeof payload.tool !== "string" || !payload.tool.trim()) {
    throw new Error("模型工具名称无效，未执行操作");
  }
  const args = "args" in payload ? payload.args : {};
  if (!args || typeof args !== "object" || Array.isArray(args)) {
    throw new Error("模型工具参数必须是对象，未执行操作");
  }
  return { tool: payload.tool, args: args as Record<string, unknown>, text: pending };
}
