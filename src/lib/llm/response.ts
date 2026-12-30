import { dataLines } from "../sse";

interface ModelResponse {
  error?: string | { message?: string };
  type?: string;
  choices?: { delta?: { content?: string }; message?: { content?: string }; finish_reason?: string }[];
  delta?: { text?: string };
  content?: { type: string; text?: string }[];
}

function checkResponse(data: ModelResponse) {
  if (data.error || data.type === "error") {
    const message = typeof data.error === "string" ? data.error : data.error?.message;
    throw new Error(message || "模型返回错误，未提供详细信息");
  }
}

export function readModelText(data: ModelResponse, protocol: "openai" | "anthropic"): string {
  checkResponse(data);
  const text = protocol === "openai"
    ? data.choices?.[0]?.message?.content
    : data.content?.filter(b => b.type === "text").map(b => b.text).join("");
  if (typeof text !== "string" || !text.trim()) {
    if (data.choices?.[0]?.finish_reason === "length") {
      throw new Error("模型在生成正文前已达到输出上限，请提高最大输出 Token 数");
    }
    throw new Error("模型未返回有效文本，请检查模型和接口协议");
  }
  return text;
}

export async function* readModelStream(response: Response, protocol: "openai" | "anthropic") {
  let hasText = false;
  for await (const payload of dataLines(response)) {
    if (payload === "[DONE]") break;
    if (!payload.startsWith("{")) continue;
    let data: ModelResponse;
    try {
      data = JSON.parse(payload) as ModelResponse;
    } catch {
      throw new Error("模型流式响应格式错误");
    }
    checkResponse(data);
    if (data.type === "message_stop") break;
    const choice = data.choices?.[0];
    const text = protocol === "openai"
      ? choice?.delta?.content ?? choice?.message?.content
      : data.type === "content_block_delta" ? data.delta?.text : undefined;
    if (typeof text === "string" && text) {
      if (text.trim()) hasText = true;
      yield text;
    }
  }
  if (!hasText) throw new Error("模型未返回有效文本，请检查模型和接口协议");
}
