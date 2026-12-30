import { dataLines } from "../sse";

interface ModelResponse {
  error?: string | { message?: string };
  type?: string;
  choices?: { delta?: { content?: string }; message?: { content?: string }; finish_reason?: string }[];
  delta?: { text?: string; stop_reason?: string };
  stop_reason?: string;
  content?: { type: string; text?: string }[];
}

function checkResponse(data: ModelResponse) {
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("模型响应格式错误");
  if (data.error || data.type === "error") {
    const message = typeof data.error === "string" ? data.error : data.error?.message;
    throw new Error(message || "模型返回错误，未提供详细信息");
  }
  const reason = data.choices?.[0]?.finish_reason ?? data.delta?.stop_reason ?? data.stop_reason;
  if (reason === "length" || reason === "max_tokens") {
    throw new Error("模型已达到输出上限，回复不完整，请提高最大输出 Token 数");
  }
  if (reason === "content_filter") throw new Error("模型服务中止了回复，请调整输入后重试");
}

export function readModelText(data: ModelResponse, protocol: "openai" | "anthropic"): string {
  checkResponse(data);
  const text = protocol === "openai"
    ? data.choices?.[0]?.message?.content
    : data.content?.filter(b => b.type === "text").map(b => b.text).join("");
  if (typeof text !== "string" || !text.trim()) {
    throw new Error("模型未返回有效文本，请检查模型和接口协议");
  }
  return text;
}

export async function* readModelStream(response: Response, protocol: "openai" | "anthropic") {
  // 一些兼容服务忽略 stream 参数，直接返回一次完整的 JSON。复用响应，不重复请求。
  if (/^application\/(?:[\w.-]+\+)?json\b/i.test(response.headers.get("content-type") ?? "")) {
    const data: ModelResponse = await response.json().catch(() => null);
    yield readModelText(data, protocol);
    return;
  }
  let hasText = false;
  let finished = false;
  for await (const payload of dataLines(response)) {
    if (payload === "[DONE]") {
      finished = true;
      break;
    }
    if (!payload || payload === "ping") continue;
    let data: ModelResponse;
    try {
      data = JSON.parse(payload) as ModelResponse;
    } catch {
      throw new Error("模型流式响应格式错误");
    }
    checkResponse(data);
    if (protocol === "anthropic" && data.type === "message_stop") {
      finished = true;
      break;
    }
    const choice = data.choices?.[0];
    if (protocol === "openai" && choice?.finish_reason) finished = true;
    const text = protocol === "openai"
      ? choice?.delta?.content ?? choice?.message?.content
      : data.type === "content_block_delta" ? data.delta?.text : undefined;
    if (typeof text === "string" && text) {
      if (text.trim()) hasText = true;
      yield text;
    }
  }
  if (!hasText) throw new Error("模型未返回有效文本，请检查模型和接口协议");
  if (!finished) throw new Error("模型响应意外中断，请重试");
}
