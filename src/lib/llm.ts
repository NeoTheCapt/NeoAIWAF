// LLM 客户端与 SSE 响应工具

import { LLMClient, Config, HeaderUtils } from "coze-coding-dev-sdk";

export function createLLMClient(request: Request): LLMClient {
  const customHeaders = HeaderUtils.extractForwardHeaders(
    request.headers as unknown as Headers
  );
  return new LLMClient(new Config(), customHeaders);
}

/** 构造 SSE 响应并把流式生成逻辑挂到 ReadableStream 上 */
export function sseResponse(
  producer: (send: (event: string, data: unknown) => void) => Promise<void>
): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      const send = (event: string, data: unknown) => {
        controller.enqueue(
          encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`)
        );
      };
      try {
        await producer(send);
      } catch (err) {
        send("error", {
          message: err instanceof Error ? err.message : "生成失败",
        });
      } finally {
        controller.close();
      }
    },
  });
  return new Response(stream, {
    status: 200,
    headers: {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive",
      "x-accel-buffering": "no",
    },
  });
}
