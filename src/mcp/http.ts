import { isRecord, McpError, Redactor } from "./security";

export type Method = "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
export type Format = "json" | "csv" | "chat" | "audit";

export interface ApiRequest {
  method: Method;
  path: string;
  query?: Record<string, unknown>;
  body?: object;
  format?: Format;
}

export type Fetcher = (url: string | URL | Request, init?: RequestInit) => Promise<Response>;

const apiPath = /^\/[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/;
const media = { json: "application/json", csv: "text/csv", chat: "text/event-stream", audit: "text/event-stream" };

function limitResponse(response: Response, limit: number, signal: AbortSignal): Response {
  const tooLarge = new McpError("控制台响应过大，请按时间、关键词或较小的 page_size 缩小范围");
  if (Number(response.headers.get("content-length")) > limit) {
    void response.body?.cancel().catch(() => undefined);
    throw tooLarge;
  }
  if (!response.body) throw new McpError("控制台未返回响应内容");
  // 对解压后的响应累计计数。无 Content-Length 的 SSE 和分块响应同样受限。
  let received = 0;
  const body = response.body.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      received += chunk.byteLength;
      if (received > limit) throw tooLarge;
      controller.enqueue(chunk);
    },
  }), { signal });
  return new Response(body, { status: response.status, headers: response.headers });
}

function httpError(status: number, redactor: Redactor, details?: unknown) {
  if (status === 401) return new McpError("会话无效或已过期，请更新认证配置后重新连接", 401);
  if (status === 403) return new McpError("当前账号无权执行该操作或功能已禁用", 403);
  if (status === 429) return new McpError("控制台请求过于频繁，请稍后再试", 429);
  // 仅允许业务校验文案，禁止把代理错误页、异常堆栈、数据库详情等交给模型。
  if (status >= 400 && status < 500 && isRecord(details) && typeof details.error === "string") {
    return new McpError(redactor.text(details.error).slice(0, 320), status);
  }
  return new McpError("控制台请求失败（HTTP " + status + "），请检查服务状态和操作记录", status);
}

export class ConsoleHttp {
  constructor(readonly base: string, readonly fetcher: Fetcher, readonly redactor: Redactor) {}

  async request(request: ApiRequest, session: string | undefined, signal: AbortSignal): Promise<Response> {
    if (!apiPath.test(request.path)) throw new McpError("控制台接口路径无效");
    if (!session && request.path !== "/supabase-config" && request.path !== "/auth/event") {
      throw new McpError("控制台请求缺少身份凭证");
    }
    const url = new URL(this.base + "/api" + request.path);
    for (const [key, value] of Object.entries(request.query ?? {})) {
      if (value === undefined) continue;
      if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") {
        throw new McpError("查询条件格式无效");
      }
      url.searchParams.set(key, String(value));
    }
    const format = request.format ?? "json";
    const headers = new Headers({ accept: media[format], "user-agent": "NeoAIWAF-MCP/1.0" });
    if (session) headers.set("x-session", this.redactor.protect(session));

    let body: BodyInit | undefined;
    if (request.body instanceof FormData) {
      body = request.body;
    } else if (request.body !== undefined) {
      headers.set("content-type", "application/json");
      body = JSON.stringify(request.body);
    }

    const timeout = AbortSignal.timeout(request.path.startsWith("/auth/") ? 15_000 : 180_000);
    const combined = AbortSignal.any([signal, timeout]);
    let response: Response;
    try {
      combined.throwIfAborted();
      response = await this.fetcher(url, {
        method: request.method, headers, body, signal: combined,
        redirect: "error", cache: "no-store", credentials: "omit",
      });
    } catch {
      throw new McpError(combined.aborted ? "控制台请求已超时或取消" : "无法连接控制台，请检查地址、TLS 和挂载前缀");
    }
    if (combined.aborted) {
      void response.body?.cancel().catch(() => undefined);
      throw new McpError("控制台请求已超时或取消");
    }
    const type = response.headers.get("content-type")?.split(";")[0].trim().toLowerCase();
    if (!response.ok) {
      const { status } = response;
      let details: unknown;
      // 仅尝试读取可展示的业务校验错误，错误正文为空、过大或损坏时也要保留原状态码。
      if (type === media.json && status >= 400 && status < 500 && ![401, 403, 429].includes(status)) {
        try {
          details = await limitResponse(response, 16_384, combined).json();
        } catch { /* 使用状态码对应的通用提示 */ }
      } else {
        void response.body?.cancel().catch(() => undefined);
      }
      throw httpError(status, this.redactor, details);
    }
    if (type !== media[format]) {
      void response.body?.cancel().catch(() => undefined);
      throw new McpError("控制台响应类型不符，请检查 NEOAIWAF_URL 的挂载前缀");
    }
    return limitResponse(response, format === "csv" ? 8 * 1024 * 1024 : 4 * 1024 * 1024, combined);
  }

  async json(request: ApiRequest, session: string | undefined, signal: AbortSignal): Promise<unknown> {
    const response = await this.request(request, session, signal);
    const result: unknown = await response.json().catch((error: unknown) => {
      if (error instanceof McpError) throw error;
      throw new McpError("控制台响应中断或 JSON 格式无效");
    });
    if (request.path === "/supabase-config") return result;
    if (!isRecord(result) || result.success !== true || !Object.hasOwn(result, "data")) {
      throw new McpError("控制台未确认操作成功，请核对结果");
    }
    return result.data;
  }
}
