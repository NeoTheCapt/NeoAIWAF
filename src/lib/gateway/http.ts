import { request as requestHttp, type IncomingMessage, type OutgoingHttpHeaders, type ServerResponse } from "node:http";
import { request as requestHttps } from "node:https";
import { isIP } from "node:net";
import { pipeline } from "node:stream/promises";
import type { AppHeaderOps } from "@/lib/waf/types";

const hopHeaders = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection",
]);

/** 已读取的字节必须原样转发。complete=false 时后续数据仍在请求流中。 */
export async function inspectBody(req: IncomingMessage, limit: number) {
  const declared = Number(req.headers["content-length"] ?? 0);
  if (declared > limit) return { bytes: Buffer.alloc(0), complete: false, text: "" };
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const part of req.iterator({ destroyOnReturn: false })) {
    const chunk = part as Buffer;
    chunks.push(chunk);
    size += chunk.length;
    if (size > limit) return { bytes: Buffer.concat(chunks, size), complete: false, text: "" };
  }
  const bytes = Buffer.concat(chunks, size);
  return { bytes, complete: true, text: bytes.toString("utf8") };
}

/** 保留 Set-Cookie 等多值头，移除逐跳字段及 Connection 点名的字段。 */
export function copyHeaders(message: IncomingMessage, remove: string[] = []): OutgoingHttpHeaders {
  const headers: OutgoingHttpHeaders = Object.create(null);
  const skip = new Set(remove.map(name => name.toLowerCase()));
  for (const field of (message.headers.connection ?? "").split(",")) skip.add(field.trim().toLowerCase());
  for (const [name, value] of Object.entries(message.headers)) {
    if (!hopHeaders.has(name) && !skip.has(name) && value !== undefined) headers[name] = value;
  }
  return headers;
}

interface ForwardOptions {
  url: URL;
  headers: OutgoingHttpHeaders;
  body: Awaited<ReturnType<typeof inspectBody>>;
  timeout: number;
  requestId: string;
  ops?: AppHeaderOps | null;
}

/** 直传原始请求和响应流，不进行字符集转换、自动解压或重定向。 */
export async function forwardHttp(req: IncomingMessage, res: ServerResponse, opts: ForwardOptions) {
  const { url, body, headers, ops } = opts;
  const send = url.protocol === "https:" ? requestHttps : requestHttp;
  const upstream = await new Promise<IncomingMessage>((resolve, reject) => {
    const host = url.hostname.replace(/^\[|\]$/g, "");
    const outbound = send(url, {
      method: req.method,
      headers,
      timeout: opts.timeout,
      ...(url.protocol === "https:" && !isIP(host) ? { servername: host } : {}),
    }, resolve);
    const cancel = () => {
      if (!res.writableFinished) outbound.destroy(new Error("客户端已断开连接"));
    };
    req.once("aborted", cancel);
    res.once("close", cancel);
    outbound.once("error", reject);
    outbound.once("timeout", () => outbound.destroy(new Error("上游响应超时")));
    outbound.once("close", () => {
      req.unpipe(outbound);
      req.off("aborted", cancel);
      res.off("close", cancel);
    });
    if (res.destroyed || req.aborted) cancel();
    else if (body.complete) outbound.end(body.bytes);
    else {
      if (body.bytes.length) outbound.write(body.bytes);
      req.pipe(outbound);
    }
  });

  const responseHeaders = copyHeaders(upstream);
  responseHeaders["x-waf-request-id"] = opts.requestId;
  responseHeaders["x-waf-engine"] = "neoaiwaf";
  for (const [key, value] of Object.entries(ops?.response_set ?? {})) responseHeaders[key.toLowerCase()] = value;
  for (const key of ops?.response_remove ?? []) delete responseHeaders[key.toLowerCase()];
  try {
    res.writeHead(upstream.statusCode ?? 502, responseHeaders);
    await pipeline(upstream, res);
  } finally {
    if (!upstream.complete) upstream.destroy();
  }
}
