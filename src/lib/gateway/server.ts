// 独立 WAF 反向代理网关（独立进程入口、独立端口、独立域名）
// 路由语义：
//   1. Host 域名匹配 protected_apps.domain —— 生产模式（业务域名 CNAME 到网关）
//   2. 首段路径匹配 protected_apps.slug   —— 沙箱预览模式（/<slug>/...）
// 全部流量前置 WAF 检测：拦截返回 403，放行流式代理到下游上游应用。

import { createServer, type IncomingMessage, type ServerResponse } from "http";
import { createServer as createHttpsServer, type ServerOptions as HttpsServerOptions } from "https";
import { Readable } from "stream";
import { ensureSeed } from "@/lib/waf/seed";
import {
  invalidateAppCache,
  invalidateRuleCache,
  invalidateSettingsCache,
  loadAppDirectory,
  loadCompiledRules,
  loadWafSettings,
  resolveRuleSetId,
} from "@/lib/waf/store";
import { buildArgs, evaluateRequest } from "@/lib/waf/engine";
import { writeWafLog } from "@/lib/waf/log";
import { blockPage } from "@/lib/waf/block-page";
import type { ProtectedApp, RuleMatch, WafRequestContext } from "@/lib/waf/types";

export const GATEWAY_PORT = Number(process.env.WAF_GATEWAY_PORT || 5100);
export const GATEWAY_TLS_PORT = Number(process.env.WAF_GATEWAY_TLS_PORT || 5443);

const HOP_BY_HOP = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "content-length",
]);

const MAX_BODY_BYTES = 1024 * 1024; // 1MB

function sendJson(res: ServerResponse, status: number, data: unknown): void {
  const payload = JSON.stringify(data);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(payload);
}

function sendHtml(res: ServerResponse, status: number, html: string, extraHeaders?: Record<string, string>): void {
  res.writeHead(status, { "content-type": "text/html; charset=utf-8", ...extraHeaders });
  res.end(html);
}

async function readBody(req: IncomingMessage): Promise<string> {
  const method = req.method ?? "GET";
  if (["GET", "HEAD", "OPTIONS"].includes(method)) return "";
  const contentLength = parseInt(String(req.headers["content-length"] ?? "0"), 10);
  if (contentLength > MAX_BODY_BYTES) return "";
  const chunks: Buffer[] = [];
  let received = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    received += buf.length;
    if (received > MAX_BODY_BYTES) return "";
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf-8");
}

interface RouteMatch {
  app: ProtectedApp;
  /** 命中的路径前缀（slug 预览模式下为 /<slug>，域名模式下为空） */
  prefix: string;
}

/** 经缓存应用目录解析路由（管理端变更后通过 /__waf/reload 即时刷新，兜底 15s TTL） */
async function resolveRoute(req: IncomingMessage, url: URL): Promise<RouteMatch | null> {
  const directory = await loadAppDirectory();
  // 1. Host 域名匹配（剥离端口）
  const host = String(req.headers.host ?? "").split(":")[0].toLowerCase();
  if (host) {
    const byDomain = directory.byDomain.get(host);
    if (byDomain) return { app: byDomain, prefix: "" };
  }
  // 2. slug 路径回退（沙箱预览）
  const segment = url.pathname.split("/")[1] ?? "";
  if (segment) {
    const bySlug = directory.bySlug.get(segment);
    if (bySlug) return { app: bySlug, prefix: `/${segment}` };
  }
  return null;
}

function isLoopback(addr: string | undefined): boolean {
  if (!addr) return false;
  return addr === "127.0.0.1" || addr === "::1" || addr === "::ffff:127.0.0.1";
}

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  await ensureSeed();
  const startedAt = Date.now();
  const requestId = crypto.randomUUID();
  const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);

  if (url.pathname === "/__waf/health") {
    sendJson(res, 200, { status: "ok", engine: "aegis", time: new Date().toISOString() });
    return;
  }

  // 内部热生效端点：管理端变更应用/规则/设置后调用，立即失效进程内全部缓存（仅允许本机回环）
  if (url.pathname === "/__waf/reload") {
    if (!isLoopback(req.socket.remoteAddress)) {
      sendJson(res, 403, { error: "仅允许本机调用" });
      return;
    }
    invalidateRuleCache();
    invalidateAppCache();
    invalidateSettingsCache();
    sendJson(res, 200, { ok: true, reloaded_at: new Date().toISOString() });
    return;
  }

  const route = await resolveRoute(req, url);
  if (!route) {
    sendJson(res, 404, {
      error: "未匹配到已接入的应用",
      hint: "请通过应用的业务域名（Host）访问，或使用预览路径 /<slug>/...",
    });
    return;
  }
  const { app } = route;
  if (!app.enabled) {
    sendJson(res, 503, { error: `应用 "${app.name}" 已停用` });
    return;
  }

  // ---- 构造 WAF 检测上下文 ----
  const method = (req.method ?? "GET").toUpperCase();
  const restPath = route.prefix ? url.pathname.slice(route.prefix.length) || "/" : url.pathname;
  const queryString = url.search.startsWith("?") ? url.search.slice(1) : "";
  const headers: Record<string, string> = {};
  for (const [key, value] of Object.entries(req.headers)) {
    if (typeof value === "string") headers[key.toLowerCase()] = value;
  }
  const clientIp =
    (headers["x-forwarded-for"] ?? "").split(",")[0].trim() ||
    req.socket.remoteAddress ||
    "127.0.0.1";
  const userAgent = headers["user-agent"] ?? "";

  const cookies: Record<string, string> = {};
  for (const pair of (headers["cookie"] ?? "").split(";")) {
    const idx = pair.indexOf("=");
    if (idx > 0) cookies[pair.slice(0, idx).trim()] = pair.slice(idx + 1).trim();
  }

  const bodyText = await readBody(req);
  const contentType = headers["content-type"] ?? "";

  const wafCtx: WafRequestContext = {
    method,
    path: restPath,
    queryString,
    requestUri: queryString ? `${restPath}?${queryString}` : restPath,
    args: buildArgs(queryString, contentType, bodyText),
    headers,
    cookies,
    bodyText,
    remoteAddr: clientIp,
  };

  // ---- 规则检测（引擎总开关 engine_mode=off 时旁路检测，仅代理+记录） ----
  let blocked = false;
  let blockStatus = 403;
  let matches: RuleMatch[] = [];
  try {
    const settings = await loadWafSettings();
    if (settings.engineMode === "on") {
      const ruleSetId = await resolveRuleSetId(app.rule_set_id);
      if (ruleSetId) {
        const { ruleChains } = await loadCompiledRules(ruleSetId);
        const result = evaluateRequest(wafCtx, ruleChains);
        blocked = result.blocked;
        blockStatus = result.status;
        matches = result.matches;
      }
    }
  } catch (err) {
    console.error(`[waf-gateway] 规则评估失败: ${err instanceof Error ? err.message : String(err)}`);
  }

  const firstMatch = matches[0] ?? null;
  const isDetectionMode = app.mode === "detection";
  const matchedData = firstMatch ? `${firstMatch.variable} => ${firstMatch.matchedValue}` : null;

  // ---- 拦截（防护模式） ----
  if (blocked && !isDetectionMode) {
    await writeWafLog({
      appId: app.id,
      requestId,
      clientIp,
      method,
      uri: wafCtx.requestUri,
      userAgent,
      action: "blocked",
      matchedRuleId: firstMatch?.ruleId ?? null,
      matchedRuleName: firstMatch?.msg ?? null,
      category: firstMatch?.category ?? null,
      severity: firstMatch?.severity ?? null,
      matchedData,
      statusCode: blockStatus,
      latencyMs: Date.now() - startedAt,
    });
    sendHtml(res, blockStatus, blockPage(requestId, firstMatch?.msg ?? "未知规则", firstMatch?.ruleId ?? 0), {
      "x-waf-request-id": requestId,
    });
    return;
  }

  // ---- 转发下游上游应用 ----
  const upstreamBase = app.upstream_url
    .replace(/\{PORT\}/g, process.env.DEPLOY_RUN_PORT || "5000")
    .replace(/\/$/, "");
  const upstreamUrl = upstreamBase + wafCtx.requestUri;

  const forwardHeaders = new Headers();
  for (const [key, value] of Object.entries(headers)) {
    if (!HOP_BY_HOP.has(key)) forwardHeaders.set(key, value);
  }
  forwardHeaders.set("host", new URL(upstreamBase).host);
  forwardHeaders.set("x-forwarded-for", clientIp);
  forwardHeaders.set("x-forwarded-proto", url.protocol.replace(":", ""));
  forwardHeaders.set("x-waf-request-id", requestId);

  let upstreamResponse: Response;
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 30_000);
    upstreamResponse = await fetch(upstreamUrl, {
      method,
      headers: forwardHeaders,
      body: bodyText || undefined,
      redirect: "manual",
      signal: controller.signal,
    });
    clearTimeout(timeout);
  } catch (err) {
    await writeWafLog({
      appId: app.id,
      requestId,
      clientIp,
      method,
      uri: wafCtx.requestUri,
      userAgent,
      action: "passed",
      statusCode: 502,
      latencyMs: Date.now() - startedAt,
      matchedData: `upstream_error: ${err instanceof Error ? err.message : String(err)}`,
    });
    sendJson(res, 502, { error: "上游应用连接失败 (Bad Gateway)" });
    return;
  }

  // ---- 记录放行/检测日志 ----
  await writeWafLog({
    appId: app.id,
    requestId,
    clientIp,
    method,
    uri: wafCtx.requestUri,
    userAgent,
    action: matches.length > 0 ? "detected" : "passed",
    matchedRuleId: firstMatch?.ruleId ?? null,
    matchedRuleName: firstMatch?.msg ?? null,
    category: firstMatch?.category ?? null,
    severity: firstMatch?.severity ?? null,
    matchedData,
    statusCode: upstreamResponse.status,
    latencyMs: Date.now() - startedAt,
  });

  // ---- 透传响应（流式） ----
  const responseHeaders: Record<string, string> = {};
  upstreamResponse.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (!["connection", "transfer-encoding", "content-encoding", "content-length"].includes(lower)) {
      responseHeaders[key] = value;
    }
  });
  responseHeaders["x-waf-request-id"] = requestId;
  responseHeaders["x-waf-engine"] = "aegis";
  res.writeHead(upstreamResponse.status, responseHeaders);
  if (upstreamResponse.body) {
    Readable.fromWeb(upstreamResponse.body as import("stream/web").ReadableStream).pipe(res);
  } else {
    res.end();
  }
}

export interface GatewayTlsMaterial {
  cert: Buffer;
  key: Buffer;
  ca?: Buffer;
}

export interface GatewayStartOptions {
  /** TLS 材料（证书+私钥），提供时启动 HTTPS 监听 */
  tls?: GatewayTlsMaterial;
  /** HTTPS 监听端口（默认 GATEWAY_TLS_PORT=5443，容器中为 443） */
  tlsPort?: number;
  /** HTTP 请求是否 301 重定向到 HTTPS（默认 false，保持双栈并行服务） */
  redirectHttp?: boolean;
}

function requestListener(redirectHttp: boolean, tlsPort: number, tlsEnabled: boolean) {
  return (req: IncomingMessage, res: ServerResponse) => {
    // 可选：HTTP -> HTTPS 跳转（内部端点除外）
    const isTlsConn = "encrypted" in req.socket && req.socket.encrypted === true;
    if (
      redirectHttp &&
      tlsEnabled &&
      !isTlsConn &&
      !(req.url ?? "").startsWith("/__waf/")
    ) {
      const host = String(req.headers.host ?? "localhost").split(":")[0];
      const portSuffix = tlsPort === 443 ? "" : `:${tlsPort}`;
      res.writeHead(301, { location: `https://${host}${portSuffix}${req.url ?? "/"}` });
      res.end();
      return;
    }
    handleRequest(req, res).catch((err) => {
      console.error("[waf-gateway] 请求处理异常:", err);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "网关内部错误" });
      } else {
        res.end();
      }
    });
  };
}

/** 启动独立 WAF 网关服务（HTTP 必选；提供 TLS 材料时并行启动 HTTPS） */
export function startGatewayServer(
  port: number = GATEWAY_PORT,
  options: GatewayStartOptions = {},
): void {
  const tlsPort = options.tlsPort ?? GATEWAY_TLS_PORT;
  const redirectHttp = options.redirectHttp ?? false;
  const listener = requestListener(redirectHttp, tlsPort, Boolean(options.tls));

  const server = createServer(listener);
  server.on("error", (err) => {
    console.error("[waf-gateway] 服务错误:", err);
  });
  server.listen(port, () => {
    console.log(`[waf-gateway] Aegis WAF 网关已启动: http://0.0.0.0:${port}`);
  });

  if (options.tls) {
    const httpsOptions: HttpsServerOptions = {
      cert: options.tls.cert,
      key: options.tls.key,
      ca: options.tls.ca,
    };
    const httpsServer = createHttpsServer(httpsOptions, listener);
    httpsServer.on("error", (err) => {
      console.error("[waf-gateway] HTTPS 服务错误:", err);
    });
    httpsServer.listen(tlsPort, () => {
      console.log(`[waf-gateway] Aegis WAF 网关 HTTPS 已启动: https://0.0.0.0:${tlsPort}`);
    });
  }
}
