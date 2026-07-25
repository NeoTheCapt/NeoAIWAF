// 独立 WAF 反向代理网关（独立进程入口、独立端口、独立域名）
// 路由语义：
//   1. Host 域名匹配 protected_apps.domain —— 生产模式（业务域名 CNAME 到网关）
//   2. 首段路径匹配 protected_apps.slug   —— 沙箱预览模式（/<slug>/...）
// 全部流量前置 WAF 检测：拦截返回 403，放行流式代理到下游上游应用。

import { createServer, type IncomingMessage, type ServerResponse } from "http";
import { Readable } from "stream";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ensureSeed } from "@/lib/waf/seed";
import { loadCompiledRules, resolveRuleSetId } from "@/lib/waf/store";
import { buildArgs, evaluateRequest } from "@/lib/waf/engine";
import { writeWafLog } from "@/lib/waf/log";
import { blockPage } from "@/lib/waf/block-page";
import type { ProtectedApp, RuleMatch, WafRequestContext } from "@/lib/waf/types";

export const GATEWAY_PORT = Number(process.env.WAF_GATEWAY_PORT || 5100);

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

/** 按 Host 域名查找应用（生产模式） */
async function findAppByDomain(domain: string): Promise<ProtectedApp | null> {
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("protected_apps")
    .select("id, name, slug, domain, upstream_url, enabled, mode, rule_set_id")
    .eq("domain", domain)
    .maybeSingle();
  if (error) throw new Error(`应用查询失败: ${error.message}`);
  return (data as ProtectedApp | null) ?? null;
}

/** 按 slug 查找应用（沙箱预览模式） */
async function findAppBySlug(slug: string): Promise<ProtectedApp | null> {
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("protected_apps")
    .select("id, name, slug, domain, upstream_url, enabled, mode, rule_set_id")
    .eq("slug", slug)
    .maybeSingle();
  if (error) throw new Error(`应用查询失败: ${error.message}`);
  return (data as ProtectedApp | null) ?? null;
}

interface RouteMatch {
  app: ProtectedApp;
  /** 命中的路径前缀（slug 预览模式下为 /<slug>，域名模式下为空） */
  prefix: string;
}

async function resolveRoute(req: IncomingMessage, url: URL): Promise<RouteMatch | null> {
  // 1. Host 域名匹配（剥离端口）
  const host = String(req.headers.host ?? "").split(":")[0].toLowerCase();
  if (host) {
    const byDomain = await findAppByDomain(host);
    if (byDomain) return { app: byDomain, prefix: "" };
  }
  // 2. slug 路径回退（沙箱预览）
  const segment = url.pathname.split("/")[1] ?? "";
  if (segment) {
    const bySlug = await findAppBySlug(segment);
    if (bySlug) return { app: bySlug, prefix: `/${segment}` };
  }
  return null;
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

  // ---- 规则检测 ----
  let blocked = false;
  let blockStatus = 403;
  let matches: RuleMatch[] = [];
  try {
    const ruleSetId = await resolveRuleSetId(app.rule_set_id);
    if (ruleSetId) {
      const { ruleChains } = await loadCompiledRules(ruleSetId);
      const result = evaluateRequest(wafCtx, ruleChains);
      blocked = result.blocked;
      blockStatus = result.status;
      matches = result.matches;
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

/** 启动独立 WAF 网关服务 */
export function startGatewayServer(port: number = GATEWAY_PORT): void {
  const server = createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      console.error("[waf-gateway] 请求处理异常:", err);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "网关内部错误" });
      } else {
        res.end();
      }
    });
  });
  server.on("error", (err) => {
    console.error("[waf-gateway] 服务错误:", err);
  });
  server.listen(port, () => {
    console.log(`[waf-gateway] Aegis WAF 网关已启动: http://0.0.0.0:${port}`);
  });
}
