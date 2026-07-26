// 独立 WAF 反向代理网关（独立进程入口、独立端口、独立域名）
// 路由语义：
//   1. Host 域名匹配 protected_apps.domain —— 生产模式（业务域名 CNAME 到网关）
//   2. 首段路径匹配 protected_apps.slug   —— 沙箱预览模式（/<slug>/...）
// 全部流量前置 WAF 检测：拦截返回 403，放行流式代理到下游上游应用。

import { createServer, type IncomingMessage, type ServerResponse } from "http";
import { createServer as createHttpsServer, type ServerOptions as HttpsServerOptions } from "https";
import { connect as netConnect } from "net";
import { connect as tlsConnect, createSecureContext } from "tls";
import type { Duplex } from "stream";
import { Readable } from "stream";
import { ensureSeed } from "@/lib/waf/seed";
import {
  applyLogConfig,
  basicAuthChallenge,
  checkIpAcl,
  invalidateAppRoutesCache,
  isHeaderOpsEmpty,
  loadAppRoutes,
  matchAppRoute,
  normalizeHeaderOps,
  verifyBasicAuth,
} from "@/lib/waf/access";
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
import { lookupGeoIp, getGeoIpStatus } from "@/lib/waf/geoip";
import { blockPage, maintenancePage } from "@/lib/waf/block-page";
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

const MAX_BODY_BYTES = 1024 * 1024; // 1MB（inspect 兜底上限；应用级上限 max_body_kb 优先生效）

/**
 * 按应用配置解析真实客户端 IP：
 *  - remote：直连 socket 地址
 *  - x-forwarded-for / x-real-ip：对应标准头（XFF 取第一个）
 *  - custom：应用指定的自定义头（如 CF-Connecting-IP）
 * 取值缺失时回退到直连地址。
 */
/** 归一化 IPv4-mapped IPv6（::ffff:x.x.x.x → x.x.x.x）：Node 双栈监听时 remoteAddress 常为此形式 */
function normalizeMappedIp(ip: string): string {
  const m = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip.trim());
  return m ? m[1] : ip;
}

function resolveClientIp(
  app: ProtectedApp | undefined,
  headers: Record<string, string>,
  socketIp: string,
): string {
  const source = app?.real_ip_header ?? "remote";
  let value = "";
  if (source === "x-forwarded-for") {
    value = (headers["x-forwarded-for"] ?? "").split(",")[0]?.trim() ?? "";
  } else if (source === "x-real-ip") {
    value = (headers["x-real-ip"] ?? "").trim();
  } else if (source === "custom" && app?.real_ip_custom_header) {
    value = (headers[app.real_ip_custom_header.toLowerCase()] ?? "").split(",")[0]?.trim() ?? "";
  }
  return normalizeMappedIp(value || socketIp);
}

interface ResolvedUpstream {
  upstreamBase: string;
  /** 重写后的请求 URI（含 query） */
  requestUri: string;
}

/** 路径路由解析：命中 app_routes 规则则替换 upstream 并重写路径；未命中走应用默认 upstream */
async function resolveUpstreamForApp(
  app: ProtectedApp,
  pathname: string,
  queryString: string,
): Promise<ResolvedUpstream> {
  const routes = await loadAppRoutes(app.id);
  const match = matchAppRoute(routes, pathname);
  const upstreamBase = match?.upstreamBase ?? resolveUpstreamBase(app);
  const path = match?.rewrittenPath ?? pathname;
  return { upstreamBase, requestUri: queryString ? `${path}?${queryString}` : path };
}

/** 按应用配置改写发往上游的 Host 头：origin 透传 / upstream 用上游地址 / custom 自定义 */
function resolveUpstreamHost(app: ProtectedApp, clientHost: string, upstreamHost: string): string {
  if (app.host_mode === "custom" && app.custom_host) return app.custom_host;
  if (app.host_mode === "origin" && clientHost) return clientHost;
  return upstreamHost;
}

/** 应用检测体上限（字节），非法值回退 1MB */
function appBodyLimit(app: ProtectedApp | undefined): number {
  const kb = app?.max_body_kb;
  return kb && kb > 0 ? kb * 1024 : MAX_BODY_BYTES;
}

/** 应用上游超时（毫秒），非法值回退 30s */
function appTimeoutMs(app: ProtectedApp | undefined): number {
  const sec = app?.upstream_timeout_sec;
  return sec && sec > 0 ? sec * 1000 : 30_000;
}

function sendJson(res: ServerResponse, status: number, data: unknown): void {
  const payload = JSON.stringify(data);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(payload);
}

function sendHtml(res: ServerResponse, status: number, html: string, extraHeaders?: Record<string, string>): void {
  res.writeHead(status, { "content-type": "text/html; charset=utf-8", ...extraHeaders });
  res.end(html);
}

async function readBody(req: IncomingMessage, maxBytes: number = MAX_BODY_BYTES): Promise<string> {
  const method = req.method ?? "GET";
  if (["GET", "HEAD", "OPTIONS"].includes(method)) return "";
  const contentLength = parseInt(String(req.headers["content-length"] ?? "0"), 10);
  if (contentLength > maxBytes) return "";
  const chunks: Buffer[] = [];
  let received = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    received += buf.length;
    if (received > maxBytes) return "";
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
async function resolveRouteFromParts(hostHeader: string, pathname: string): Promise<RouteMatch | null> {
  const directory = await loadAppDirectory();
  // 1. Host 域名匹配（剥离端口）
  const host = hostHeader.split(":")[0].toLowerCase();
  if (host) {
    const byDomain = directory.byDomain.get(host);
    if (byDomain) return { app: byDomain, prefix: "" };
  }
  // 2. slug 路径回退（沙箱预览）
  const segment = pathname.split("/")[1] ?? "";
  if (segment) {
    const bySlug = directory.bySlug.get(segment);
    if (bySlug) return { app: bySlug, prefix: `/${segment}` };
  }
  return null;
}

async function resolveRoute(req: IncomingMessage, url: URL): Promise<RouteMatch | null> {
  return resolveRouteFromParts(String(req.headers.host ?? ""), url.pathname);
}

function isLoopback(addr: string | undefined): boolean {
  if (!addr) return false;
  return addr === "127.0.0.1" || addr === "::1" || addr === "::ffff:127.0.0.1";
}

/** 内部端点（/__waf/inspect、/__waf/reload）鉴权：配置 WAF_INTERNAL_TOKEN 时校验请求头，否则仅允许回环 */
function isInternalAuthorized(req: IncomingMessage): boolean {
  const token = process.env.WAF_INTERNAL_TOKEN;
  if (token) return req.headers["x-waf-internal-token"] === token;
  return isLoopback(req.socket.remoteAddress);
}

interface WafContextParts {
  method: string;
  restPath: string;
  queryString: string;
  headers: Record<string, string>;
  bodyText: string;
  clientIp: string;
}

/** 构造统一的 WAF 检测上下文（网关代理路径与 /__waf/inspect 检测端点共用） */
function buildWafContext(parts: WafContextParts): WafRequestContext {
  const cookies: Record<string, string> = {};
  for (const pair of (parts.headers["cookie"] ?? "").split(";")) {
    const idx = pair.indexOf("=");
    if (idx > 0) cookies[pair.slice(0, idx).trim()] = pair.slice(idx + 1).trim();
  }
  const contentType = parts.headers["content-type"] ?? "";
  return {
    method: parts.method,
    path: parts.restPath,
    queryString: parts.queryString,
    requestUri: parts.queryString ? `${parts.restPath}?${parts.queryString}` : parts.restPath,
    args: buildArgs(parts.queryString, contentType, parts.bodyText),
    headers: parts.headers,
    cookies,
    bodyText: parts.bodyText,
    remoteAddr: parts.clientIp,
    tx: {}, // TX 事务集合（ModSecurity 请求级变量，评估过程中由 setvar 填充）
  };
}

interface RuleEvaluation {
  blocked: boolean;
  blockStatus: number;
  matches: RuleMatch[];
}

/** 执行规则检测（引擎总开关 engine_mode=off 时旁路检测，放行仅记录） */
async function evaluateWithRules(app: ProtectedApp, wafCtx: WafRequestContext): Promise<RuleEvaluation> {
  try {
    const settings = await loadWafSettings();
    if (settings.engineMode !== "on") {
      return { blocked: false, blockStatus: 403, matches: [] };
    }
    const ruleSetId = await resolveRuleSetId(app.rule_set_id);
    if (!ruleSetId) return { blocked: false, blockStatus: 403, matches: [] };
    const { ruleChains, defaultAction } = await loadCompiledRules(ruleSetId);
    const result = evaluateRequest(wafCtx, ruleChains, defaultAction);
    return { blocked: result.blocked, blockStatus: result.status, matches: result.matches };
  } catch (err) {
    console.error(`[waf-gateway] 规则评估失败: ${err instanceof Error ? err.message : String(err)}`);
    return { blocked: false, blockStatus: 403, matches: [] };
  }
}

/** 解析应用上游基地址（支持 {PORT} 占位符） */
function resolveUpstreamBase(app: ProtectedApp): string {
  return app.upstream_url
    .replace(/\{PORT\}/g, process.env.DEPLOY_RUN_PORT || "5000")
    .replace(/\/$/, "");
}

/** 访问控制判定结果（null = 放行） */
interface AccessDeny {
  status: number;
  body: string;
  ruleName: string;
  matchedData: string | null;
  headers?: Record<string, string>;
}

/**
 * 应用级访问控制判定（一体化与 inspect 共用），顺序同 nginx 语义：
 * 1. 维护模式 → 503 维护页
 * 2. IP ACL（deny 优先，allow 非空白名单语义）→ 403
 * 3. Basic Auth 凭据校验 → 401 + WWW-Authenticate
 */
async function evaluateAccessDeny(
  app: ProtectedApp,
  clientIp: string,
  headers: Record<string, string>,
  requestId: string,
): Promise<AccessDeny | null> {
  const settings = await loadWafSettings();
  const customBlock = settings.blockPageHtml || undefined;
  const customMaint = settings.maintenancePageHtml || undefined;

  if (app.maintenance?.enabled) {
    return {
      status: 503,
      body: maintenancePage(app.name, customMaint),
      ruleName: "维护模式",
      matchedData: app.maintenance.message?.trim() || "系统维护中，请稍后重试",
    };
  }
  if (checkIpAcl(app.ip_acl, clientIp) === "deny") {
    return {
      status: 403,
      body: blockPage(requestId, "您的来源 IP 不在允许访问的范围内", null, customBlock),
      ruleName: "IP 访问控制",
      matchedData: clientIp,
    };
  }
  if (!(await verifyBasicAuth(app.basic_auth, headers["authorization"]))) {
    return {
      status: 401,
      body: blockPage(requestId, "此应用受 Basic Auth 保护，请提供有效凭据", null, customBlock),
      ruleName: "Basic Auth 认证",
      matchedData: null,
      headers: { "www-authenticate": basicAuthChallenge(app.basic_auth) },
    };
  }
  return null;
}

/**
 * 解析最终代理目标：先按 app_routes 最长前缀匹配，命中则使用路由上游并按
 * rewrite_prefix 重写路径；未命中回退应用默认 upstream_url 与原路径。
 */
async function resolveProxyTarget(
  app: ProtectedApp,
  pathname: string,
  queryString: string,
): Promise<{ upstreamBase: string; upstreamUrl: string }> {
  const routes = await loadAppRoutes(app.id);
  const routeMatch = matchAppRoute(routes, pathname);
  const upstreamBase = routeMatch?.upstreamBase ?? resolveUpstreamBase(app);
  const path = routeMatch?.rewrittenPath ?? pathname;
  return { upstreamBase, upstreamUrl: `${upstreamBase}${path}${queryString ? `?${queryString}` : ""}` };
}

/** 按应用 log_config 生成日志 headers/body 字段（过滤 + 敏感头遮罩 + 截断） */
function logFieldsFor(
  app: ProtectedApp,
  headers: Record<string, string>,
  bodyText: string,
  clientIp: string,
): { headers: Record<string, string> | null; requestBody: string | null; geoip: ReturnType<typeof lookupGeoIp> } {
  const fields = applyLogConfig(app.log_config, headers, bodyText);
  const status = getGeoIpStatus();
  const geoip = status.loaded ? lookupGeoIp(clientIp) : null;
  return { headers: fields.headers, requestBody: fields.body, geoip };
}

async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
  await ensureSeed();
  const startedAt = Date.now();
  const requestId = crypto.randomUUID();
  const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);

  if (url.pathname === "/__waf/health") {
    sendJson(res, 200, { status: "ok", engine: "neoaiwaf", time: new Date().toISOString() });
    return;
  }

  // 外置检测端点：供 OpenResty/nginx 接入层调用（高性能部署模式）
  if (url.pathname === "/__waf/inspect") {
    await handleInspect(req, res);
    return;
  }

  // 内部热生效端点：管理端变更应用/规则/设置后调用，立即失效进程内全部缓存
  if (url.pathname === "/__waf/reload") {
    if (!isInternalAuthorized(req)) {
      sendJson(res, 403, { error: "仅允许内部调用" });
      return;
    }
    invalidateRuleCache();
    invalidateAppCache();
    invalidateSettingsCache();
    invalidateAppRoutesCache();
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
  const clientIp = resolveClientIp(app, headers, req.socket.remoteAddress || "127.0.0.1");
  const userAgent = headers["user-agent"] ?? "";

  // ---- 访问控制阶段（维护模式 / IP ACL / Basic Auth，不读请求体） ----
  // 与 inspect 端点共用同一判定逻辑（下方 evaluateAccessDeny）
  const aclDeny = await evaluateAccessDeny(app, clientIp, headers, requestId);
  if (aclDeny) {
    const logFields = applyLogConfig(app.log_config, headers, "");
    await writeWafLog({
      appId: app.id,
      requestId,
      clientIp,
      method,
      uri: restPath + (queryString ? `?${queryString}` : ""),
      userAgent,
      action: "blocked",
      matchedRuleName: aclDeny.ruleName,
      matchedData: aclDeny.matchedData,
      statusCode: aclDeny.status,
      latencyMs: Date.now() - startedAt,
      headers: logFields.headers,
      requestBody: logFields.body,
      geoip: getGeoIpStatus().loaded ? lookupGeoIp(clientIp) : null,
    });
    sendHtml(res, aclDeny.status, aclDeny.body, {
      "x-waf-request-id": requestId,
      ...(aclDeny.headers ?? {}),
    });
    return;
  }

  const bodyText = await readBody(req, appBodyLimit(app));

  const wafCtx = buildWafContext({ method, restPath, queryString, headers, bodyText, clientIp });

  // ---- 规则检测 ----
  const { blocked, blockStatus, matches } = await evaluateWithRules(app, wafCtx);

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
      ...logFieldsFor(app, headers, bodyText, clientIp),
    });
    const wafSettings = await loadWafSettings();
    sendHtml(res, blockStatus, blockPage(requestId, firstMatch?.msg ?? "未知规则", firstMatch?.ruleId ?? 0, wafSettings.blockPageHtml || undefined), {
      "x-waf-request-id": requestId,
    });
    return;
  }

  // ---- 转发下游上游应用（先匹配应用内路径路由规则） ----
  const { upstreamBase, upstreamUrl } = await resolveProxyTarget(app, restPath, queryString);

  const forwardHeaders = new Headers();
  const reqRemove = new Set((app.header_ops?.request_remove ?? []).map((h) => h.toLowerCase()));
  for (const [key, value] of Object.entries(headers)) {
    if (!HOP_BY_HOP.has(key) && !reqRemove.has(key)) forwardHeaders.set(key, value);
  }
  forwardHeaders.set("host", resolveUpstreamHost(app, req.headers.host ?? "", new URL(upstreamBase).host));
  forwardHeaders.set("x-forwarded-for", clientIp);
  forwardHeaders.set("x-real-ip", clientIp);
  forwardHeaders.set("x-forwarded-proto", url.protocol.replace(":", ""));
  forwardHeaders.set("x-waf-request-id", requestId);
  for (const [key, value] of Object.entries(app.header_ops?.request_set ?? {})) {
    forwardHeaders.set(key, value);
  }

  let upstreamResponse: Response;
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), appTimeoutMs(app));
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
      ...logFieldsFor(app, headers, bodyText, clientIp),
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
    ...logFieldsFor(app, headers, bodyText, clientIp),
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
  responseHeaders["x-waf-engine"] = "neoaiwaf";
  for (const key of app.header_ops?.response_remove ?? []) delete responseHeaders[key.toLowerCase()];
  for (const [key, value] of Object.entries(app.header_ops?.response_set ?? {})) responseHeaders[key] = value;
  res.writeHead(upstreamResponse.status, responseHeaders);
  if (upstreamResponse.body) {
    Readable.fromWeb(upstreamResponse.body as import("stream/web").ReadableStream).pipe(res);
  } else {
    res.end();
  }
}

// ---------- /__waf/inspect：外置检测端点（供 nginx/OpenResty 等高性能接入层调用） ----------

interface InspectPayload {
  request_id?: string;
  method?: string;
  uri?: string;
  host?: string;
  headers?: Record<string, string>;
  body?: string;
  client_ip?: string;
}

/**
 * 外置 WAF 检测端点：接入层（OpenResty）回环提交请求要素，返回放行/拦截决策与上游地址。
 * 响应恒为 HTTP 200，业务决策在 JSON body 的 decision 字段表达：
 *  - allow / detect：放行（detect 为检测模式命中），附 upstream_url（含剥前缀后路径与 query）
 *  - block：拦截，附 block.html 拦截页与状态码
 *  - no_route / unavailable：未匹配应用或应用停用
 */
async function handleInspect(req: IncomingMessage, res: ServerResponse): Promise<void> {
  if ((req.method ?? "").toUpperCase() !== "POST") {
    sendJson(res, 405, { error: "仅支持 POST" });
    return;
  }
  if (!isInternalAuthorized(req)) {
    sendJson(res, 403, { error: "仅允许内部调用" });
    return;
  }

  let payload: InspectPayload;
  try {
    const raw = await readBody(req, 2 * MAX_BODY_BYTES);
    payload = JSON.parse(raw || "{}") as InspectPayload;
  } catch {
    sendJson(res, 400, { error: "请求体不是合法 JSON" });
    return;
  }
  if (!payload.uri || typeof payload.uri !== "string") {
    sendJson(res, 400, { error: "缺少 uri 字段" });
    return;
  }

  const startedAt = Date.now();
  const requestId = payload.request_id || crypto.randomUUID();
  const method = String(payload.method ?? "GET").toUpperCase();
  const hostHeader = String(payload.host ?? "");
  const url = new URL(payload.uri, "http://inspect.internal");
  const queryString = url.search.startsWith("?") ? url.search.slice(1) : "";

  const headers: Record<string, string> = {};
  for (const [key, value] of Object.entries(payload.headers ?? {})) {
    if (typeof value === "string") headers[key.toLowerCase()] = value;
  }
  const payloadClientIp = String(payload.client_ip ?? "");
  const userAgent = headers["user-agent"] ?? "";
  const route = await resolveRouteFromParts(hostHeader, url.pathname);
  if (!route) {
    sendJson(res, 200, { decision: "no_route", request_id: requestId, status: 404 });
    return;
  }
  const { app } = route;
  // 真实客户端 IP：与一体化模式同一语义，按应用 real_ip_header 配置从透传头
  // （X-Forwarded-For / X-Real-IP / 自定义头）还原——生产环境接入层（OpenResty）
  // 通常位于 LB/CDN 之后，Lua 上报的 remote_addr 是前置代理的内网 IP，
  // 直接使用会导致日志与检测的来源 IP 全部失真。
  const clientIp = resolveClientIp(app, headers, payloadClientIp || "127.0.0.1");
  if (!app.enabled) {
    sendJson(res, 200, { decision: "unavailable", request_id: requestId, status: 503, app: { name: app.name } });
    return;
  }

  // ---- 访问控制阶段（维护模式 / IP ACL / Basic Auth，先于 WAF 引擎与 body 处理） ----
  const aclDenied = await evaluateAccessDeny(app, clientIp, headers, requestId);
  if (aclDenied) {
    await writeWafLog({
      appId: app.id,
      requestId,
      clientIp,
      method,
      uri: url.pathname + (queryString ? `?${queryString}` : ""),
      userAgent,
      action: "blocked",
      matchedRuleId: null,
      matchedRuleName: aclDenied.ruleName,
      matchedData: null,
      category: "acl",
      severity: null,
      statusCode: aclDenied.status,
      latencyMs: Date.now() - startedAt,
      ...logFieldsFor(app, headers, "", clientIp),
    });
    sendJson(res, 200, {
      decision: "block",
      request_id: requestId,
      block: {
        status: aclDenied.status,
        rule_id: 0,
        msg: aclDenied.ruleName,
        html: aclDenied.body,
        extra_headers: aclDenied.headers,
      },
    });
    return;
  }

  const bodyText = typeof payload.body === "string" ? payload.body.slice(0, appBodyLimit(app)) : "";

  const restPath = route.prefix ? url.pathname.slice(route.prefix.length) || "/" : url.pathname;
  const wafCtx = buildWafContext({ method, restPath, queryString, headers, bodyText, clientIp });
  const { blocked, blockStatus, matches } = await evaluateWithRules(app, wafCtx);

  const firstMatch = matches[0] ?? null;
  const isDetectionMode = app.mode === "detection";
  const matchedData = firstMatch ? `${firstMatch.variable} => ${firstMatch.matchedValue}` : null;
  const latencyMs = Date.now() - startedAt;
  const logBase = {
    appId: app.id,
    requestId,
    clientIp,
    method,
    uri: wafCtx.requestUri,
    userAgent,
    matchedRuleId: firstMatch?.ruleId ?? null,
    matchedRuleName: firstMatch?.msg ?? null,
    category: firstMatch?.category ?? null,
    severity: firstMatch?.severity ?? null,
    matchedData,
    latencyMs,
    ...logFieldsFor(app, headers, bodyText, clientIp),
  };

  // ---- 拦截（防护模式命中） ----
  if (blocked && !isDetectionMode) {
    await writeWafLog({ ...logBase, action: "blocked", statusCode: blockStatus });
    const wafSettings = await loadWafSettings();
    sendJson(res, 200, {
      decision: "block",
      request_id: requestId,
      block: {
        status: blockStatus,
        rule_id: firstMatch?.ruleId ?? 0,
        msg: firstMatch?.msg ?? "未知规则",
        html: blockPage(requestId, firstMatch?.msg ?? "未知规则", firstMatch?.ruleId ?? 0, wafSettings.blockPageHtml || undefined),
      },
    });
    return;
  }

  // ---- 放行 / 检测放行：路径路由匹配后返回上游地址（接入层直接代理，不再经 Node 转发） ----
  await writeWafLog({
    ...logBase,
    action: matches.length > 0 ? "detected" : "passed",
    statusCode: null, // 上游响应码由接入层 nginx access log 记录
  });
  const routes = await loadAppRoutes(app.id);
  const routeMatch = matchAppRoute(routes, restPath);
  const upstreamBase = routeMatch?.upstreamBase ?? resolveUpstreamBase(app);
  const requestUri = (routeMatch?.rewrittenPath ?? restPath) + (queryString ? `?${queryString}` : "");
  sendJson(res, 200, {
    decision: matches.length > 0 ? "detect" : "allow",
    request_id: requestId,
    upstream_url: resolveInspectUpstream(upstreamBase, requestUri),
    upstream_host: resolveUpstreamHost(app, hostHeader, new URL(upstreamBase).host),
    request_headers_set: app.header_ops?.request_set ?? {},
    request_headers_remove: app.header_ops?.request_remove ?? [],
    response_headers_set: app.header_ops?.response_set ?? {},
    response_headers_remove: app.header_ops?.response_remove ?? [],
    app: { id: app.id, slug: app.slug, mode: app.mode },
  });
}

/** inspect 模式上游地址：回环地址按 WAF_UPSTREAM_LOOPBACK_ALIAS 重写（compose 中为 app 容器服务名） */
function resolveInspectUpstream(upstreamBase: string, requestUri: string): string {
  const alias = process.env.WAF_UPSTREAM_LOOPBACK_ALIAS;
  if (alias) {
    try {
      const u = new URL(upstreamBase);
      if (["127.0.0.1", "localhost", "::1", "[::1]"].includes(u.hostname)) {
        return `${u.protocol}//${alias}${u.port ? `:${u.port}` : ""}${requestUri}`;
      }
    } catch {
      // 非标准 URL 时原样返回
    }
  }
  return upstreamBase + requestUri;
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

/**
 * WebSocket 隧道：仅当目标应用开启 ws_enabled 时转发 Upgrade 流量，
 * 按应用 Host 改写策略重写 Host 头，剥离 slug 前缀后双向透传。
 */
async function handleUpgrade(
  req: IncomingMessage,
  socket: Duplex,
  head: Buffer,
): Promise<void> {
  try {
    const hostHeader = req.headers.host ?? "";
    const url = new URL(req.url ?? "/", "http://internal");
    const route = await resolveRouteFromParts(hostHeader, url.pathname);
    if (!route || !route.app.enabled || !route.app.ws_enabled) {
      socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const app = route.app;
    const upstream = new URL(app.upstream_url);
    const isTls = upstream.protocol === "https:";
    const port = Number(upstream.port) || (isTls ? 443 : 80);
    let path = req.url ?? "/";
    if (route.prefix && path.startsWith(route.prefix)) {
      path = path.slice(route.prefix.length) || "/";
    }
    const upstreamSocket = isTls
      ? tlsConnect({ host: upstream.hostname, port, servername: upstream.hostname, timeout: 10_000 })
      : netConnect({ host: upstream.hostname, port, timeout: 10_000 });
    upstreamSocket.on("timeout", () => {
      upstreamSocket.destroy();
      socket.destroy();
    });
    upstreamSocket.on("connect", () => {
      const lines = [`${req.method ?? "GET"} ${path} HTTP/${req.httpVersion}`];
      for (const [key, value] of Object.entries(req.headers)) {
        if (key.toLowerCase() === "host") continue;
        if (Array.isArray(value)) {
          for (const item of value) lines.push(`${key}: ${item}`);
        } else if (value) {
          lines.push(`${key}: ${value}`);
        }
      }
      lines.push(`Host: ${resolveUpstreamHost(app, hostHeader, upstream.host)}`);
      lines.push("", "");
      upstreamSocket.write(lines.join("\r\n"));
      if (head?.length) upstreamSocket.write(head);
      socket.pipe(upstreamSocket).pipe(socket);
    });
    const destroyBoth = () => {
      socket.destroy();
      upstreamSocket.destroy();
    };
    socket.on("error", destroyBoth);
    upstreamSocket.on("error", destroyBoth);
  } catch {
    socket.destroy();
  }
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
  server.on("upgrade", (req, socket, head) => {
    handleUpgrade(req, socket, head).catch(() => socket.destroy());
  });
  server.listen(port, () => {
    console.log(`[waf-gateway] NeoAIWAF 网关已启动: http://0.0.0.0:${port}`);
  });

  if (options.tls) {
    const httpsOptions: HttpsServerOptions = {
      cert: options.tls.cert,
      key: options.tls.key,
      ca: options.tls.ca,
      // 应用级证书：按 SNI 域名优先选用应用配置的证书，未命中回退全局证书
      SNICallback: (servername, cb) => {
        loadAppDirectory()
          .then((dir) => {
            const app = dir.byDomain.get(servername.toLowerCase());
            if (app?.tls_enabled && app.tls_cert && app.tls_key) {
              cb(null, createSecureContext({ cert: app.tls_cert, key: app.tls_key }));
              return;
            }
            cb(null);
          })
          .catch(() => cb(null));
      },
    };
    const httpsServer = createHttpsServer(httpsOptions, listener);
    httpsServer.on("error", (err) => {
      console.error("[waf-gateway] HTTPS 服务错误:", err);
    });
    httpsServer.on("upgrade", (req, socket, head) => {
      handleUpgrade(req, socket, head).catch(() => socket.destroy());
    });
    httpsServer.listen(tlsPort, () => {
      console.log(`[waf-gateway] NeoAIWAF 网关 HTTPS 已启动: https://0.0.0.0:${tlsPort}`);
    });
  }
}
