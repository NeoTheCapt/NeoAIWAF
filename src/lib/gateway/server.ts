// 独立 WAF 反向代理网关（独立进程入口、独立端口、独立域名）
// 路由语义：
//   1. Host 域名匹配 protected_apps.domain —— 生产模式（业务域名 CNAME 到网关）
//   2. 首段路径匹配 protected_apps.slug   —— 沙箱预览模式（/<slug>/...）
// 全部流量前置 WAF 检测：拦截返回 403，放行流式代理到下游上游应用。

import { createServer, STATUS_CODES, validateHeaderName, validateHeaderValue, type IncomingMessage, type ServerResponse } from "http";
import { createServer as createHttpsServer, type ServerOptions as HttpsServerOptions } from "https";
import { connect as netConnect, isIP } from "net";
import { connect as tlsConnect, createSecureContext } from "tls";
import type { Duplex } from "stream";
import { copyHeaders, forwardHttp, inspectBody } from "./http";
import { normalizeMappedIp } from "@/lib/waf/ip-range";
import { maskMatchedData } from "@/lib/waf/log-privacy";
import { ensureSeed } from "@/lib/waf/seed";
import {
  applyLogConfig,
  basicAuthChallenge,
  checkIpAcl,
  invalidateAppRoutesCache,
  loadAppRoutes,
  matchAppRoute,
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
import { effectiveRuleMode, ruleAction } from "@/lib/waf/mode";
import { buildArgs, evaluateRequest } from "@/lib/waf/engine";
import { writeWafLog } from "@/lib/waf/log";
import { blockPage, maintenancePage } from "@/lib/waf/block-page";
import type { LogAction, ProtectedApp, RuleMatch, WafRequestContext } from "@/lib/waf/types";

export const GATEWAY_PORT = Number(process.env.WAF_GATEWAY_PORT || 5100);
export const GATEWAY_TLS_PORT = Number(process.env.WAF_GATEWAY_TLS_PORT || 5443);

const MAX_BODY_BYTES = 1024 * 1024; // 1MB（inspect 兜底上限；应用级上限 max_body_kb 优先生效）

/**
 * 按应用配置解析真实客户端 IP：
 *  - remote：直连 socket 地址
 *  - x-forwarded-for / x-real-ip：对应标准头（XFF 取第一个）
 *  - custom：应用指定的自定义头（如 CF-Connecting-IP）
 * 取值缺失时回退到直连地址。
 */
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

interface RouteMatch {
  app: ProtectedApp;
  /** 命中的路径前缀（slug 预览模式下为 /<slug>，域名模式下为空） */
  prefix: string;
}

/** 经缓存应用目录解析路由（管理端变更后通过 /__waf/reload 即时刷新，兜底 15s TTL） */
async function resolveRouteFromParts(hostHeader: string, pathname: string): Promise<RouteMatch | null> {
  const directory = await loadAppDirectory();
  // 1. Host 域名匹配（剥离端口）
  const authority = hostHeader.trim().toLowerCase();
  const host = authority.replace(/:\d+$/, "");
  if (host) {
    const byDomain = directory.byDomain.get(authority) ?? directory.byDomain.get(host);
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
  const cookies: Record<string, string> = Object.create(null);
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
  action: LogAction;
  blockStatus: number;
  matches: RuleMatch[];
}

/** 执行规则检测（引擎总开关 engine_mode=off 时旁路检测，放行仅记录） */
async function evaluateWithRules(app: ProtectedApp, wafCtx: WafRequestContext): Promise<RuleEvaluation> {
  try {
    const settings = await loadWafSettings();
    const mode = effectiveRuleMode(settings.engineMode, app.mode);
    if (mode === "off") {
      return { action: "passed", blockStatus: 403, matches: [] };
    }
    const ruleSetId = await resolveRuleSetId(app.rule_set_id);
    if (!ruleSetId) return { action: "passed", blockStatus: 403, matches: [] };
    const { plan, defaultAction } = await loadCompiledRules(ruleSetId);
    const result = evaluateRequest(wafCtx, plan, defaultAction, settings);
    return { action: ruleAction(mode, result), blockStatus: result.status, matches: result.matches };
  } catch (err) {
    console.error(`[waf-gateway] 规则评估失败: ${err instanceof Error ? err.message : String(err)}`);
    return { action: "passed", blockStatus: 403, matches: [] };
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
  if (headers.upgrade && (headers.upgrade.toLowerCase() !== "websocket" || !app.ws_enabled)) {
    return {
      status: 403,
      body: blockPage(requestId, "应用未启用此协议升级", null, customBlock),
      ruleName: "协议升级限制",
      matchedData: null,
    };
  }
  return null;
}

/** 按应用 log_config 生成日志 headers/body 字段（过滤 + 敏感头遮罩 + 截断） */
function logFieldsFor(
  app: ProtectedApp,
  headers: Record<string, string>,
  bodyText: string,
) {
  const fields = applyLogConfig(app.log_config, headers, bodyText);
  return { headers: fields.headers, requestBody: fields.body };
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
    req.resume();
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
      ...logFieldsFor(app, headers, ""),
    });
    sendHtml(res, aclDeny.status, aclDeny.body, {
      "x-waf-request-id": requestId,
      ...(aclDeny.headers ?? {}),
    });
    return;
  }

  const body = await inspectBody(req, appBodyLimit(app));
  const bodyText = body.text;

  const wafCtx = buildWafContext({ method, restPath, queryString, headers, bodyText, clientIp });

  // ---- 规则检测 ----
  const { action, blockStatus, matches } = await evaluateWithRules(app, wafCtx);

  const firstMatch = matches[0] ?? null;
  const matchedData = firstMatch
    ? maskMatchedData(`${firstMatch.variable} => ${firstMatch.matchedValue}`, app.log_config)
    : null;

  // ---- 拦截（防护模式） ----
  if (action === "blocked") {
    if (!body.complete) req.resume();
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
      ...logFieldsFor(app, headers, bodyText),
    });
    const wafSettings = await loadWafSettings();
    sendHtml(res, blockStatus, blockPage(requestId, firstMatch?.msg ?? "未知规则", firstMatch?.ruleId ?? 0, wafSettings.blockPageHtml || undefined), {
      "x-waf-request-id": requestId,
    });
    return;
  }

  // ---- 转发下游上游应用（先匹配应用内路径路由规则） ----
  const { upstreamBase, requestUri } = await resolveUpstreamForApp(app, restPath, queryString);
  const target = new URL(upstreamBase + requestUri);
  const forwardHeaders = copyHeaders(req, app.header_ops?.request_remove);
  forwardHeaders.host = resolveUpstreamHost(app, req.headers.host ?? "", target.host);
  forwardHeaders["x-forwarded-for"] = clientIp;
  forwardHeaders["x-real-ip"] = clientIp;
  forwardHeaders["x-forwarded-proto"] = "encrypted" in req.socket && req.socket.encrypted ? "https" : "http";
  forwardHeaders["x-waf-request-id"] = requestId;
  for (const [key, value] of Object.entries(app.header_ops?.request_set ?? {})) {
    forwardHeaders[key.toLowerCase()] = value;
  }

  const forwardLog = {
    appId: app.id,
    requestId,
    clientIp,
    method,
    uri: wafCtx.requestUri,
    userAgent,
    action,
    matchedRuleId: firstMatch?.ruleId ?? null,
    matchedRuleName: firstMatch?.msg ?? null,
    category: firstMatch?.category ?? null,
    severity: firstMatch?.severity ?? null,
    matchedData,
    ...logFieldsFor(app, headers, bodyText),
  };

  try {
    await forwardHttp(req, res, {
      url: target, headers: forwardHeaders, requestId, body, ops: app.header_ops, timeout: appTimeoutMs(app),
    });
    await writeWafLog({ ...forwardLog, statusCode: res.statusCode, latencyMs: Date.now() - startedAt });
  } catch (err) {
    if (!res.headersSent && !res.destroyed) sendJson(res, 502, { error: "上游应用连接失败 (Bad Gateway)" });
    else if (!res.writableEnded) res.destroy();
    await writeWafLog({
      ...forwardLog,
      statusCode: res.headersSent ? res.statusCode : 502,
      latencyMs: Date.now() - startedAt,
      matchedData: matchedData ?? `upstream_error: ${err instanceof Error ? err.message : "连接中断"}`,
    });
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
    const raw = await inspectBody(req, 2 * MAX_BODY_BYTES);
    if (!raw.complete) {
      req.resume();
      sendJson(res, 413, { error: "检测请求过大" });
      return;
    }
    payload = JSON.parse(raw.text || "{}") as InspectPayload;
  } catch {
    sendJson(res, 400, { error: "请求体不是合法 JSON" });
    return;
  }
  if (!payload || typeof payload.uri !== "string" || !payload.uri.startsWith("/") || !URL.canParse(payload.uri, "http://inspect.internal")) {
    sendJson(res, 400, { error: "缺少 uri 字段" });
    return;
  }
  sendJson(res, 200, await inspectRequest(payload, true));
}

/** 外置检测与 Node WebSocket 握手走同一条决策链。容器别名仅供外置网关使用。 */
async function inspectRequest(payload: InspectPayload, external: boolean) {
  const startedAt = Date.now();
  const requestId = payload.request_id || crypto.randomUUID();
  const method = String(payload.method ?? "GET").toUpperCase();
  const hostHeader = String(payload.host ?? "");
  const url = new URL(payload.uri ?? "/", "http://inspect.internal");
  const queryString = url.search.startsWith("?") ? url.search.slice(1) : "";

  const headers: Record<string, string> = {};
  for (const [key, value] of Object.entries(payload.headers ?? {})) {
    if (typeof value === "string") headers[key.toLowerCase()] = value;
  }
  const payloadClientIp = String(payload.client_ip ?? "");
  const userAgent = headers["user-agent"] ?? "";
  const route = await resolveRouteFromParts(hostHeader, url.pathname);
  if (!route) {
    return { decision: "no_route" as const, request_id: requestId, status: 404 };
  }
  const { app } = route;
  // 真实客户端 IP：与一体化模式同一语义，按应用 real_ip_header 配置从透传头
  // （X-Forwarded-For / X-Real-IP / 自定义头）还原——生产环境接入层（OpenResty）
  // 通常位于 LB/CDN 之后，Lua 上报的 remote_addr 是前置代理的内网 IP，
  // 直接使用会导致日志与检测的来源 IP 全部失真。
  const clientIp = resolveClientIp(app, headers, payloadClientIp || "127.0.0.1");
  if (!app.enabled) {
    return { decision: "unavailable" as const, request_id: requestId, status: 503, app: { name: app.name } };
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
      ...logFieldsFor(app, headers, ""),
    });
    return {
      decision: "block" as const,
      request_id: requestId,
      block: {
        status: aclDenied.status,
        rule_id: 0,
        msg: aclDenied.ruleName,
        html: aclDenied.body,
        extra_headers: aclDenied.headers,
      },
    };
  }

  const bodyText = typeof payload.body === "string" && Buffer.byteLength(payload.body) <= appBodyLimit(app)
    ? payload.body : "";

  const restPath = route.prefix ? url.pathname.slice(route.prefix.length) || "/" : url.pathname;
  const wafCtx = buildWafContext({ method, restPath, queryString, headers, bodyText, clientIp });
  const { action, blockStatus, matches } = await evaluateWithRules(app, wafCtx);

  const firstMatch = matches[0] ?? null;
  const matchedData = firstMatch
    ? maskMatchedData(`${firstMatch.variable} => ${firstMatch.matchedValue}`, app.log_config)
    : null;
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
    ...logFieldsFor(app, headers, bodyText),
  };

  // ---- 拦截（防护模式命中） ----
  if (action === "blocked") {
    await writeWafLog({ ...logBase, action: "blocked", statusCode: blockStatus });
    const wafSettings = await loadWafSettings();
    return {
      decision: "block" as const,
      request_id: requestId,
      block: {
        status: blockStatus,
        rule_id: firstMatch?.ruleId ?? 0,
        msg: firstMatch?.msg ?? "未知规则",
        html: blockPage(requestId, firstMatch?.msg ?? "未知规则", firstMatch?.ruleId ?? 0, wafSettings.blockPageHtml || undefined),
      },
    };
  }

  // ---- 放行 / 检测放行：路径路由匹配后返回上游地址（接入层直接代理，不再经 Node 转发） ----
  await writeWafLog({
    ...logBase,
    action,
    statusCode: null, // 上游响应码由接入层 nginx access log 记录
  });
  const { upstreamBase, requestUri } = await resolveUpstreamForApp(app, restPath, queryString);
  return {
    decision: action === "detected" ? "detect" as const : "allow" as const,
    request_id: requestId,
    upstream_url: external ? resolveInspectUpstream(upstreamBase, requestUri) : upstreamBase + requestUri,
    upstream_host: resolveUpstreamHost(app, hostHeader, new URL(upstreamBase).host),
    ...(!external ? { timeout: appTimeoutMs(app), clientIp } : {}),
    request_headers_set: app.header_ops?.request_set ?? {},
    request_headers_remove: app.header_ops?.request_remove ?? [],
    response_headers_set: app.header_ops?.response_set ?? {},
    response_headers_remove: app.header_ops?.response_remove ?? [],
    app: { id: app.id, slug: app.slug, mode: app.mode },
  };
}

/** inspect 模式上游地址：回环地址按 WAF_UPSTREAM_LOOPBACK_ALIAS 重写（compose 中为 app 容器服务名） */
function resolveInspectUpstream(upstreamBase: string, requestUri: string): string {
  const alias = process.env.WAF_UPSTREAM_LOOPBACK_ALIAS;
  if (alias) {
    try {
      const u = new URL(upstreamBase);
      if (["127.0.0.1", "localhost", "::1", "[::1]"].includes(u.hostname)) {
        return `${u.protocol}//${alias}${u.port ? `:${u.port}` : ""}${u.pathname.replace(/\/+$/, "")}${requestUri}`;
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
  socket.once("error", () => socket.destroy());
  const reject = (status: number, requestId: string, challenge?: string) => {
    const fields = [
      `HTTP/1.1 ${status} ${STATUS_CODES[status] ?? "Error"}`, "Connection: close", "Content-Length: 0",
      `X-WAF-Request-Id: ${requestId}`,
    ];
    if (challenge) fields.push(`WWW-Authenticate: ${challenge}`);
    socket.end([...fields, "", ""].join("\r\n"));
  };
  const requestId = crypto.randomUUID();
  try {
    if (req.method !== "GET" || req.headers.upgrade?.toLowerCase() !== "websocket") {
      reject(403, requestId);
      return;
    }
    const headers: Record<string, string> = Object.create(null);
    for (const [name, value] of Object.entries(req.headers)) {
      if (typeof value === "string") headers[name] = value;
    }
    const decision = await inspectRequest({
      uri: req.url, request_id: requestId, method: req.method, host: req.headers.host,
      headers, client_ip: req.socket.remoteAddress,
    }, false);
    if (socket.destroyed) return;
    if (decision.decision === "block") {
      const challenge = "extra_headers" in decision.block ? decision.block.extra_headers?.["www-authenticate"] : undefined;
      reject(decision.block.status, requestId, challenge);
      return;
    }
    if (decision.decision === "no_route" || decision.decision === "unavailable") {
      reject(decision.status, requestId);
      return;
    }
    const upstream = new URL(decision.upstream_url);
    const host = upstream.hostname.replace(/^\[|\]$/g, "");
    const isTls = upstream.protocol === "https:";
    const port = Number(upstream.port) || (isTls ? 443 : 80);
    const lines = [`GET ${upstream.pathname}${upstream.search} HTTP/1.1`];
    const forward = copyHeaders(req, decision.request_headers_remove);
    forward.host = decision.upstream_host;
    forward.connection = "Upgrade";
    forward.upgrade = "websocket";
    forward["x-waf-request-id"] = requestId;
    forward["x-real-ip"] = decision.clientIp;
    forward["x-forwarded-for"] = decision.clientIp;
    forward["x-forwarded-proto"] = "encrypted" in req.socket && req.socket.encrypted ? "https" : "http";
    delete forward["content-length"];
    for (const [key, value] of Object.entries(decision.request_headers_set)) forward[key.toLowerCase()] = value;
    for (const [name, value] of Object.entries(forward)) {
      if (value === undefined) continue;
      validateHeaderName(name);
      for (const entry of Array.isArray(value) ? value : [String(value)]) {
        validateHeaderValue(name, entry);
        lines.push(`${name}: ${entry}`);
      }
    }
    const upstreamSocket = isTls
      ? tlsConnect({ host, port, servername: isIP(host) ? undefined : host })
      : netConnect({ host, port });
    const destroyBoth = () => {
      socket.destroy();
      upstreamSocket.destroy();
    };
    socket.once("close", () => upstreamSocket.destroy());
    upstreamSocket.once("close", () => socket.destroy());
    upstreamSocket.once("error", destroyBoth);
    upstreamSocket.setTimeout(decision.timeout ?? 30_000, destroyBoth);
    upstreamSocket.once(isTls ? "secureConnect" : "connect", () => {
      upstreamSocket.setTimeout(0);
      upstreamSocket.write([...lines, "", ""].join("\r\n"), "latin1");
      if (head?.length) upstreamSocket.write(head);
      socket.pipe(upstreamSocket).pipe(socket);
    });
  } catch {
    if (!socket.destroyed) reject(502, requestId);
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
