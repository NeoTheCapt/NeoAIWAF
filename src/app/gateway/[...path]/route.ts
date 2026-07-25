// 反向代理网关：/gateway/{slug}/... -> 上游应用，前置 WAF 检测

import { NextRequest, NextResponse } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ensureSeed } from "@/lib/waf/seed";
import { loadCompiledRules, resolveRuleSetId } from "@/lib/waf/store";
import { buildArgs, evaluateRequest } from "@/lib/waf/engine";
import { writeWafLog } from "@/lib/waf/log";
import type { ProtectedApp, WafRequestContext } from "@/lib/waf/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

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

function blockPage(requestId: string, ruleName: string, ruleId: number): string {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>403 — Request Blocked</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#070b10;color:#e6edf3;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  .card{max-width:560px;padding:40px;border:1px solid rgba(251,77,109,.35);background:#0c131b;border-radius:10px}
  .code{font-size:42px;font-weight:700;color:#fb4d6d;letter-spacing:2px}
  h1{font-size:18px;margin:12px 0 8px}
  p{color:#8b98a9;font-size:13px;line-height:1.8;margin:6px 0}
  .meta{margin-top:20px;padding-top:16px;border-top:1px solid rgba(148,163,184,.12);font-size:11px;color:#5c6b7e;word-break:break-all}
  .brand{color:#2dd4bf}
</style>
</head>
<body>
  <div class="card">
    <div class="code">403</div>
    <h1>请求已被 Web 应用防火墙拦截</h1>
    <p>命中防护规则：<b>#${ruleId} ${ruleName}</b></p>
    <p>您的请求被识别为潜在攻击行为。如确认为误判，请联系站点安全管理员并提供请求 ID。</p>
    <div class="meta">Request-ID: ${requestId}<br/>Protected by <span class="brand">Aegis AI WAF</span></div>
  </div>
</body>
</html>`;
}

async function handleGateway(
  request: NextRequest,
  ctx: { params: Promise<{ path: string[] }> }
): Promise<Response> {
  await ensureSeed();
  const { path } = await ctx.params;
  const segments = path ?? [];
  const slug = segments[0] ?? "";
  const requestId = crypto.randomUUID();
  const startedAt = Date.now();

  if (!slug) {
    return NextResponse.json({ error: "缺少应用标识" }, { status: 400 });
  }

  // 1. 查找应用
  const client = getSupabaseClient();
  const { data: app, error: appError } = await client
    .from("protected_apps")
    .select("id, name, slug, upstream_url, enabled, mode, rule_set_id")
    .eq("slug", slug)
    .maybeSingle();
  if (appError) {
    return NextResponse.json({ error: `应用查询失败: ${appError.message}` }, { status: 500 });
  }
  if (!app) {
    return NextResponse.json({ error: `应用 "${slug}" 未接入 WAF` }, { status: 404 });
  }
  const protectedApp = app as ProtectedApp;
  if (!protectedApp.enabled) {
    return NextResponse.json({ error: `应用 "${protectedApp.name}" 已停用` }, { status: 503 });
  }

  // 2. 构造请求上下文
  const url = new URL(request.url);
  const restPath = "/" + segments.slice(1).join("/");
  const queryString = url.search.startsWith("?") ? url.search.slice(1) : "";
  const headers: Record<string, string> = {};
  request.headers.forEach((value, key) => {
    headers[key.toLowerCase()] = value;
  });
  const clientIp =
    (request.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "127.0.0.1";
  const userAgent = request.headers.get("user-agent") ?? "";

  const cookies: Record<string, string> = {};
  const cookieHeader = request.headers.get("cookie") ?? "";
  for (const pair of cookieHeader.split(";")) {
    const idx = pair.indexOf("=");
    if (idx > 0) {
      cookies[pair.slice(0, idx).trim()] = pair.slice(idx + 1).trim();
    }
  }

  let bodyText = "";
  const contentType = request.headers.get("content-type") ?? "";
  if (!["GET", "HEAD", "OPTIONS"].includes(request.method)) {
    const contentLength = parseInt(request.headers.get("content-length") ?? "0", 10);
    if (contentLength === 0 || contentLength <= MAX_BODY_BYTES) {
      try {
        bodyText = await request.text();
      } catch {
        bodyText = "";
      }
    }
  }

  const wafCtx: WafRequestContext = {
    method: request.method,
    path: restPath,
    queryString,
    requestUri: queryString ? `${restPath}?${queryString}` : restPath,
    args: buildArgs(queryString, contentType, bodyText),
    headers,
    cookies,
    bodyText,
    remoteAddr: clientIp,
  };

  // 3. 规则检测
  let ruleSetId: string | null = null;
  try {
    ruleSetId = await resolveRuleSetId(protectedApp.rule_set_id);
  } catch (err) {
    console.error(`[waf] 规则集解析失败: ${err instanceof Error ? err.message : String(err)}`);
  }

  let blocked = false;
  let blockStatus = 403;
  let matches: import("@/lib/waf/types").RuleMatch[] = [];
  if (ruleSetId) {
    try {
      const { ruleChains } = await loadCompiledRules(ruleSetId);
      const result = evaluateRequest(wafCtx, ruleChains);
      blocked = result.blocked;
      blockStatus = result.status;
      matches = result.matches;
    } catch (err) {
      console.error(`[waf] 规则评估失败: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  const firstMatch = matches[0] ?? null;
  const isDetectionMode = protectedApp.mode === "detection";

  // 4. 拦截（仅防护模式）
  if (blocked && !isDetectionMode) {
    await writeWafLog({
      appId: protectedApp.id,
      requestId,
      clientIp,
      method: request.method,
      uri: wafCtx.requestUri,
      userAgent,
      action: "blocked",
      matchedRuleId: firstMatch?.ruleId ?? null,
      matchedRuleName: firstMatch?.msg ?? null,
      category: firstMatch?.category ?? null,
      severity: firstMatch?.severity ?? null,
      matchedData: firstMatch ? `${firstMatch.variable} => ${firstMatch.matchedValue}` : null,
      statusCode: blockStatus,
      latencyMs: Date.now() - startedAt,
    });
    return new NextResponse(blockPage(requestId, firstMatch?.msg ?? "未知规则", firstMatch?.ruleId ?? 0), {
      status: blockStatus,
      headers: { "content-type": "text/html; charset=utf-8", "x-waf-request-id": requestId },
    });
  }

  // 5. 转发上游
  const upstreamBase = protectedApp.upstream_url.replace(
    /\{PORT\}/g,
    process.env.DEPLOY_RUN_PORT || "5000"
  );
  const upstreamUrl = upstreamBase.replace(/\/$/, "") + wafCtx.requestUri;

  const forwardHeaders = new Headers();
  request.headers.forEach((value, key) => {
    if (!HOP_BY_HOP.has(key.toLowerCase())) {
      forwardHeaders.set(key, value);
    }
  });
  forwardHeaders.set("x-forwarded-for", clientIp);
  forwardHeaders.set("x-forwarded-proto", url.protocol.replace(":", ""));
  forwardHeaders.set("x-waf-request-id", requestId);

  let upstreamResponse: Response;
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 30_000);
    upstreamResponse = await fetch(upstreamUrl, {
      method: request.method,
      headers: forwardHeaders,
      body: bodyText || undefined,
      redirect: "manual",
      signal: controller.signal,
    });
    clearTimeout(timeout);
  } catch (err) {
    await writeWafLog({
      appId: protectedApp.id,
      requestId,
      clientIp,
      method: request.method,
      uri: wafCtx.requestUri,
      userAgent,
      action: "passed",
      statusCode: 502,
      latencyMs: Date.now() - startedAt,
      matchedData: `upstream_error: ${err instanceof Error ? err.message : String(err)}`,
    });
    return NextResponse.json({ error: "上游应用连接失败 (Bad Gateway)" }, { status: 502 });
  }

  // 6. 记录放行/检测日志
  const logAction = matches.length > 0 ? "detected" : "passed";
  await writeWafLog({
    appId: protectedApp.id,
    requestId,
    clientIp,
    method: request.method,
    uri: wafCtx.requestUri,
    userAgent,
    action: blocked && isDetectionMode ? "detected" : logAction,
    matchedRuleId: firstMatch?.ruleId ?? null,
    matchedRuleName: firstMatch?.msg ?? null,
    category: firstMatch?.category ?? null,
    severity: firstMatch?.severity ?? null,
    matchedData: firstMatch ? `${firstMatch.variable} => ${firstMatch.matchedValue}` : null,
    statusCode: upstreamResponse.status,
    latencyMs: Date.now() - startedAt,
  });

  // 7. 透传响应
  const responseHeaders = new Headers();
  upstreamResponse.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (!["connection", "transfer-encoding", "content-encoding", "content-length"].includes(lower)) {
      responseHeaders.set(key, value);
    }
  });
  responseHeaders.set("x-waf-request-id", requestId);
  responseHeaders.set("x-waf-engine", "aegis");

  return new NextResponse(upstreamResponse.body, {
    status: upstreamResponse.status,
    statusText: upstreamResponse.statusText,
    headers: responseHeaders,
  });
}

export async function GET(request: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleGateway(request, ctx);
}
export async function POST(request: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleGateway(request, ctx);
}
export async function PUT(request: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleGateway(request, ctx);
}
export async function PATCH(request: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleGateway(request, ctx);
}
export async function DELETE(request: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleGateway(request, ctx);
}
export async function OPTIONS(request: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleGateway(request, ctx);
}
