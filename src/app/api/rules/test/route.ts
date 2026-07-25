// 规则调试：用模拟请求上下文评估 SecRule，返回命中详情

import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { parseRuleText } from "@/lib/waf/parser";
import { evaluateRequest, buildArgs } from "@/lib/waf/engine";
import type { WafRequestContext } from "@/lib/waf/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: NextRequest) {
  try {
    const body = (await request.json()) as {
      sec_rule?: string;
      input?: {
        method?: string;
        uri?: string;
        args?: Record<string, string>;
        headers?: Record<string, string>;
        cookies?: Record<string, string>;
        body?: string;
        remote_addr?: string;
      };
    };
    if (!body.sec_rule?.trim()) return fail("SecRule 内容不能为空");

    const { rules, errors, defaultAction } = parseRuleText(body.sec_rule);
    if (errors.length > 0) return fail(`规则解析失败: ${errors.join("; ")}`);
    if (rules.length === 0) return fail("未解析到任何有效规则");

    const input = body.input ?? {};
    const uri = input.uri ?? "/";
    const [path, queryString = ""] = uri.split("?");
    const contentType = input.headers?.["content-type"] ?? "";
    const mergedArgs = buildArgs(queryString, contentType, input.body ?? "");
    for (const [k, v] of Object.entries(input.args ?? {})) {
      if (!mergedArgs[k]) mergedArgs[k] = [];
      mergedArgs[k].push(v);
    }

    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(input.headers ?? {})) {
      headers[k.toLowerCase()] = v;
    }

    const ctx: WafRequestContext = {
      method: (input.method ?? "GET").toUpperCase(),
      path,
      queryString,
      requestUri: uri,
      args: mergedArgs,
      headers,
      cookies: input.cookies ?? {},
      bodyText: input.body ?? "",
      remoteAddr: input.remote_addr ?? "127.0.0.1",
      tx: {},
    };

    const result = evaluateRequest(ctx, rules, defaultAction ?? "deny");
    return ok({
      parsed_chains: rules.length,
      blocked: result.blocked,
      status: result.status,
      matches: result.matches,
      tx: result.tx,
    });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "调试失败", 500);
  }
}
