// 规则调试：用模拟请求上下文评估 SecRule，返回命中详情

import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { parseRuleText } from "@/lib/waf/parser";
import { evaluateRequest, buildArgs, prepareEvaluation } from "@/lib/waf/engine";
import type { WafRequestContext } from "@/lib/waf/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function stringMap(value: unknown): boolean {
  return value === undefined || (!!value && typeof value === "object" && !Array.isArray(value)
    && Object.values(value).every(item => typeof item === "string"));
}

export async function POST(request: NextRequest) {
  try {
    const body = (await request.json().catch(() => null)) as {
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
    if (typeof body?.sec_rule !== "string" || !body.sec_rule.trim()) return fail("SecRule 内容不能为空");

    const { rules, errors, defaultAction } = parseRuleText(body.sec_rule);
    if (errors.length > 0) return fail(`规则解析失败: ${errors.join("; ")}`);
    if (rules.length === 0) return fail("未解析到任何有效规则");

    const input = body.input ?? {};
    if (typeof input !== "object" || Array.isArray(input)
      || ![input.headers, input.cookies, input.args].every(stringMap)
      || [input.uri, input.method, input.body, input.remote_addr].some(field => field !== undefined && typeof field !== "string")) {
      return fail("模拟请求格式错误，参数、请求头和 Cookie 的值必须是字符串");
    }
    const uri = input.uri ?? "/";
    const separator = uri.indexOf("?");
    const path = separator < 0 ? uri : uri.slice(0, separator);
    const queryString = separator < 0 ? "" : uri.slice(separator + 1);
    const headers: Record<string, string> = Object.create(null);
    for (const [k, v] of Object.entries(input.headers ?? {})) headers[k.toLowerCase()] = v;
    const mergedArgs = buildArgs(queryString, headers["content-type"] ?? "", input.body ?? "");
    for (const [k, v] of Object.entries(input.args ?? {})) {
      if (!mergedArgs[k]) mergedArgs[k] = [];
      mergedArgs[k].push(v);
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

    const plan = prepareEvaluation(rules);
    if (plan.errors.length) return fail(plan.errors[0]);
    const result = evaluateRequest(ctx, plan, defaultAction ?? "deny");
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
