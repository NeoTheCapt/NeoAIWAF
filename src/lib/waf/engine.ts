// WAF 检测引擎：目标解析 + 规则评估

import type {
  EvaluationResult,
  ParsedRule,
  RuleMatch,
  RuleVariable,
  WafRequestContext,
} from "./types";
import { applyTransformations, executeOperator } from "./operators";
import { inferCategory } from "./parser";

/** 从请求上下文提取变量值列表 */
function resolveVariable(
  variable: RuleVariable,
  ctx: WafRequestContext
): Array<{ label: string; value: string }> {
  const { collection, key } = variable;
  switch (collection) {
    case "ARGS": {
      if (key) {
        return (ctx.args[key] ?? []).map((v) => ({ label: `ARGS:${key}`, value: v }));
      }
      return Object.entries(ctx.args).flatMap(([k, values]) =>
        values.map((v) => ({ label: `ARGS:${k}`, value: v }))
      );
    }
    case "ARGS_NAMES":
      return Object.keys(ctx.args).map((k) => ({ label: "ARGS_NAMES", value: k }));
    case "REQUEST_URI":
      return [{ label: "REQUEST_URI", value: ctx.requestUri }];
    case "REQUEST_FILENAME":
      return [{ label: "REQUEST_FILENAME", value: ctx.path }];
    case "REQUEST_METHOD":
      return [{ label: "REQUEST_METHOD", value: ctx.method }];
    case "QUERY_STRING":
      return [{ label: "QUERY_STRING", value: ctx.queryString }];
    case "REQUEST_BODY":
      return ctx.bodyText ? [{ label: "REQUEST_BODY", value: ctx.bodyText }] : [];
    case "REQUEST_HEADERS": {
      if (key) {
        const v = ctx.headers[key.toLowerCase()];
        return v !== undefined ? [{ label: `REQUEST_HEADERS:${key}`, value: v }] : [];
      }
      return Object.entries(ctx.headers).map(([k, v]) => ({
        label: `REQUEST_HEADERS:${k}`,
        value: v,
      }));
    }
    case "REQUEST_COOKIES": {
      if (key) {
        const v = ctx.cookies[key];
        return v !== undefined ? [{ label: `REQUEST_COOKIES:${key}`, value: v }] : [];
      }
      return Object.entries(ctx.cookies).map(([k, v]) => ({
        label: `REQUEST_COOKIES:${k}`,
        value: v,
      }));
    }
    case "REMOTE_ADDR":
      return [{ label: "REMOTE_ADDR", value: ctx.remoteAddr }];
    default:
      return [];
  }
}

/** 单条规则对上下文求值 */
function evaluateRule(rule: ParsedRule, ctx: WafRequestContext): RuleMatch | null {
  for (const variable of rule.variables) {
    const targets = resolveVariable(variable, ctx);
    for (const target of targets) {
      const transformed = applyTransformations(target.value, rule.transformations);
      const result = executeOperator(rule.operator, rule.operatorArg, transformed);
      const matched = rule.negated ? !result.matched : result.matched;
      if (matched) {
        return {
          ruleId: rule.ruleId,
          msg: rule.msg,
          severity: rule.severity,
          action: rule.action,
          status: rule.status,
          category: inferCategory(rule),
          variable: target.label,
          matchedValue: (result.matchedValue ?? transformed).slice(0, 200),
          operator: rule.operator,
        };
      }
    }
  }
  return null;
}

/**
 * 评估规则链（chain 分组需全部命中）。
 * 返回首个命中阻断规则的匹配结果集合。
 */
export function evaluateRequest(
  ctx: WafRequestContext,
  ruleChains: ParsedRule[][]
): EvaluationResult {
  const matches: RuleMatch[] = [];
  let blocked = false;
  let status = 403;

  for (const chain of ruleChains) {
    let chainMatched = true;
    let firstMatch: RuleMatch | null = null;
    for (const rule of chain) {
      const match = evaluateRule(rule, ctx);
      if (!match) {
        chainMatched = false;
        break;
      }
      if (!firstMatch) firstMatch = match;
    }
    if (!chainMatched || !firstMatch) continue;

    const head = chain[0];
    if (head.log) {
      matches.push(firstMatch);
    }
    if (head.action === "block") {
      blocked = true;
      status = firstMatch.status;
      break; // 阻断即短路
    }
  }

  return { blocked, status, matches };
}

/** 构造请求上下文的工具：解析查询字符串与请求体参数 */
export function buildArgs(
  queryString: string,
  contentType: string,
  bodyText: string
): Record<string, string[]> {
  const args: Record<string, string[]> = {};
  const addPair = (k: string, v: string) => {
    if (!k) return;
    if (!args[k]) args[k] = [];
    args[k].push(v);
  };

  if (queryString) {
    const params = new URLSearchParams(queryString);
    params.forEach((value, key) => addPair(key, value));
  }

  if (bodyText && contentType.includes("application/x-www-form-urlencoded")) {
    const params = new URLSearchParams(bodyText);
    params.forEach((value, key) => addPair(key, value));
  } else if (bodyText && contentType.includes("application/json")) {
    try {
      const flatten = (obj: unknown, prefix: string) => {
        if (obj === null || obj === undefined) return;
        if (typeof obj === "string" || typeof obj === "number" || typeof obj === "boolean") {
          addPair(prefix, String(obj));
        } else if (Array.isArray(obj)) {
          obj.forEach((item, i) => flatten(item, `${prefix}[${i}]`));
        } else if (typeof obj === "object") {
          for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
            flatten(v, prefix ? `${prefix}.${k}` : k);
          }
        }
      };
      flatten(JSON.parse(bodyText), "");
    } catch {
      // 非 JSON 请求体则仅作为 REQUEST_BODY 检测
    }
  }
  return args;
}
