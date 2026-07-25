// WAF 检测引擎：目标解析 + 规则评估
// ModSecurity 兼容语义：TX 事务集合、setvar 异常评分、SecDefaultAction、skipAfter/SecMarker、capture 捕获

import type {
  EvaluationResult,
  ParsedRule,
  RuleMatch,
  RuleVariable,
  WafRequestContext,
} from "./types";
import { applyTransformations, executeOperator } from "./operators";
import { inferCategory } from "./parser";

/** 展开 %{tx.xxx} / %{TX.xxx} 宏引用（大小写不敏感）；未定义的引用展开为空串 */
export function expandMacros(input: string, tx: Record<string, string>): string {
  return input.replace(/%\{(tx\.[^}]+)\}/gi, (_m, name: string) => {
    return tx[name.toLowerCase()] ?? "";
  });
}

/** 从请求上下文提取变量值列表（未实现的集合如 XML/FILES 返回空目标，语义等价无内容） */
function resolveVariable(
  variable: RuleVariable,
  ctx: WafRequestContext
): Array<{ label: string; value: string }> {
  const { collection, key } = variable;
  if (variable.count) {
    // &VAR：集合元素计数（ModSecurity 计数语义）
    const size = resolveVariable({ ...variable, count: false }, ctx).length;
    return [{ label: `&${collection}${key ? `:${key}` : ""}`, value: String(size) }];
  }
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
    case "REQUEST_BASENAME": {
      const segments = ctx.path.split("/").filter(Boolean);
      return [{ label: "REQUEST_BASENAME", value: segments[segments.length - 1] ?? "" }];
    }
    case "REQUEST_LINE":
      return [{ label: "REQUEST_LINE", value: `${ctx.method} ${ctx.requestUri} HTTP/1.1` }];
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
    case "REQUEST_HEADERS_NAMES":
      return Object.keys(ctx.headers).map((k) => ({ label: "REQUEST_HEADERS_NAMES", value: k }));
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
    case "REQUEST_COOKIES_NAMES":
      return Object.keys(ctx.cookies).map((k) => ({ label: "REQUEST_COOKIES_NAMES", value: k }));
    case "REMOTE_ADDR":
      return [{ label: "REMOTE_ADDR", value: ctx.remoteAddr }];
    case "TX": {
      // 存储键统一小写且带 tx. 前缀（与 setvar/宏引用约定一致）
      if (key) {
        const v = ctx.tx[`tx.${key.toLowerCase()}`];
        return v !== undefined ? [{ label: `TX:${key}`, value: v }] : [];
      }
      return Object.entries(ctx.tx).map(([k, v]) => ({ label: `TX:${k}`, value: v }));
    }
    default:
      return []; // XML/FILES/RESPONSE_HEADERS 等未实现集合按空处理
  }
}

/** 单条规则对上下文求值（SecAction 恒匹配；capture 写回 TX:0-9） */
function evaluateRule(rule: ParsedRule, ctx: WafRequestContext): RuleMatch | null {
  if (rule.isSecAction) {
    return {
      ruleId: rule.ruleId,
      msg: rule.msg,
      severity: rule.severity,
      action: rule.action,
      status: rule.status,
      category: inferCategory(rule),
      variable: "SecAction",
      matchedValue: "",
      operator: "@unconditionalMatch",
    };
  }
  for (const variable of rule.variables) {
    const targets = resolveVariable(variable, ctx);
    for (const target of targets) {
      const transformed = applyTransformations(target.value, rule.transformations);
      const opArg = expandMacros(rule.operatorArg, ctx.tx);
      const result = executeOperator(rule.operator, opArg, transformed);
      const matched = rule.negated ? !result.matched : result.matched;
      if (matched) {
        if (rule.capture) {
          // ModSecurity capture：TX:0 存整体匹配，TX:1-9 存捕获组
          ctx.tx["tx.0"] = (result.matchedValue ?? transformed).slice(0, 200);
          (result.groups ?? []).slice(0, 9).forEach((g, i) => {
            ctx.tx[`tx.${i + 1}`] = g ?? "";
          });
        }
        return {
          ruleId: rule.ruleId,
          msg: expandMacros(rule.msg, ctx.tx),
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

/** 执行链上全部命中规则的 setvar（ModSecurity 语义：规则匹配成功后生效） */
function executeSetvars(rules: ParsedRule[], ctx: WafRequestContext): void {
  for (const rule of rules) {
    for (const sv of rule.setvars) {
      const expanded = expandMacros(sv.value, ctx.tx);
      if (sv.op === "set") {
        ctx.tx[sv.key] = expanded;
        continue;
      }
      const current = parseFloat(ctx.tx[sv.key] ?? "0") || 0;
      const delta = parseFloat(expanded) || 0;
      ctx.tx[sv.key] = String(sv.op === "inc" ? current + delta : current - delta);
    }
  }
}

/**
 * 评估规则链（ModSecurity 兼容）：
 * - phase 分轮执行（1→2），phase 内按收录顺序
 * - 链式规则需全部命中；命中后执行 setvar 并支持 skipAfter 跳转
 * - 阻断语义：显式 deny 立即阻断；继承 block 由 SecDefaultAction 决定（CRS 异常评分模式下为 pass）
 */
export function evaluateRequest(
  ctx: WafRequestContext,
  ruleChains: ParsedRule[][],
  defaultAction: "pass" | "deny" = "deny"
): EvaluationResult {
  const sorted = [...ruleChains].sort((a, b) => a[0].phase - b[0].phase);
  const markerIndex = new Map<string, number>();
  sorted.forEach((chain, idx) => {
    if (chain[0].marker) markerIndex.set(chain[0].marker, idx);
  });

  const matches: RuleMatch[] = [];
  let blocked = false;
  let status = 403;

  for (let i = 0; i < sorted.length; i++) {
    const chain = sorted[i];
    const head = chain[0];
    if (head.marker) continue; // SecMarker 锚点不产生检测

    let chainMatched = true;
    let firstMatch: RuleMatch | null = null;
    const matchedRules: ParsedRule[] = [];
    for (const rule of chain) {
      const match = evaluateRule(rule, ctx);
      if (!match) {
        chainMatched = false;
        break;
      }
      matchedRules.push(rule);
      if (!firstMatch) firstMatch = match;
    }
    if (!chainMatched || !firstMatch) continue;

    executeSetvars(matchedRules, ctx);

    if (head.skipAfter) {
      const target = markerIndex.get(head.skipAfter);
      if (target !== undefined && target > i) i = target; // 跳转至 marker（循环自增越过）
    }

    if (head.log) {
      matches.push(firstMatch);
    }
    if (head.action === "block" && (head.explicitBlock || defaultAction === "deny")) {
      blocked = true;
      status = firstMatch.status;
      break; // 阻断即短路
    }
  }

  return { blocked, status, matches, tx: { ...ctx.tx } };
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
