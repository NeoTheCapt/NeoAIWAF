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
import { compileRulePattern } from "./regex";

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
        if (!Object.hasOwn(ctx.args, key)) return [];
        return ctx.args[key].map((v) => ({ label: `ARGS:${key}`, value: v }));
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
        const v = Object.hasOwn(ctx.headers, key.toLowerCase()) ? ctx.headers[key.toLowerCase()] : undefined;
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
        const v = Object.hasOwn(ctx.cookies, key) ? ctx.cookies[key] : undefined;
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
function evaluateRule(rule: ParsedRule, ctx: WafRequestContext, compiled?: RegExp): RuleMatch | null {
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
  const opArg = compiled ? rule.operatorArg : expandMacros(rule.operatorArg, ctx.tx);
  const pattern = rule.operator === "@rx" ? compiled ?? compileRulePattern(opArg) : undefined;
  if (pattern === null) return null;
  for (const variable of rule.variables) {
    const targets = resolveVariable(variable, ctx);
    for (const target of targets) {
      const transformed = applyTransformations(target.value, rule.transformations);
      const result = executeOperator(rule.operator, opArg, transformed, pattern);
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

/** 规则集加载时生成一次，阶段内稳定保留数据库的收录顺序。 */
export function prepareEvaluation(ruleChains: ParsedRule[][]) {
  const patterns = new Map<ParsedRule, RegExp>();
  const errors: string[] = [];
  const valid = ruleChains.filter(chain => {
    for (const rule of chain) {
      if (rule.operator !== "@rx" || rule.marker || rule.isSecAction || /%\{tx\./i.test(rule.operatorArg)) continue;
      const pattern = compileRulePattern(rule.operatorArg);
      if (!pattern) {
        errors.push("规则 " + chain[0].ruleId + " 的正则表达式无法编译");
        return false;
      }
      patterns.set(rule, pattern);
    }
    return true;
  });
  const sorted: ParsedRule[][] = [];
  const markerIndex = new Map<string, number>();
  // 同一 SecMarker 适用于各阶段。在原收录位置为每个阶段分别记录跳转目标，
  // 否则阶段一的 skipAfter 会跳到阶段二，漏掉后续的请求头规则。
  const phases = [...new Set(valid.map(chain => chain[0].phase))].sort((a, b) => a - b);
  for (const phase of phases) {
    for (const chain of valid) {
      const [head] = chain;
      if (head.marker) markerIndex.set(`${phase}:${head.marker}`, sorted.length);
      else if (head.phase === phase) sorted.push(chain);
    }
  }
  return { sorted, markerIndex, patterns, errors };
}

/**
 * 评估规则链（ModSecurity 兼容）：
 * - phase 分轮执行（1→2），phase 内按收录顺序
 * - 链式规则需全部命中；命中后执行 setvar 并支持 skipAfter 跳转
 * - 阻断语义：显式 deny 立即阻断；继承 block 由 SecDefaultAction 决定（CRS 异常评分模式下为 pass）
 */
export function evaluateRequest(
  ctx: WafRequestContext,
  rules: ParsedRule[][] | ReturnType<typeof prepareEvaluation>,
  defaultAction: "pass" | "deny" = "deny",
  scoring?: { paranoiaLevel: number; anomalyThreshold: number },
): EvaluationResult {
  const { sorted, markerIndex, patterns } = Array.isArray(rules) ? prepareEvaluation(rules) : rules;
  // CRS 901 仅在变量不存在时设置默认值。按请求注入，避免配置变更污染已编译规则。
  if (scoring) {
    ctx.tx["tx.blocking_paranoia_level"] = String(scoring.paranoiaLevel);
    ctx.tx["tx.detection_paranoia_level"] = String(scoring.paranoiaLevel);
    ctx.tx["tx.inbound_anomaly_score_threshold"] = String(scoring.anomalyThreshold);
  }

  const matches: RuleMatch[] = [];
  let blocked = false;
  let status = 403;

  for (let i = 0; i < sorted.length; i++) {
    const chain = sorted[i];
    const head = chain[0];

    let chainMatched = true;
    let firstMatch: RuleMatch | null = null;
    for (const rule of chain) {
      const match = evaluateRule(rule, ctx, patterns.get(rule));
      if (!match) {
        chainMatched = false;
        break;
      }
      if (!firstMatch) firstMatch = match;
    }
    if (!chainMatched || !firstMatch) continue;

    executeSetvars(chain, ctx);

    if (head.skipAfter) {
      const next = markerIndex.get(`${head.phase}:${head.skipAfter}`);
      if (next !== undefined && next > i) i = next - 1;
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
  const args: Record<string, string[]> = Object.create(null);
  const addPair = (k: string, v: string) => {
    if (!k) return;
    if (!args[k]) args[k] = [];
    args[k].push(v);
  };

  if (queryString) {
    const params = new URLSearchParams(queryString);
    params.forEach((value, key) => addPair(key, value));
  }

  const mediaType = contentType.split(";", 1)[0].trim().toLowerCase();
  if (bodyText && mediaType === "application/x-www-form-urlencoded") {
    const params = new URLSearchParams(bodyText);
    params.forEach((value, key) => addPair(key, value));
  } else if (bodyText && (mediaType === "application/json" || mediaType.endsWith("+json"))) {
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
