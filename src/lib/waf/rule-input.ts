import { SUPPORTED_OPERATORS, SUPPORTED_VARIABLES } from "./operators";
import { inferCategory, parseRuleText, preprocessRuleText } from "./parser";
import { compileRulePattern } from "./regex";
import type { WafRuleRow } from "./types";

const operators = new Set(SUPPORTED_OPERATORS.map(name => name.toLowerCase()));
const variables = new Set(SUPPORTED_VARIABLES);

/** 手动录入、生成候选及 AI 写入共用。批量导入的 CRS 指令仍由专用解析器处理。 */
export function readRule(text: unknown) {
  if (typeof text !== "string" || !text.trim()) throw new Error("SecRule 内容不能为空");
  const sec_rule = text.trim();
  const { rules, errors } = parseRuleText(sec_rule);
  if (errors.length) throw new Error("规则解析失败，" + errors[0]);
  if (rules.length !== 1 || preprocessRuleText(sec_rule).some(line => !/^SecRule\s/i.test(line))) {
    throw new Error("每条记录仅支持一条 SecRule 或一组完整的链式规则");
  }
  const [head, ...tail] = rules[0];
  if (!Number.isInteger(head.ruleId) || head.ruleId < 1 || head.ruleId > 2147483647) {
    throw new Error("规则需要有效的正整数 id");
  }
  if (tail.some(rule => rule.ruleId)) throw new Error("链式规则仅在链头指定 id");
  for (const rule of rules[0]) {
    if (!operators.has(rule.operator)) throw new Error("不支持的操作符 " + rule.operator);
    if (rule.operator === "@rx" && !/%\{tx\./i.test(rule.operatorArg) && !compileRulePattern(rule.operatorArg)) {
      throw new Error("正则表达式无法编译");
    }
    for (const v of rule.variables) {
      if (!variables.has(v.collection)) throw new Error("不支持的检测变量 " + v.collection);
    }
    if (rule.status < 400 || rule.status > 599) throw new Error("拦截状态码需在 400 到 599 之间");
  }
  return {
    sec_rule, rule_id: head.ruleId, name: head.msg.slice(0, 255), category: inferCategory(head),
    severity: head.severity, action: head.action, pattern: head.operatorArg, operator: head.operator,
    variables: head.variables.map(v => (v.count ? "&" : "") + v.collection + (v.key ? ":" + v.key : ""))
      .join("|").slice(0, 255),
  };
}

type Options = Partial<Pick<WafRuleRow, "name" | "description" | "category" | "action" | "severity" | "enabled">>;

export function ruleOptions(body: Record<string, unknown>): Options {
  const fields: Options = {};
  if (body.enabled !== undefined) {
    if (typeof body.enabled !== "boolean") throw new Error("启用状态必须为布尔值");
    fields.enabled = body.enabled;
  }
  if (body.action !== undefined) {
    if (body.action !== "block" && body.action !== "log") throw new Error("动作仅支持 block 或 log");
    fields.action = body.action;
  }
  if (body.severity !== undefined) {
    const severity = body.severity;
    if (severity !== "critical" && severity !== "high" && severity !== "medium" && severity !== "low") {
      throw new Error("规则级别无效");
    }
    fields.severity = severity;
  }
  for (const key of ["name", "category"] as const) {
    const value = body[key];
    if (value === undefined) continue;
    if (typeof value !== "string" || !value.trim() || value.trim().length > (key === "name" ? 255 : 48)) {
      throw new Error(key === "name" ? "规则名称需为 1 至 255 个字符" : "规则分类需为 1 至 48 个字符");
    }
    fields[key] = value.trim();
  }
  if (body.description !== undefined) {
    if (body.description !== null && typeof body.description !== "string") throw new Error("规则描述无效");
    fields.description = body.description;
  }
  return fields;
}

export function rulePatch(body: Record<string, unknown>) {
  const parsed = body.sec_rule !== undefined ? readRule(body.sec_rule) : undefined;
  const options = ruleOptions(body);
  if (!parsed && !Object.keys(options).length) throw new Error("没有可更新的规则字段");
  return { ...parsed, ...options };
}
