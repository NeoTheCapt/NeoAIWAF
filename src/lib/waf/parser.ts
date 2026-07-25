// ModSecurity SecRule 语法解析器（子集）
// 支持: SecRule VARIABLES "OPERATOR" "ACTIONS"，多行 \ 续行，# 注释，chain 链式规则

import type { ParsedRule, ParseResult, RuleVariable, Severity, RuleAction } from "./types";

const SEVERITY_MAP: Record<string, Severity> = {
  critical: "critical",
  "1": "critical",
  high: "high",
  "2": "high",
  error: "high",
  medium: "medium",
  "3": "medium",
  warning: "medium",
  low: "low",
  "4": "low",
  notice: "low",
};

/** 预处理规则文本：处理续行与注释，返回独立指令行 */
export function preprocessRuleText(text: string): string[] {
  const rawLines = text.split(/\r?\n/);
  const logical: string[] = [];
  let buffer = "";
  for (const raw of rawLines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    if (trimmed.endsWith("\\")) {
      buffer += trimmed.slice(0, -1) + " ";
      continue;
    }
    const line = buffer + trimmed;
    buffer = "";
    logical.push(line);
  }
  if (buffer.trim()) logical.push(buffer.trim());
  return logical;
}

/** 解析 actions 字符串：逗号分隔但尊重单引号 */
function splitActions(input: string): string[] {
  const parts: string[] = [];
  let current = "";
  let inQuote = false;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === "'") {
      inQuote = !inQuote;
      current += ch;
      continue;
    }
    if (ch === "," && !inQuote) {
      if (current.trim()) parts.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function unquote(value: string): string {
  const v = value.trim();
  if (v.startsWith("'") && v.endsWith("'") && v.length >= 2) {
    return v.slice(1, -1);
  }
  return v;
}

function parseVariables(input: string): RuleVariable[] {
  return input
    .split("|")
    .map((v) => v.trim())
    .filter(Boolean)
    .filter((v) => !v.startsWith("!") && !v.startsWith("&")) // 排除与计数暂不支持
    .map((v) => {
      const idx = v.indexOf(":");
      if (idx === -1) {
        return { collection: v.toUpperCase() };
      }
      return {
        collection: v.slice(0, idx).toUpperCase(),
        key: v.slice(idx + 1),
      };
    });
}

/** 解析单条 SecRule 指令行 */
export function parseSecRuleLine(line: string): ParsedRule {
  const match = line.match(
    /^SecRule\s+(\S+)\s+"((?:[^"\\]|\\.)*)"\s+"((?:[^"\\]|\\.)*)"\s*$/i
  );
  if (!match) {
    throw new Error(`无法解析的 SecRule 语法: ${line.slice(0, 80)}`);
  }
  const [, variablesRaw, operatorRawEscaped, actionsRawEscaped] = match;
  // ModSecurity 双引号字符串内仅 \" 与 \\ 是转义序列，其余反斜杠按字面保留（如 \s）
  const unescape = (s: string) => s.replace(/\\(["\\])/g, "$1");
  const operatorRaw = unescape(operatorRawEscaped);
  const actionsRaw = unescape(actionsRawEscaped);

  const variables = parseVariables(variablesRaw);
  if (variables.length === 0) {
    throw new Error("SecRule 缺少有效的检测目标变量");
  }

  // 操作符解析：支持 ! 取反、@op arg、裸模式（默认 @rx）
  let negated = false;
  let op = operatorRaw.trim();
  if (op.startsWith("!")) {
    negated = true;
    op = op.slice(1).trim();
  }
  let operator = "@rx";
  let operatorArg = op;
  if (op.startsWith("@")) {
    const spaceIdx = op.search(/\s/);
    if (spaceIdx === -1) {
      operator = op;
      operatorArg = "";
    } else {
      operator = op.slice(0, spaceIdx);
      operatorArg = op.slice(spaceIdx + 1).trim();
    }
  }
  operator = operator.toLowerCase();

  // actions 解析
  let ruleId = 0;
  let msg = "";
  let severity: Severity = "medium";
  let action: RuleAction = "log";
  let status = 403;
  const tags: string[] = [];
  const transformations: string[] = [];
  let chain = false;
  let log = true;
  let phase = 2;

  for (const part of splitActions(actionsRaw)) {
    const colonIdx = part.indexOf(":");
    const key = (colonIdx === -1 ? part : part.slice(0, colonIdx)).trim().toLowerCase();
    const value = colonIdx === -1 ? "" : unquote(part.slice(colonIdx + 1));

    switch (key) {
      case "id":
        ruleId = parseInt(value, 10) || 0;
        break;
      case "msg":
        msg = value;
        break;
      case "severity":
        severity = SEVERITY_MAP[value.toLowerCase()] ?? "medium";
        break;
      case "deny":
      case "block":
        action = "block";
        break;
      case "pass":
      case "allow":
        action = "log";
        break;
      case "status":
        status = parseInt(value, 10) || 403;
        break;
      case "tag":
        tags.push(value);
        break;
      case "t":
        transformations.push(value.toLowerCase());
        break;
      case "chain":
        chain = true;
        break;
      case "nolog":
        log = false;
        break;
      case "log":
        log = true;
        break;
      case "phase":
        phase = parseInt(value, 10) || 2;
        break;
      default:
        break; // capture/setvar/ctl 等忽略
    }
  }

  if (!ruleId) {
    throw new Error("SecRule 缺少 id 动作");
  }

  return {
    raw: line,
    ruleId,
    variables,
    operator,
    operatorArg,
    negated,
    msg: msg || `Rule ${ruleId}`,
    severity,
    action,
    status,
    tags,
    transformations,
    chain,
    log,
    phase,
  };
}

/** 解析完整规则文本（可包含多条 SecRule、chain 分组） */
export function parseRuleText(text: string): ParseResult {
  const lines = preprocessRuleText(text);
  const rules: ParsedRule[][] = [];
  const errors: string[] = [];
  let currentChain: ParsedRule[] | null = null;

  for (const line of lines) {
    if (/^SecRule\s/i.test(line)) {
      try {
        const parsed = parseSecRuleLine(line);
        if (parsed.chain) {
          if (!currentChain) {
            currentChain = [parsed];
            rules.push(currentChain);
          } else {
            currentChain.push(parsed);
          }
        } else {
          if (currentChain) {
            currentChain.push(parsed);
            currentChain = null;
          } else {
            rules.push([parsed]);
          }
        }
      } catch (err) {
        errors.push(err instanceof Error ? err.message : String(err));
      }
    }
    // SecRuleEngine / SecAction 等配置指令在单规则场景忽略
  }
  return { rules, errors };
}

const CATEGORY_TAGS: Record<string, string> = {
  sqli: "sqli",
  "sql-injection": "sqli",
  xss: "xss",
  "cross-site-scripting": "xss",
  rce: "rce",
  "command-injection": "rce",
  lfi: "lfi",
  rfi: "rfi",
  "path-traversal": "lfi",
  scanner: "scanner",
  protocol: "protocol",
  "protocol-violation": "protocol",
};

/** 从 tag/msg 推断规则分类 */
export function inferCategory(rule: ParsedRule): string {
  for (const tag of rule.tags) {
    const lower = tag.toLowerCase();
    for (const [key, cat] of Object.entries(CATEGORY_TAGS)) {
      if (lower.includes(key)) return cat;
    }
  }
  const msg = rule.msg.toLowerCase();
  if (/sql/.test(msg)) return "sqli";
  if (/xss|cross.site|script/.test(msg)) return "xss";
  if (/command|rce|shell/.test(msg)) return "rce";
  if (/traversal|lfi|path/.test(msg)) return "lfi";
  if (/scanner|bot/.test(msg)) return "scanner";
  if (/protocol|method/.test(msg)) return "protocol";
  return "custom";
}
