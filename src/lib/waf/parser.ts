// ModSecurity SecRule 语法解析器（兼容层）
// 支持: SecRule/SecAction/SecMarker/SecDefaultAction，多行 \ 续行，# 注释，chain 链式规则，
//       setvar 异常评分、skipAfter 跳转、capture 捕获、& 计数变量

import type { ParsedRule, ParseResult, RuleVariable, Severity, RuleAction, SetvarAction } from "./types";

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
    .filter((v) => !v.startsWith("!")) // 排除形式（!VAR:key）暂不支持，直接丢弃
    .map((v) => {
      let count = false;
      let body = v;
      if (body.startsWith("&")) {
        count = true;
        body = body.slice(1);
      }
      const idx = body.indexOf(":");
      if (idx === -1) {
        return { collection: body.toUpperCase(), count };
      }
      return {
        collection: body.slice(0, idx).toUpperCase(),
        key: body.slice(idx + 1),
        count,
      };
    });
}

/** 解析 setvar 动作体：tx.key=value / tx.key=+value / tx.key=-value（值可含宏引用） */
function parseSetvar(value: string): SetvarAction | null {
  const eqIdx = value.indexOf("=");
  if (eqIdx === -1) return null;
  const key = value.slice(0, eqIdx).trim().toLowerCase();
  if (!key.startsWith("tx.")) return null; // 仅支持 TX 集合
  let rest = value.slice(eqIdx + 1).trim();
  let op: SetvarAction["op"] = "set";
  if (rest.startsWith("+")) {
    op = "inc";
    rest = rest.slice(1).trim();
  } else if (rest.startsWith("-")) {
    op = "dec";
    rest = rest.slice(1).trim();
  }
  return { key, op, value: rest };
}

/** 解析单条 SecRule / SecAction 指令行 */
export function parseSecRuleLine(line: string): ParsedRule {
  const isSecAction = /^SecAction\b/i.test(line);
  const match = isSecAction
    ? line.match(/^SecAction\s+"((?:[^"\\]|\\.)*)"\s*$/i)
    // 链式续段允许省略动作段（继承头段动作），如 SecRule TX:EARLY_BLOCKING "@eq 1"
    : line.match(/^SecRule\s+(\S+)\s+"((?:[^"\\]|\\.)*)"(?:\s+"((?:[^"\\]|\\.)*)")?\s*$/i);
  if (!match) {
    throw new Error(`无法解析的 SecRule 语法: ${line.slice(0, 80)}`);
  }
  // ModSecurity 双引号字符串内仅 \" 与 \\ 是转义序列，其余反斜杠按字面保留（如 \s）
  const unescape = (s: string) => s.replace(/\\(["\\])/g, "$1");

  let variables: RuleVariable[] = [];
  let negated = false;
  let operator = "@rx";
  let operatorArg = "";
  let actionsRaw: string;

  if (isSecAction) {
    actionsRaw = unescape(match[1]);
  } else {
    const [, variablesRaw, operatorRawEscaped, actionsRawEscaped] = match;
    const operatorRaw = unescape(operatorRawEscaped);
    actionsRaw = unescape(actionsRawEscaped ?? "");

    variables = parseVariables(variablesRaw);
    if (variables.length === 0) {
      throw new Error("SecRule 缺少有效的检测目标变量");
    }

    // 操作符解析：支持 ! 取反、@op arg、裸模式（默认 @rx）
    let op = operatorRaw.trim();
    if (op.startsWith("!")) {
      negated = true;
      op = op.slice(1).trim();
    }
    operatorArg = op;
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
  }

  // actions 解析
  let ruleId = 0;
  let msg = "";
  let logdata = "";
  let severity: Severity = "medium";
  let action: RuleAction = "log";
  let explicitBlock = false;
  let status = 403;
  const tags: string[] = [];
  const transformations: string[] = [];
  const setvars: SetvarAction[] = [];
  let chain = false;
  let log = true;
  let phase = 2;
  let capture = false;
  let skipAfter: string | null = null;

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
      case "logdata":
        logdata = value;
        break;
      case "severity":
        severity = SEVERITY_MAP[value.toLowerCase()] ?? "medium";
        break;
      case "deny":
        action = "block";
        explicitBlock = true; // 显式阻断：不受 SecDefaultAction 影响
        break;
      case "block":
        action = "block";
        explicitBlock = false; // 继承 SecDefaultAction（CRS 异常评分模式下为 pass）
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
      case "setvar": {
        const sv = parseSetvar(value);
        if (sv) setvars.push(sv);
        break;
      }
      case "capture":
        capture = true;
        break;
      case "skipafter":
        skipAfter = value;
        break;
      default:
        break; // ctl/ver/multiMatch/auditlog 等忽略
    }
  }

  // ModSecurity 允许链式续段省略 id/动作段（继承链头）；独立规则缺 id 时为 0，
  // 由链式聚合归组——链头必有 id，续段 ruleId=0 不影响执行与日志（日志取链头 id）
  if (!ruleId) {
    ruleId = 0;
  }

  return {
    raw: line,
    ruleId,
    variables,
    operator,
    operatorArg,
    negated,
    msg: msg || `Rule ${ruleId}`,
    logdata,
    severity,
    action,
    explicitBlock,
    status,
    tags,
    transformations,
    chain,
    log,
    phase,
    setvars,
    capture,
    isSecAction,
    skipAfter,
    marker: null,
  };
}

/** 解析完整规则文本（可包含多条 SecRule/SecAction/SecMarker/SecDefaultAction、chain 分组） */
export function parseRuleText(text: string): ParseResult {
  const lines = preprocessRuleText(text);
  const rules: ParsedRule[][] = [];
  const errors: string[] = [];
  let currentChain: ParsedRule[] | null = null;
  let defaultAction: "pass" | "deny" | undefined;

  for (const line of lines) {
    if (currentChain && !/^SecRule\s/i.test(line)) {
      errors.push("链式规则缺少后续 SecRule");
      rules.pop();
      currentChain = null;
    }
    // SecDefaultAction "phase:x,log,pass|deny" —— 定义 block 的继承语义
    const defaultMatch = line.match(/^SecDefaultAction\s+"((?:[^"\\]|\\.)*)"\s*$/i);
    if (defaultMatch) {
      defaultAction = /(?:^|,)\s*deny\b/i.test(defaultMatch[1]) ? "deny" : "pass";
      continue;
    }
    // SecMarker "NAME" —— skipAfter 跳转锚点
    const markerMatch = line.match(/^SecMarker\s+"?([^"\s]+)"?\s*$/i);
    if (markerMatch) {
      rules.push([{
        raw: line,
        ruleId: 0,
        variables: [],
        operator: "@rx",
        operatorArg: "",
        negated: false,
        msg: `SecMarker ${markerMatch[1]}`,
        logdata: "",
        severity: "low" as Severity,
        action: "log" as RuleAction,
        explicitBlock: false,
        status: 403,
        tags: [],
        transformations: [],
        chain: false,
        log: false,
        phase: 2,
        setvars: [],
        capture: false,
        isSecAction: false,
        skipAfter: null,
        marker: markerMatch[1],
      }]);
      continue;
    }
    if (/^SecRule\s/i.test(line) || /^SecAction\s/i.test(line)) {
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
        if (currentChain) {
          rules.pop();
          currentChain = null;
        }
      }
    }
    // SecRuleEngine / SecComponentSignature 等配置指令忽略
  }
  if (currentChain) {
    errors.push("链式规则缺少后续 SecRule");
    rules.pop();
  }
  return { rules, errors, defaultAction };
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
