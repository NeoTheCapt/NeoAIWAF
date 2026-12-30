/**
 * CRS 原版规则解析器 —— scripts/import-crs.mjs 的 TypeScript 忠实移植。
 * 与种子生成保持完全一致的解析/筛选/排序语义，保证上游同步不会产生虚假 diff。
 * 解析 CRS 官方 .conf 文件（100% 原版规则文本），按引擎兼容性筛选。
 */

export interface CrsRuleCandidate {
  rule_id: number;
  sort_order: number;
  name: string;
  description: string;
  category: string;
  severity: "critical" | "high" | "medium" | "low";
  action: "block" | "log";
  variables: string;
  operator: string;
  pattern: string;
  sec_rule: string;
}

/** SecDefaultAction 作为首条指令记录（CRS 异常评分模式语义：block 继承为 pass 计分，显式 deny 才拦截） */
export const CRS_DEFAULT_ACTION_RULE: CrsRuleCandidate = {
  rule_id: 900001,
  sort_order: 0,
  name: "CRS Default Action (anomaly mode)",
  description: "ModSecurity 官方 modsecurity.conf-recommended 默认动作：CRS 以异常评分模式运行",
  category: "setup",
  severity: "low",
  action: "log",
  variables: "-",
  operator: "-",
  pattern: "",
  sec_rule: 'SecDefaultAction "phase:1,log,pass"\nSecDefaultAction "phase:2,log,pass"',
};

/** 同步和首次安装都需保留平台的评分模式指令。 */
export function withCrsDefaults(rules: CrsRuleCandidate[]) {
  const ids = new Set(rules.map(row => row.rule_id));
  if (ids.size !== rules.length || ids.has(CRS_DEFAULT_ACTION_RULE.rule_id)) {
    throw new Error("CRS 包含重复或保留的规则编号，已中止导入");
  }
  if (![901100, 901200, 949110].every(id => ids.has(id))) {
    throw new Error("CRS 缺少入站异常评分初始化或阻断规则，已中止导入");
  }
  return [CRS_DEFAULT_ACTION_RULE, ...rules];
}

export interface CrsSkipped {
  id: number;
  file: string;
  reason: string;
}

export interface CrsParseResult {
  rules: CrsRuleCandidate[];
  skipped: CrsSkipped[];
  dataFiles: { name: string; content: string }[];
}

// 收录文件与顺序（与 ModSecurity 标准加载顺序一致，决定同 phase 内执行顺序）
const INCLUDE_FILES = [
  "REQUEST-901-INITIALIZATION.conf",
  "REQUEST-913-SCANNER-DETECTION.conf",
  "REQUEST-920-PROTOCOL-ENFORCEMENT.conf",
  "REQUEST-930-APPLICATION-ATTACK-LFI.conf",
  "REQUEST-931-APPLICATION-ATTACK-RFI.conf",
  "REQUEST-932-APPLICATION-ATTACK-RCE.conf",
  "REQUEST-934-APPLICATION-ATTACK-GENERIC.conf",
  "REQUEST-941-APPLICATION-ATTACK-XSS.conf",
  "REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
  "REQUEST-949-BLOCKING-EVALUATION.conf",
];

export function validateCrsFiles(files: { name: string; content: string }[]) {
  const names = new Set(files.filter(file => file.content.trim()).map(file => file.name.split("/").pop()));
  const missing = INCLUDE_FILES.filter(name => !names.has(name));
  if (missing.length) throw new Error("CRS 规则包不完整，缺少 " + missing.join("、"));
}

// 引擎支持的操作符（小写）
const SUPPORTED_OPS = new Set([
  "@rx", "@pm", "@pmfromfile", "@contains", "@streq", "@beginswith", "@endswith",
  "@within", "@gt", "@ge", "@lt", "@le", "@eq", "@detectsqli", "@detectxss",
  "@ipmatch", "@validateurlencoding", "@unconditionalmatch", "@validatebyterange",
]);

// 引擎支持的 t: 转换（小写）
const SUPPORTED_T = new Set([
  "none", "lowercase", "urldecode", "urldecodeuni", "htmlentitydecode",
  "removewhitespace", "compresswhitespace", "removenulls", "jsdecode", "cmdline",
  "removecomments", "removecommentschar", "replacecomments",
  "normalizepath", "normalisepath", "normalizepathwin", "normalisepathwin",
  "trim", "trimleft", "trimright", "base64decode", "utf8tounicode",
  "cssdecode", "escapeseqdecode",
]);

const SEVERITY_MAP: Record<string, CrsRuleCandidate["severity"]> = {
  critical: "critical", "1": "critical",
  high: "high", "2": "high", error: "high",
  medium: "medium", "3": "medium", warning: "medium",
  low: "low", "4": "low", notice: "low",
};

interface LogicalLine {
  text: string;
  raw: string;
}

/** 预处理：续行合并、去注释/空行；raw 保留原始多行 */
function preprocess(text: string): LogicalLine[] {
  const rawLines = text.split(/\r?\n/);
  const entries: LogicalLine[] = [];
  let buffer = "";
  let rawBuffer: string[] = [];
  for (const raw of rawLines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      if (!buffer) continue;
      continue;
    }
    rawBuffer.push(raw);
    if (trimmed.endsWith("\\")) {
      buffer += trimmed.slice(0, -1) + " ";
      continue;
    }
    entries.push({ text: buffer + trimmed, raw: rawBuffer.join("\n") });
    buffer = "";
    rawBuffer = [];
  }
  if (buffer.trim()) entries.push({ text: buffer.trim(), raw: rawBuffer.join("\n") });
  return entries;
}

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

function unquote(v: string): string {
  const t = v.trim();
  return t.startsWith("'") && t.endsWith("'") && t.length >= 2 ? t.slice(1, -1) : t;
}

const unescape = (s: string) => s.replace(/\\(["\\])/g, "$1");

interface ParsedRule {
  isSecAction: boolean;
  variablesRaw: string;
  negated: boolean;
  operator: string;
  operatorArg: string;
  id: number;
  msg: string;
  severity: CrsRuleCandidate["severity"];
  action: "block" | "log";
  tags: string[];
  transforms: string[];
  setvars: string[];
  chain: boolean;
  phase: number;
  capture: boolean;
  skipAfter: string | null;
  hasCtl: boolean;
}

/** 解析单条逻辑行 → 规则对象（含兼容性检查所需全部字段） */
function parseLine(line: string): ParsedRule | null {
  const isSecAction = /^SecAction\b/i.test(line);
  const match = isSecAction
    ? line.match(/^SecAction\s+"((?:[^"\\]|\\.)*)"\s*$/i)
    : line.match(/^SecRule\s+(\S+)\s+"((?:[^"\\]|\\.)*)"(?:\s+"((?:[^"\\]|\\.)*)")?\s*$/i);
  if (!match) return null;

  let variablesRaw = "";
  let operatorRaw = "";
  let actionsRaw: string;
  if (isSecAction) {
    actionsRaw = unescape(match[1]);
  } else {
    variablesRaw = match[1];
    operatorRaw = unescape(match[2]);
    actionsRaw = unescape(match[3] ?? "");
  }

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

  const rule: ParsedRule = {
    isSecAction,
    variablesRaw,
    negated,
    operator,
    operatorArg,
    id: 0,
    msg: "",
    severity: "medium",
    action: "log",
    tags: [],
    transforms: [],
    setvars: [],
    chain: false,
    phase: 2,
    capture: false,
    skipAfter: null,
    hasCtl: false,
  };

  for (const part of splitActions(actionsRaw)) {
    const colonIdx = part.indexOf(":");
    const key = (colonIdx === -1 ? part : part.slice(0, colonIdx)).trim().toLowerCase();
    const value = colonIdx === -1 ? "" : unquote(part.slice(colonIdx + 1));
    switch (key) {
      case "id": rule.id = parseInt(value, 10) || 0; break;
      case "msg": rule.msg = value; break;
      case "severity": rule.severity = SEVERITY_MAP[value.toLowerCase()] ?? "medium"; break;
      case "deny": case "block": rule.action = "block"; break;
      case "pass": case "allow": rule.action = "log"; break;
      case "tag": rule.tags.push(value); break;
      case "t": rule.transforms.push(value.toLowerCase()); break;
      case "chain": rule.chain = true; break;
      case "phase": rule.phase = parseInt(value, 10) || 2; break;
      case "setvar": rule.setvars.push(value); break;
      case "capture": rule.capture = true; break;
      case "skipafter": rule.skipAfter = value; break;
      case "ctl": rule.hasCtl = true; break;
      default: break;
    }
  }
  return rule;
}

const CATEGORY_TAGS: [string, string][] = [
  ["attack-sqli", "sqli"], ["sqli", "sqli"],
  ["attack-xss", "xss"], ["xss", "xss"],
  ["attack-rce", "rce"], ["rce", "rce"], ["command-injection", "rce"],
  ["attack-lfi", "lfi"], ["lfi", "lfi"], ["path-traversal", "lfi"],
  ["attack-rfi", "rfi"], ["rfi", "rfi"],
  ["attack-injection-php", "rce"], ["attack-generic", "generic"],
  ["scanner", "scanner"],
  ["protocol-violation", "protocol"], ["protocol", "protocol"],
  ["anomaly-evaluation", "anomaly"], ["initialisation", "setup"], ["setup", "setup"],
];

function inferCategory(rule: ParsedRule): string {
  for (const tag of rule.tags) {
    const lower = tag.toLowerCase();
    for (const [key, cat] of CATEGORY_TAGS) {
      if (lower.includes(key)) return cat;
    }
  }
  return "custom";
}

/** 兼容性检查：返回 null 表示可收录，否则返回跳过原因；isHead=false 为链式续段（无 id 合法） */
function checkCompatible(rule: ParsedRule, dataFileNames: Set<string>, isHead = true): string | null {
  if (isHead && !rule.id) return "缺少 id";
  if (rule.id === 901001) return "crs-setup 部署检查规则，不适用";
  if (rule.hasCtl) return "含 ctl 动作";
  if (!rule.isSecAction) {
    if (/!/.test(rule.variablesRaw)) return "含 ! 排除变量";
    if (!SUPPORTED_OPS.has(rule.operator)) return `不支持的操作符 ${rule.operator}`;
    if (/%\{(?!tx\.)/i.test(rule.operatorArg)) return "操作符参数含非 TX 宏";
    if (rule.operator === "@pmfromfile") {
      const file = rule.operatorArg.trim();
      if (!dataFileNames.has(file)) return `pmFromFile 数据文件缺失 ${file}`;
    }
  }
  for (const t of rule.transforms) {
    if (!SUPPORTED_T.has(t)) return `不支持的转换 t:${t}`;
  }
  for (const sv of rule.setvars) {
    if (!/^tx\./i.test(sv.trim())) return "setvar 目标非 TX 集合";
    const value = sv.slice(sv.indexOf("=") + 1);
    if (/%\{(?!tx\.)/i.test(value)) return "setvar 值含非 TX 宏";
  }
  return null;
}

/**
 * 解析整个 CRS 规则目录（文件名 → 内容），version 用于生成描述文案。
 * dataFileNames：可用的 pmFromFile 词表文件名集合（本地已有 ∪ 本次包内）。
 */
export function parseCrsFiles(
  files: { name: string; content: string }[],
  version: string,
  extraDataFileNames: Set<string> = new Set(),
): CrsParseResult {
  const dataFiles = files
    .filter((f) => /(^|\/)rules\/[^/]+\.data$/.test(f.name))
    .map((f) => ({ name: f.name.split("/").pop()!, content: f.content }));
  const dataFileNames = new Set([...dataFiles.map((f) => f.name), ...extraDataFileNames]);

  const byName = new Map(files.map((f) => [f.name.split("/").pop()!, f.content]));

  const rules: CrsRuleCandidate[] = [];
  const skipped: CrsSkipped[] = [];
  let sortOrder = 10; // 0-9 预留给 SecDefaultAction
  let pendingMarker: string | null = null;

  for (const file of INCLUDE_FILES) {
    const content = byName.get(file);
    if (content == null) continue;
    const entries = preprocess(content);

    // 链式聚合：chain 头 + 续段存为同一条记录
    let chainGroup: { rule: ParsedRule; raw: string }[] | null = null;

    const flushChain = () => {
      if (!chainGroup) return;
      const head = chainGroup[0];
      const reason =
        chainGroup
          .map((r, i) => checkCompatible(r.rule, dataFileNames, i === 0))
          .find((r) => r !== null) ?? null;
      if (reason) {
        skipped.push({ id: head.rule.id, file, reason });
      } else {
        // 每条记录 = 规则原文（多行保留）+ 可选前缀 SecMarker
        const rawText =
          (pendingMarker ? pendingMarker + "\n" : "") + chainGroup.map((c) => c.raw).join("\n");
        pendingMarker = null;
        rules.push({
          rule_id: head.rule.id,
          sort_order: sortOrder++,
          name: (head.rule.msg || `CRS Rule ${head.rule.id}`).slice(0, 255),
          description: `OWASP CRS ${version} 官方原版规则（${file}）`,
          category: inferCategory(head.rule),
          severity: head.rule.severity,
          action: head.rule.action,
          variables: (head.rule.variablesRaw || "SecAction").slice(0, 255),
          operator: head.rule.operator,
          pattern: head.rule.operatorArg,
          sec_rule: rawText,
        });
      }
      chainGroup = null;
    };

    for (const entry of entries) {
      // SecMarker：并入下一条收录记录的原文前（保持执行锚点）
      const markerMatch = entry.text.match(/^SecMarker\s+"?([^"\s]+)"?\s*$/i);
      if (markerMatch) {
        flushChain();
        pendingMarker = entry.raw.trim();
        continue;
      }
      if (!/^SecRule\s/i.test(entry.text) && !/^SecAction\s/i.test(entry.text)) continue;
      const rule = parseLine(entry.text);
      if (!rule) {
        skipped.push({ id: 0, file, reason: `解析失败: ${entry.text.slice(0, 60)}` });
        continue;
      }
      if (rule.chain) {
        if (!chainGroup) chainGroup = [];
        chainGroup.push({ rule, raw: entry.raw });
      } else if (chainGroup) {
        chainGroup.push({ rule, raw: entry.raw });
        flushChain();
      } else {
        chainGroup = [{ rule, raw: entry.raw }];
        flushChain();
      }
    }
    flushChain();
  }

  return { rules, skipped, dataFiles };
}
