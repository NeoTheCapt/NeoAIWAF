// SecRule 操作符与转换函数实现（ModSecurity 兼容子集）

import { readFileSync } from "node:fs";
import path from "node:path";

/** 转换函数：按顺序应用到目标值 */
export function applyTransformations(value: string, transforms: string[]): string {
  let result = value;
  for (const t of transforms) {
    switch (t) {
      case "none":
        break;
      case "lowercase":
        result = result.toLowerCase();
        break;
      case "urldecode":
      case "urldecodeuni":
        result = safeUrlDecode(result);
        break;
      case "htmlentitydecode":
        result = htmlEntityDecode(result);
        break;
      case "removewhitespace":
        result = result.replace(/\s+/g, "");
        break;
      case "compresswhitespace":
        result = result.replace(/[\t\n\r\f\v ]+/g, " ");
        break;
      case "removenulls":
        result = result.replace(/\0/g, "");
        break;
      case "jsdecode":
        result = jsDecode(result);
        break;
      case "cmdline":
        result = cmdLine(result);
        break;
      case "removecomments":
        result = removeComments(result);
        break;
      case "removecommentschar":
        result = removeCommentsChar(result);
        break;
      case "replacecomments":
        result = replaceComments(result);
        break;
      case "normalizepath":
      case "normalisepath":
        result = normalizePath(result);
        break;
      case "normalizepathwin":
      case "normalisepathwin":
        result = normalizePath(result.replace(/\\/g, "/"));
        break;
      case "trim":
        result = result.trim();
        break;
      case "trimleft":
        result = result.trimStart();
        break;
      case "trimright":
        result = result.trimEnd();
        break;
      case "base64decode":
        result = base64Decode(result);
        break;
      case "cssdecode":
        result = cssDecode(result);
        break;
      case "escapeseqdecode":
        result = escapeSeqDecode(result);
        break;
      case "utf8tounicode":
        break; // JS 字符串本身为 Unicode 码点，近似无操作
      default:
        break; // 未知转换忽略，保证规则可运行
    }
  }
  return result;
}

/** ModSecurity t:jsDecode：解码 JS 转义序列（\xNN \uNNNN \n \r \t \/ \\ 八进制） */
function jsDecode(value: string): string {
  return value.replace(
    /\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|([0-7]{1,3})|([\s\S]))/g,
    (_m, hex: string, uni: string, oct: string, ch: string) => {
      if (hex) return String.fromCharCode(parseInt(hex, 16));
      if (uni) return String.fromCharCode(parseInt(uni, 16));
      if (oct) return String.fromCharCode(parseInt(oct, 8));
      const escapes: Record<string, string> = {
        n: "\n", r: "\r", t: "\t", b: "\b", f: "\f", v: "\v", "0": "\0",
      };
      return escapes[ch] ?? ch;
    }
  );
}

/** ModSecurity t:cmdLine：对抗 Windows 命令行混淆（删引号/脱字符，分隔符转空格，小写） */
function cmdLine(value: string): string {
  let r = value.replace(/["'^]/g, "");
  r = r.replace(/[,;(){}\[\]]/g, " ");
  r = r.replace(/\s+/g, " ");
  return r.toLowerCase();
}

/** ModSecurity t:removeComments：删除注释内容（\/\* *\/、\/\/、--、#） */
function removeComments(value: string): string {
  return value
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/[^\n]*/g, "")
    .replace(/--[^\n]*/g, "")
    .replace(/#[^\n]*/g, "");
}

/** ModSecurity t:removeCommentsChar：仅删除注释标记字符本身 */
function removeCommentsChar(value: string): string {
  return value.replace(/\/\*|\*\/|\/\/|--|#/g, "");
}

/** ModSecurity t:replaceComments：注释替换为空格 */
function replaceComments(value: string): string {
  return value
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\/\/[^\n]*/g, " ")
    .replace(/--[^\n]*/g, " ")
    .replace(/#[^\n]*/g, " ");
}

/** ModSecurity t:cssDecode：CSS 转义解码（\hh 十六进制可带尾随空白、\c 转义任意字符） */
function cssDecode(value: string): string {
  return value.replace(/\\([0-9a-fA-F]{1,6}\s?|[\s\S])/g, (_m, esc: string) => {
    const hexMatch = esc.match(/^([0-9a-fA-F]{1,6})\s?$/);
    if (hexMatch) {
      const code = parseInt(hexMatch[1], 16);
      if (code === 0 || code > 0x10ffff) return "";
      try {
        return String.fromCodePoint(code);
      } catch {
        return "";
      }
    }
    return esc;
  });
}

/** ModSecurity t:escapeSeqDecode：C 风格转义序列解码（\n \r \t \xhh \0oo \\ 等） */
function escapeSeqDecode(value: string): string {
  return value.replace(
    /\\(x[0-9a-fA-F]{2}|0[0-7]{2}|[abfnrtv\\'"?]|[\s\S])/g,
    (_m, esc: string) => {
      if (esc.startsWith("x")) return String.fromCharCode(parseInt(esc.slice(1), 16));
      if (/^0[0-7]{2}$/.test(esc)) return String.fromCharCode(parseInt(esc.slice(1), 8));
      const map: Record<string, string> = {
        a: "\x07", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v",
        "\\": "\\", "'": "'", '"': '"', "?": "?",
      };
      return map[esc] ?? esc;
    }
  );
}

/** ModSecurity t:normalisePath：路径规范化（//、/./、../） */
function normalizePath(value: string): string {
  let r = value.replace(/\/{2,}/g, "/");
  const segments = r.split("/");
  const out: string[] = [];
  for (const seg of segments) {
    if (seg === ".") continue;
    if (seg === "..") {
      if (out.length > 0 && out[out.length - 1] !== "..") out.pop();
      else out.push("..");
      continue;
    }
    out.push(seg);
  }
  r = out.join("/");
  return r === "" ? "/" : r;
}

function base64Decode(value: string): string {
  try {
    return Buffer.from(value, "base64").toString("utf8");
  } catch {
    return value;
  }
}

/** @pmFromFile 词表缓存（文件内容 100% 来自 OWASP CRS 官方 .data 文件） */
const pmFileCache = new Map<string, string[]>();

function loadPmFile(fileName: string): string[] {
  const safe = fileName.replace(/[^a-zA-Z0-9._-]/g, "");
  const cached = pmFileCache.get(safe);
  if (cached) return cached;
  let phrases: string[] = [];
  try {
    const filePath = path.resolve(process.cwd(), "crs-data", safe);
    const raw = readFileSync(filePath, "utf8");
    phrases = raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("#"));
  } catch {
    phrases = [];
  }
  pmFileCache.set(safe, phrases);
  return phrases;
}

function safeUrlDecode(value: string): string {
  try {
    // 先处理 + 号（ModSecurity urlDecodeUni 会将 + 转为空格）
    return decodeURIComponent(value.replace(/\+/g, " "));
  } catch {
    return value;
  }
}

function htmlEntityDecode(value: string): string {
  return value
    .replace(/&#(\d+);?/g, (_, code: string) => String.fromCharCode(parseInt(code, 10)))
    .replace(/&#x([0-9a-fA-F]+);?/g, (_, code: string) =>
      String.fromCharCode(parseInt(code, 16))
    )
    .replace(/&quot;/g, '"')
    .replace(/&#039;|&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

export interface OperatorResult {
  matched: boolean;
  matchedValue?: string;
  /** @rx 捕获组（capture 动作时写入 TX:0-9） */
  groups?: string[];
}

function compileRegex(pattern: string): RegExp | null {
  try {
    return new RegExp(pattern);
  } catch {
    return null;
  }
}

/** libinjection 风格的 SQLi 启发式指纹 */
const SQLI_FINGERPRINTS: RegExp[] = [
  /(\bor\b|\band\b)\s+[\w'"()]+\s*(=|!=|<>|<|>|\blike\b|\brlike\b)/i,
  /('|")\s*(or|and)\s+\1?\w+\1?\s*(=|<|>)/i,
  /\bunion\b[\s/*]+(all[\s/*]+)?(distinct[\s/*]+)?select\b/i,
  /\bselect\b[\s/*]+[\w*,()]+[\s/*]+\bfrom\b/i,
  /\b(insert|update|delete|drop|truncate|alter|create)\b[\s/*]+(into|table|database)\b/i,
  /;\s*(drop|delete|insert|update|exec(ute)?|shutdown)\b/i,
  /\b(sleep|benchmark|pg_sleep|waitfor)\s*\(/i,
  /\b(exec(ute)?|xp_cmdshell|sp_executesql)\b/i,
  /(--|#|\/\*)\s*$/,
  /\binto\s+(out|dump)file\b/i,
  /\bload_file\s*\(/i,
  /\binformation_schema\b/i,
  /\bextractvalue\s*\(|\bupdatexml\s*\(/i,
  /\bconcat\s*\([^)]*\b(user|version|database)\s*\(/i,
];

/** XSS 启发式指纹 */
const XSS_FINGERPRINTS: RegExp[] = [
  /<\s*(script|iframe|object|embed|applet|meta|link|base|form)\b/i,
  /<\s*\w+[^>]*\bon\w+\s*=/i,
  /\b(alert|confirm|prompt)\s*\(/i,
  /javascript\s*:/i,
  /vbscript\s*:/i,
  /data\s*:\s*text\/html/i,
  /\b(document|window)\s*\.\s*(cookie|location|write)/i,
  /\b(eval|settimeout|setinterval)\s*\(\s*['"`]/i,
  /<\s*img[^>]+\bsrc\s*=\s*[^>]*\bonerror\s*=/i,
  /expression\s*\(/i,
  /fromcharcode/i,
];

function detectSQLi(value: string): boolean {
  let hits = 0;
  for (const fp of SQLI_FINGERPRINTS) {
    if (fp.test(value)) hits += 1;
    if (hits >= 1) return true;
  }
  return false;
}

function detectXSS(value: string): boolean {
  for (const fp of XSS_FINGERPRINTS) {
    if (fp.test(value)) return true;
  }
  return false;
}

function parsePhrases(arg: string): string[] {
  // @pm 支持空格分隔与引号包裹的短语
  const phrases: string[] = [];
  const regex = /"([^"]*)"|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(arg)) !== null) {
    const phrase = m[1] ?? m[2];
    if (phrase) phrases.push(phrase);
  }
  return phrases;
}

function ipInCidr(ip: string, cidr: string): boolean {
  const [base, bitsRaw] = cidr.split("/");
  const bits = parseInt(bitsRaw ?? "32", 10);
  const toInt = (v: string): number | null => {
    const parts = v.split(".").map((p) => parseInt(p, 10));
    if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
      return null;
    }
    return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  };
  const ipInt = toInt(ip);
  const baseInt = toInt(base);
  if (ipInt === null || baseInt === null) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

/** 执行操作符匹配 */
export function executeOperator(
  operator: string,
  arg: string,
  value: string
): OperatorResult {
  switch (operator) {
    case "@rx": {
      const regex = compileRegex(arg);
      if (!regex) return { matched: false };
      const m = value.match(regex);
      return m
        ? { matched: true, matchedValue: m[0], groups: m.slice(1) }
        : { matched: false };
    }
    case "@pmfromfile": {
      const lower = value.toLowerCase();
      for (const phrase of loadPmFile(arg)) {
        if (phrase && lower.includes(phrase.toLowerCase())) {
          return { matched: true, matchedValue: phrase };
        }
      }
      return { matched: false };
    }
    case "@pm": {
      const lower = value.toLowerCase();
      for (const phrase of parsePhrases(arg)) {
        if (lower.includes(phrase.toLowerCase())) {
          return { matched: true, matchedValue: phrase };
        }
      }
      return { matched: false };
    }
    case "@contains": {
      return value.includes(arg)
        ? { matched: true, matchedValue: arg }
        : { matched: false };
    }
    case "@beginswith": {
      return value.startsWith(arg)
        ? { matched: true, matchedValue: arg }
        : { matched: false };
    }
    case "@endswith": {
      return value.endsWith(arg)
        ? { matched: true, matchedValue: arg }
        : { matched: false };
    }
    case "@streq": {
      return value === arg ? { matched: true, matchedValue: value } : { matched: false };
    }
    case "@detectsqli": {
      return detectSQLi(value)
        ? { matched: true, matchedValue: value.slice(0, 120) }
        : { matched: false };
    }
    case "@detectxss": {
      return detectXSS(value)
        ? { matched: true, matchedValue: value.slice(0, 120) }
        : { matched: false };
    }
    case "@ipmatch": {
      const targets = arg.split(/[,\s]+/).filter(Boolean);
      for (const t of targets) {
        if (t.includes("/")) {
          if (ipInCidr(value, t)) return { matched: true, matchedValue: value };
        } else if (value === t) {
          return { matched: true, matchedValue: value };
        }
      }
      return { matched: false };
    }
    case "@validateurlencoding": {
      const invalid = /%(?![0-9a-fA-F]{2})/.test(value);
      return invalid ? { matched: true, matchedValue: value.slice(0, 120) } : { matched: false };
    }
    case "@eq":
    case "@gt":
    case "@ge":
    case "@lt":
    case "@le": {
      const num = parseFloat(value);
      const cmp = parseFloat(arg);
      if (Number.isNaN(num) || Number.isNaN(cmp)) return { matched: false };
      const ops: Record<string, boolean> = {
        "@eq": num === cmp,
        "@gt": num > cmp,
        "@ge": num >= cmp,
        "@lt": num < cmp,
        "@le": num <= cmp,
      };
      return ops[operator] ? { matched: true, matchedValue: value } : { matched: false };
    }
    case "@unconditionalmatch": {
      return { matched: true, matchedValue: value.slice(0, 120) };
    }
    case "@validatebyterange": {
      // 参数形如 "32,36,38,42-57" 或 "9,10,13,32-126"；值中存在不在允许集合的字节即命中
      const allowed = new Set<number>();
      for (const part of arg.split(/[,\s]+/).filter(Boolean)) {
        const rangeMatch = part.match(/^(\d+)-(\d+)$/);
        if (rangeMatch) {
          const lo = parseInt(rangeMatch[1], 10);
          const hi = parseInt(rangeMatch[2], 10);
          for (let b = lo; b <= hi && b <= 255; b++) allowed.add(b);
        } else {
          const b = parseInt(part, 10);
          if (!Number.isNaN(b)) allowed.add(b);
        }
      }
      // ModSecurity 校验的是原始请求字节；JavaScript charCodeAt 返回 UTF-16
      // code unit，会把正常的中文等非 ASCII 字符误判为 >255。
      for (const code of Buffer.from(value, "utf8")) {
        if (!allowed.has(code)) {
          return { matched: true, matchedValue: value.slice(0, 120) };
        }
      }
      return { matched: false };
    }
    default:
      return { matched: false };
  }
}

/** 引擎支持的操作符清单（用于校验与 AI 生成提示） */
export const SUPPORTED_OPERATORS = [
  "@rx",
  "@pm",
  "@pmFromFile",
  "@contains",
  "@beginsWith",
  "@endsWith",
  "@streq",
  "@detectSQLi",
  "@detectXSS",
  "@ipMatch",
  "@validateUrlEncoding",
  "@eq",
  "@gt",
  "@ge",
  "@lt",
  "@le",
];

export const SUPPORTED_VARIABLES = [
  "ARGS",
  "ARGS_NAMES",
  "REQUEST_URI",
  "REQUEST_FILENAME",
  "REQUEST_METHOD",
  "QUERY_STRING",
  "REQUEST_BODY",
  "REQUEST_HEADERS",
  "REQUEST_HEADERS:<name>",
  "REQUEST_COOKIES",
  "REQUEST_COOKIES:<name>",
  "REMOTE_ADDR",
];
