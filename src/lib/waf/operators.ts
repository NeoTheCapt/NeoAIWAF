// SecRule 操作符与转换函数实现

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
        result = result.replace(/\s+/g, " ");
        break;
      default:
        break;
    }
  }
  return result;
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
      return m ? { matched: true, matchedValue: m[0] } : { matched: false };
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
    default:
      return { matched: false };
  }
}

/** 引擎支持的操作符清单（用于校验与 AI 生成提示） */
export const SUPPORTED_OPERATORS = [
  "@rx",
  "@pm",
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
