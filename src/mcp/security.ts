/** 只有本模块和调用方显式构造的错误可返回给 MCP 客户端。 */
export class McpError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
  }
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

const forbiddenKeys = new Set(["__proto__", "constructor", "prototype"]);
const credentialName = /(?:password|passwd|passphrase|secret|authorization|cookies?|apikey|accesskey|privatekey|tlskey|licensekey|anonkey|xsession|sessiontoken|accesstoken|refreshtoken|idtoken|verificationcode|credential|bearer|token(?:hash)?$)/;

export function sensitiveKey(name: string): boolean {
  const key = name.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (["hasapikey", "haspassword", "hastlskey", "hastlscert"].includes(key)) return false;
  return credentialName.test(key) || ["session", "otp", "auth", "signature", "xauth", "authtoken"].includes(key);
}

// 此处处理嵌在日志、错误、模型文本中的认证信息。结构化字段另按字段名过滤。
const inlineSecrets = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi,
  /\beyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/g,
  /\b(?:Bearer\s+|Basic\s+(?!auth(?:entication)?\b))[^\s,"'<>]+/gi,
  /\b(?:sk-|sb_secret_)[a-zA-Z0-9_-]{10,}/g,
  /https?:\/\/[^/\s@]+@/gi,
  /(?:^|[^\w])(?:[a-z-]{1,64}-)?(?:authorization|cookie|set-cookie|x-session|x-api-key)\s*:\s*[^\r\n]+/gi,
  /(?:^|[^\w])(?:[\w-]{1,64}[_-])?(?:password|passwd|passphrase|api[_-]?key|secret|token|access[_-]?token|refresh[_-]?token|authorization|cookie|x-session|verification[_-]?code|otp)["']?\s*[:=]\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^&\s,;}]+)/gi,
];

function scrubText(text: string) {
  // 查询参数名可能经过百分号编码。避免把无关的 URI 或独立参数值当作可执行链接。
  text = text.replace(/([?&;])([^?#&;=\s]{1,256})=([^&#;\s]*)/g,
    (raw: string, delimiter: string, name: string) => {
      let key: string;
      try { key = decodeURIComponent(name); } catch { return delimiter + "[已脱敏]"; }
      return sensitiveKey(key) || /^(key|sig|code)$/i.test(key) ? delimiter + "[已脱敏]" : raw;
    });
  for (const pattern of inlineSecrets) text = text.replace(pattern, " [已脱敏]");
  return text;
}

export const maxInputBytes = 256 * 1024;

/** 先检查深度和危险键，再交给工具的严格 schema。错误不回显输入值。 */
export function validateInput(input: unknown, redactor?: Redactor): void {
  let count = 0;
  // 先用字符串的 UTF-8 字节数做快速下界检查，超大字段不进入正则及脱敏流程。
  let remaining = maxInputBytes;
  function scrub(value: string) {
    remaining -= Buffer.byteLength(value);
    if (remaining < 0) throw new McpError("工具参数超过 256 KiB 限制");
    return redactor ? redactor.text(value) : scrubText(value);
  }
  function check(value: unknown, path: string[]) {
    if (path.length > 16 || ++count > 10_000) throw new McpError("参数嵌套过深或字段过多");
    if (typeof value === "string" && scrub(value) !== value) {
      throw new McpError("请移除凭据或使用已配置的环境变量别名");
    }
    if (Array.isArray(value)) {
      for (const item of value) check(item, [...path, "[]"]);
    } else if (isRecord(value)) {
      const prototype = Object.getPrototypeOf(value);
      if (prototype !== Object.prototype && prototype !== null) throw new McpError("参数对象格式无效");
      for (const [key, child] of Object.entries(value)) {
        if (forbiddenKeys.has(key) || scrub(key) !== key || /[\u0000-\u001f]/.test(key)) {
          throw new McpError("参数字段名无效");
        }
        const reference = path.length === 0 && ["password_ref", "tls_key_ref", "license_key_ref"].includes(key)
          || key === "password_ref" && path.length === 3 && path[0] === "basic_auth" && path[1] === "users" && path[2] === "[]";
        const sandboxCookies = key === "cookies" && path.length === 1 && path[0] === "input";
        if (sensitiveKey(key) && !reference && !sandboxCookies) {
          throw new McpError("参数中禁止直接传入凭据，请使用专用引用字段");
        }
        check(child, [...path, key]);
      }
    }
  }
  check(input, []);
  if (Buffer.byteLength(JSON.stringify(input)) > maxInputBytes) throw new McpError("工具参数超过 256 KiB 限制");
}

/** 实例仅活在当前 stdio 连接内。已用的凭据即使出现在非标准字段、错误或摘要中也要移除。 */
export class Redactor {
  private readonly protectedValues = new Set<string>();
  private longestFirst: string[] = [];

  protect(value: string) {
    if (value.length >= 4 && !this.protectedValues.has(value)) {
      this.protectedValues.add(value);
      // 约束长时间运行时积累的已轮换凭据。
      if (this.protectedValues.size > 256) this.protectedValues.delete(this.protectedValues.values().next().value!);
      // 先匹配完整值，以免短值恰好是另一凭据的前缀而留下后半段。
      this.longestFirst = Array.from(this.protectedValues).sort((a, b) => b.length - a.length);
    }
    return value;
  }

  text(value: string): string {
    for (const secret of this.longestFirst) {
      if (value.includes(secret)) value = value.replaceAll(secret, "[已脱敏]");
    }
    return scrubText(value);
  }

  clean(value: unknown, depth = 0): unknown {
    if (depth > 20) return "[已省略]";
    if (typeof value === "string") return this.text(value);
    if (Array.isArray(value)) return value.map(item => this.clean(item, depth + 1));
    if (!isRecord(value)) return value;
    const safe: Record<string, unknown> = Object.create(null);
    for (const [key, item] of Object.entries(value)) {
      if (forbiddenKeys.has(key)) continue;
      const name = this.text(key);
      if (sensitiveKey(key) || key === "tls_cert" || (key.startsWith("has_") && sensitiveKey(key.slice(4)) && typeof item !== "boolean")) {
        safe[name] = "[已脱敏]";
      } else if (key === "request_body" && typeof item === "string" && item) {
        // 原始请求文本可能是表单、口令或不完整的 JSON。只展示可以逐字段脱敏的结构。
        try {
          const body: unknown = JSON.parse(item);
          safe[name] = isRecord(body) || Array.isArray(body) ? this.clean(body, depth + 1) : "[已省略]";
        } catch {
          safe[name] = "[已省略]";
        }
      } else {
        safe[name] = this.clean(item, depth + 1);
      }
    }
    return safe;
  }
}
