import { McpError } from "./security";

export type Environment = Readonly<Record<string, string | undefined>>;

/** 只信任启动进程的配置。严禁由工具参数或重定向替换控制台和身份服务地址。 */
export function trustedBase(value: string | undefined, field: string): string {
  const invalid = new McpError(field + " 必须为 HTTPS 基地址（本机回环可用 HTTP），可包含挂载前缀");
  if (!value || !/^https?:\/\/[^/?#]+(?:\/[A-Za-z0-9_.-]+)*\/?$/.test(value)
    || /[@\\\s%]/.test(value) || /\/\.{1,2}(?:\/|$)/.test(value)) throw invalid;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw invalid;
  }
  const local = /^http:\/\/(?:127\.0\.0\.1|\[::1\]|localhost)(?::\d+)?(?:\/|$)/i.test(value);
  if (!url.hostname || url.username || url.password || url.port === "0" || (url.protocol !== "https:" && !local)) {
    throw invalid;
  }
  return url.href.replace(/\/$/, "");
}

export type Login = { mode: "session"; session: string } | {
  mode: "password"; email: string; password: string; authUrl: string;
};

export interface Config {
  base: string;
  login: Login;
  write: boolean;
  tools?: ReadonlySet<string>;
  reference: (kind: ReferenceKind, alias: string, optional?: boolean) => string | undefined;
}

type ReferenceKind = "USER_PASSWORD" | "BASIC_PASSWORD" | "LLM_URL" | "LLM_KEY"
  | "TLS_CERT" | "TLS_KEY" | "GEOIP_LICENSE" | "GEOIP_FILE" | "REQUEST_HEADER";

export const aliasPattern = /^[A-Z][A-Z0-9_]{0,47}$/;

export function readConfig(env: Environment): Config {
  const base = trustedBase(env.NEOAIWAF_URL, "NEOAIWAF_URL");
  const session = env.NEOAIWAF_SESSION;
  const email = env.NEOAIWAF_EMAIL;
  const password = env.NEOAIWAF_PASSWORD;
  let login: Login;
  if (session && !email && !password && /^[\x21-\x7e]+$/.test(session)) {
    login = { mode: "session", session };
  } else if (!session && email?.trim() && password) {
    const authUrl = trustedBase(env.NEOAIWAF_SUPABASE_URL, "NEOAIWAF_SUPABASE_URL");
    login = { mode: "password", authUrl, email: email.trim(), password };
  } else {
    throw new McpError("请配置 NEOAIWAF_SESSION 或一组独立的 NeoAIWAF 登录环境变量，两种方式不能混用");
  }
  const write = env.NEOAIWAF_MCP_WRITE ?? "false";
  if (write !== "true" && write !== "false") throw new McpError("NEOAIWAF_MCP_WRITE 只能为 true 或 false");
  const tools = env.NEOAIWAF_MCP_TOOLS?.split(",").map(value => value.trim());
  return {
    base,
    login,
    write: write === "true",
    tools: tools && new Set(tools),
    reference(kind, alias, optional) {
      if (!aliasPattern.test(alias)) throw new McpError("引用别名格式错误");
      const value = env["NEOAIWAF_MCP_" + kind + "_" + alias];
      if (!value && !optional) throw new McpError("请检查 NEOAIWAF_MCP_" + kind + " 对应的环境变量别名");
      return value || undefined;
    },
  };
}
