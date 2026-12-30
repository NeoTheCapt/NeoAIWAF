import type { AppLogConfig } from "./types";

// 旧应用可能没有配置这些头。应用只能增加脱敏项，不影响基础保护。
const protectedHeaders = new Set([
  "authorization", "cookie", "set-cookie", "proxy-authorization",
  "x-api-key", "x-session", "x-waf-internal-token",
]);

export function extraMaskHeaders(names: string[] = []) {
  return [...new Set(names.map(name => name.trim().toLowerCase())
    .filter(name => name && !protectedHeaders.has(name)))];
}

export function logHeaders(headers: Record<string, string> | null, config?: AppLogConfig | null) {
  if (!headers || config?.headers === "none") return null;
  const allow = config?.headers === "list"
    ? new Set((config.header_list ?? []).map(name => name.trim().toLowerCase())) : null;
  const extra = new Set(extraMaskHeaders(config?.mask_headers));
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    const name = key.toLowerCase();
    if ((allow && !allow.has(name)) || typeof value !== "string") continue;
    result[name] = protectedHeaders.has(name) || extra.has(name) ? "***" : value.slice(0, 1000);
  }
  return result;
}

/** 规则命中摘要也可能包含请求头或 Cookie 的值，历史日志读取时同样处理。 */
export function maskMatchedData(data: string | null, config?: AppLogConfig | null) {
  if (!data) return data;
  const match = /^(REQUEST_HEADERS|REQUEST_COOKIES):([^ ]+) => /i.exec(data);
  if (!match) return data;
  const name = match[2].toLowerCase();
  if (match[1].toUpperCase() === "REQUEST_COOKIES" || protectedHeaders.has(name)
    || config?.headers === "none" || extraMaskHeaders(config?.mask_headers).includes(name)
    || (config?.headers === "list" && !config.header_list?.some(key => key.trim().toLowerCase() === name))) {
    return match[0] + "***";
  }
  return data;
}
