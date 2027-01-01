export const LOG_EXPORT_LIMIT = 5000;
export const LOG_CSV_HEADERS = [
  "时间", "动作", "客户端IP", "方法", "URI", "命中规则ID", "命中规则", "分类", "严重级别", "状态码", "耗时ms", "User-Agent", "请求ID",
] as const;

/** 控制台直接下载和 MCP 脱敏后再次导出的 CSV 使用相同转义规则。 */
export function csvField(value: unknown): string {
  let text = value == null ? "" : String(value);
  // 表格软件可能忽略前导空白再解释公式。已经转义的内容不重复加引号。
  if (/^\s*[=+\-@]/.test(text)) text = "'" + text;
  return /[",\r\n]/.test(text) ? '"' + text.replaceAll('"', '""') + '"' : text;
}
