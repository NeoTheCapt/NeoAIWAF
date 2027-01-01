import { appIssueMessage, type AppIssueCode } from "./app-issues";

/** 网关将请求路径附加到上游基地址。查询串、片段和用户信息不能作为基地址的一部分。 */
export function isUpstreamBase(value: string, allowPortPlaceholder = false): boolean {
  if (!/^https?:\/\/[^/]/i.test(value) || /[\s\\?#]/.test(value)) return false;
  const input = allowPortPlaceholder ? value.replace(/:\{PORT\}(?=\/|$)/, ":5000") : value;
  if (/[{}]/.test(input)) return false;
  try {
    const url = new URL(input);
    return !!url.hostname && !url.username && !url.password && url.port !== "0";
  } catch {
    return false;
  }
}

export function isAppHost(host: string): boolean {
  if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$/i.test(host) || host.includes("..")) return false;
  try {
    return !!new URL(`http://${host}`).hostname;
  } catch {
    return false;
  }
}

/** 前后端按表单顺序返回第一个需修改的字段，部分更新只校验提交的字段。 */
export function appFieldIssue(fields: Record<string, unknown>): AppIssueCode | null {
  if ("name" in fields) {
    if (typeof fields.name !== "string" || !fields.name.trim()) return "nameRequired";
    if (fields.name.trim().length > 128) return "nameInvalid";
  }
  if ("slug" in fields) {
    if (typeof fields.slug !== "string" || !fields.slug.trim()) return "slugRequired";
    if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(fields.slug)) return "slugInvalid";
  }
  if (fields.domain != null) {
    if (typeof fields.domain !== "string") return "domainInvalid";
    const domain = fields.domain.trim();
    if (domain && (domain.length > 255 || !isAppHost(domain))) return "domainInvalid";
  }
  if ("upstream_url" in fields) {
    if (typeof fields.upstream_url !== "string" || !fields.upstream_url.trim()) return "upstreamRequired";
    if (!isUpstreamBase(fields.upstream_url.trim(), true)) return "upstreamInvalid";
  }
  if (fields.rule_set_id != null && (typeof fields.rule_set_id !== "string" || !fields.rule_set_id.trim())) {
    return "ruleSetInvalid";
  }
  return null;
}

/** 新建、编辑和 AI 应用工具共用的可选字段校验。 */
export function normalizeAppFields(fields: Record<string, unknown>, report = appIssueMessage): string | null {
  const error = appFieldIssue(fields);
  if (error) return report(error);
  if (typeof fields.name === "string") fields.name = fields.name.trim();
  if (typeof fields.upstream_url === "string") fields.upstream_url = fields.upstream_url.trim().replace(/\/+$/, "");
  if (typeof fields.domain === "string") fields.domain = fields.domain.trim().toLowerCase() || null;
  if ("mode" in fields && fields.mode !== "protection" && fields.mode !== "detection") {
    return report("modeInvalid");
  }
  if ("enabled" in fields && typeof fields.enabled !== "boolean") return "应用启用状态无效";
  if (fields.description != null && typeof fields.description !== "string") return report("descriptionInvalid");
  return null;
}
