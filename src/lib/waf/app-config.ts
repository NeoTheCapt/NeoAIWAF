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

/** 新建、编辑和 AI 应用工具共用的可选字段校验。 */
export function normalizeAppFields(fields: Record<string, unknown>): string | null {
  if ("name" in fields) {
    if (typeof fields.name !== "string" || !fields.name.trim() || fields.name.trim().length > 128) {
      return "应用名称需为 1 到 128 个字符";
    }
    fields.name = fields.name.trim();
  }
  if ("upstream_url" in fields) {
    if (typeof fields.upstream_url !== "string" || !isUpstreamBase(fields.upstream_url.trim(), true)) {
      return "上游需为 HTTP(S) 基地址，不能含用户信息、查询参数或片段";
    }
    fields.upstream_url = fields.upstream_url.trim().replace(/\/+$/, "");
  }
  if ("domain" in fields && fields.domain !== null) {
    if (typeof fields.domain !== "string") return "业务域名格式不合法";
    const domain = fields.domain.trim().toLowerCase();
    if (domain && (domain.length > 255 || !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$/.test(domain)
      || domain.includes("..") || !URL.canParse(`http://${domain}`))) return "业务域名格式不合法";
    fields.domain = domain || null;
  }
  if ("mode" in fields && fields.mode !== "protection" && fields.mode !== "detection") {
    return "模式仅支持 protection / detection";
  }
  if ("enabled" in fields && typeof fields.enabled !== "boolean") return "应用启用状态无效";
  if (fields.description != null && typeof fields.description !== "string") return "应用描述格式无效";
  if (fields.rule_set_id != null && (typeof fields.rule_set_id !== "string" || !fields.rule_set_id.trim())) {
    return "规则集 ID 无效";
  }
  return null;
}
