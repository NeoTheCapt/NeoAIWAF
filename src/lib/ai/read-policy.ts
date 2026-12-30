import { maskMatchedData } from "@/lib/waf/log-privacy";

// 只请求模型研判需要的列，避免把应用证书、认证配置或整份 HTTP 报文送入模型。
export const appColumns = "id, name, slug, domain, upstream_url, enabled, mode, rule_set_id, description, created_at";
export const appDetailColumns = `${appColumns}, updated_at, real_ip_header, real_ip_custom_header, ws_enabled, host_mode, custom_host, upstream_timeout_sec, max_body_kb, tls_enabled, ip_acl, log_config` as const;
export const logColumns = "id, created_at, client_ip, method, uri, action, category, severity, matched_rule_id, matched_rule_name, matched_data, status_code, verdict, verdict_note";
export const logDetailColumns = `${logColumns}, app_id, request_id, latency_ms, verdict_at, verdict_by` as const;
export const visibleSettings = [
  "engine_mode", "paranoia_level", "anomaly_threshold", "log_retention_days", "ai_audit_enabled",
  "chat_retention_days", "ai_max_tool_rounds", "ai_context_messages", "ai_max_tokens", "ai_temperature",
];

export function appLookupColumn(value: string) {
  return /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(value) ? "id" : "slug";
}

export function logForModel<T extends { matched_data: string | null }>(row: T) {
  return { ...row, matched_data: maskMatchedData(row.matched_data) };
}
