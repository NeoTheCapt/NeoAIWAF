// WAF 日志写入

import { getSupabaseClient } from "@/storage/database/supabase-client";
import type { LogAction } from "./types";
import type { GeoIpInfo } from "@/storage/database/shared/schema";
import { lookupGeoIp } from "./geoip";

export interface WafLogInput {
  appId: string | null;
  requestId: string;
  clientIp: string;
  method: string;
  uri: string;
  userAgent: string;
  action: LogAction;
  matchedRuleId?: number | null;
  matchedRuleName?: string | null;
  category?: string | null;
  severity?: string | null;
  matchedData?: string | null;
  statusCode?: number | null;
  latencyMs?: number | null;
  /** 按应用日志配置过滤后的请求头（null=未记录） */
  headers?: Record<string, string> | null;
  /** 按应用日志配置截断后的请求体（null=未记录） */
  requestBody?: string | null;
  /** GeoIP 解析结果 */
  geoip?: GeoIpInfo | null;
}

/** 写入日志；日志失败不阻断业务流量，仅输出错误 */
export async function writeWafLog(input: WafLogInput): Promise<void> {
  try {
    const client = getSupabaseClient();
    const { error } = await client.from("waf_logs").insert({
      app_id: input.appId,
      request_id: input.requestId,
      client_ip: input.clientIp,
      method: input.method,
      uri: input.uri.slice(0, 2000),
      user_agent: input.userAgent.slice(0, 500),
      action: input.action,
      matched_rule_id: input.matchedRuleId ?? null,
      matched_rule_name: input.matchedRuleName ?? null,
      category: input.category ?? null,
      severity: input.severity ?? null,
      matched_data: input.matchedData?.slice(0, 500) ?? null,
      status_code: input.statusCode ?? null,
      latency_ms: input.latencyMs ?? null,
      headers: input.headers ?? null,
      request_body: input.requestBody ?? null,
      geoip: input.geoip ?? lookupGeoIp(input.clientIp) ?? null,
    });
    if (error) {
      console.error(`[waf] 日志写入失败: ${error.message}`);
    }
  } catch (err) {
    console.error(`[waf] 日志写入异常: ${err instanceof Error ? err.message : String(err)}`);
  }
}
