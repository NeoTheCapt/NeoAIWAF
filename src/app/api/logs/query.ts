import { getSupabaseClient } from "@/storage/database/supabase-client";

export class LogFilterError extends Error {}

const CSV_FIELDS = "created_at, action, client_ip, method, uri, matched_rule_id, matched_rule_name, category, severity, status_code, latency_ms, user_agent, request_id";
const LIST_FIELDS = `id, app_id, matched_data, verdict, verdict_note, verdict_at, headers, request_body, geoip, ${CSV_FIELDS}` as const;

function selectList() {
  return getSupabaseClient().from("waf_logs").select(LIST_FIELDS, { count: "exact" });
}

function selectCsv() {
  return getSupabaseClient().from("waf_logs").select(CSV_FIELDS);
}

export function buildLogQuery(sp: URLSearchParams, mode: "list"): ReturnType<typeof selectList>;
export function buildLogQuery(sp: URLSearchParams, mode: "csv"): ReturnType<typeof selectCsv>;
export function buildLogQuery(sp: URLSearchParams, mode: "list" | "csv") {
  const from = sp.get("from");
  const to = sp.get("to");
  const start = from ? Date.parse(from) : undefined;
  const end = to ? Date.parse(to) : undefined;
  if (Number.isNaN(start) || Number.isNaN(end)) throw new LogFilterError("日志时间格式无效");
  if (start !== undefined && end !== undefined && start > end) {
    throw new LogFilterError("开始时间不能晚于结束时间");
  }

  const query = mode === "list" ? selectList() : selectCsv();
  const id = sp.get("id");
  const requestId = sp.get("request_id");
  const appId = sp.get("app_id");
  const action = sp.get("action");
  const category = sp.get("category");
  const severity = sp.get("severity");
  const ip = sp.get("ip");
  const q = sp.get("q");
  const verdict = sp.get("verdict");

  if (id) query.eq("id", id);
  if (requestId) query.eq("request_id", requestId);
  if (appId) query.eq("app_id", appId);
  if (action) query.eq("action", action);
  if (category) query.eq("category", category);
  if (severity) query.eq("severity", severity);
  if (ip) query.eq("client_ip", ip);
  if (verdict === "unmarked") query.is("verdict", null);
  else if (verdict) query.eq("verdict", verdict);
  if (q) {
    // 转义 LIKE 特殊字符，防止注入
    const escaped = q.replace(/[%_\\]/g, (ch) => `\\${ch}`);
    query.ilike("uri", `%${escaped}%`);
  }
  if (start !== undefined) query.gte("created_at", new Date(start).toISOString());
  if (end !== undefined) query.lte("created_at", new Date(end).toISOString());

  return query.order("created_at", { ascending: false }).order("id", { ascending: false });
}
