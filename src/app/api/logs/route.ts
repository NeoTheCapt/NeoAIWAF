// 日志查询：多条件过滤 + 分页

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export function buildLogQuery(sp: URLSearchParams) {
  const client = getSupabaseClient();
  let query = client.from("waf_logs").select(
    "id, app_id, request_id, client_ip, method, uri, user_agent, action, matched_rule_id, matched_rule_name, category, severity, matched_data, status_code, latency_ms, verdict, verdict_note, created_at",
    { count: "exact" }
  );

  const appId = sp.get("app_id");
  const action = sp.get("action");
  const category = sp.get("category");
  const severity = sp.get("severity");
  const ip = sp.get("ip");
  const q = sp.get("q");
  const verdict = sp.get("verdict");
  const from = sp.get("from");
  const to = sp.get("to");

  if (appId) query = query.eq("app_id", appId);
  if (action) query = query.eq("action", action);
  if (category) query = query.eq("category", category);
  if (severity) query = query.eq("severity", severity);
  if (ip) query = query.eq("client_ip", ip);
  if (verdict === "unmarked") query = query.is("verdict", null);
  else if (verdict) query = query.eq("verdict", verdict);
  if (q) query = query.ilike("uri", `%${q}%`);
  if (from) query = query.gte("created_at", new Date(from).toISOString());
  if (to) query = query.lte("created_at", new Date(to).toISOString());

  return query;
}

export async function GET(request: NextRequest) {
  try {
    const sp = request.nextUrl.searchParams;
    const page = Math.max(1, parseInt(sp.get("page") ?? "1", 10) || 1);
    const pageSize = Math.min(100, Math.max(1, parseInt(sp.get("page_size") ?? "20", 10) || 20));

    const { data, error, count } = await buildLogQuery(sp)
      .order("created_at", { ascending: false })
      .range((page - 1) * pageSize, page * pageSize - 1);
    if (error) throw new Error(`查询日志失败: ${error.message}`);
    return ok({ items: data ?? [], total: count ?? 0, page, page_size: pageSize });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "查询失败", 500);
  }
}
