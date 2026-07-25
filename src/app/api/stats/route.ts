// 仪表盘统计聚合

import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ensureSeed } from "@/lib/waf/seed";
import { ok, fail } from "@/lib/api";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  try {
    await ensureSeed();
    const client = getSupabaseClient();

    const [appsRes, enabledAppsRes, rulesRes, enabledRulesRes] = await Promise.all([
      client.from("protected_apps").select("id", { count: "exact", head: true }),
      client
        .from("protected_apps")
        .select("id", { count: "exact", head: true })
        .eq("enabled", true),
      client.from("waf_rules").select("id", { count: "exact", head: true }),
      client.from("waf_rules").select("id", { count: "exact", head: true }).eq("enabled", true),
    ]);
    for (const res of [appsRes, enabledAppsRes, rulesRes, enabledRulesRes]) {
      if (res.error) throw new Error(`统计失败: ${res.error.message}`);
    }

    const now = Date.now();
    const dayMs = 24 * 3600 * 1000;
    const since7d = new Date(now - 7 * dayMs).toISOString();
    const since24h = new Date(now - dayMs).toISOString();

    // 24h 计数
    const [blocked24h, detected24h, passed24h] = await Promise.all([
      client
        .from("waf_logs")
        .select("id", { count: "exact", head: true })
        .eq("action", "blocked")
        .gte("created_at", since24h),
      client
        .from("waf_logs")
        .select("id", { count: "exact", head: true })
        .eq("action", "detected")
        .gte("created_at", since24h),
      client
        .from("waf_logs")
        .select("id", { count: "exact", head: true })
        .eq("action", "passed")
        .gte("created_at", since24h),
    ]);
    for (const res of [blocked24h, detected24h, passed24h]) {
      if (res.error) throw new Error(`24h 统计失败: ${res.error.message}`);
    }

    // 7 天趋势
    const { data: trendRows, error: trendError } = await client
      .from("waf_logs")
      .select("action, created_at")
      .gte("created_at", since7d)
      .limit(5000);
    if (trendError) throw new Error(`趋势统计失败: ${trendError.message}`);

    const trendMap = new Map<string, { blocked: number; detected: number; passed: number }>();
    for (let i = 6; i >= 0; i--) {
      const day = new Date(now - i * dayMs).toISOString().slice(0, 10);
      trendMap.set(day, { blocked: 0, detected: 0, passed: 0 });
    }
    for (const row of trendRows ?? []) {
      const day = String(row.created_at).slice(0, 10);
      const entry = trendMap.get(day);
      if (!entry) continue;
      if (row.action === "blocked") entry.blocked += 1;
      else if (row.action === "detected") entry.detected += 1;
      else entry.passed += 1;
    }
    const trend = Array.from(trendMap.entries()).map(([date, v]) => ({ date, ...v }));

    // 攻击分类分布
    const { data: catRows, error: catError } = await client
      .from("waf_logs")
      .select("category")
      .in("action", ["blocked", "detected"])
      .not("category", "is", null)
      .limit(5000);
    if (catError) throw new Error(`分类统计失败: ${catError.message}`);
    const catMap = new Map<string, number>();
    for (const row of catRows ?? []) {
      const cat = row.category as string;
      catMap.set(cat, (catMap.get(cat) ?? 0) + 1);
    }
    const categories = Array.from(catMap.entries())
      .map(([category, count]) => ({ category, count }))
      .sort((a, b) => b.count - a.count);

    // Top 攻击来源 IP
    const { data: ipRows, error: ipError } = await client
      .from("waf_logs")
      .select("client_ip")
      .in("action", ["blocked", "detected"])
      .not("client_ip", "is", null)
      .limit(5000);
    if (ipError) throw new Error(`IP 统计失败: ${ipError.message}`);
    const ipMap = new Map<string, number>();
    for (const row of ipRows ?? []) {
      const ip = row.client_ip as string;
      ipMap.set(ip, (ipMap.get(ip) ?? 0) + 1);
    }
    const topIps = Array.from(ipMap.entries())
      .map(([ip, count]) => ({ ip, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 8);

    // 最新拦截事件
    const { data: recent, error: recentError } = await client
      .from("waf_logs")
      .select("id, client_ip, method, uri, action, matched_rule_name, category, severity, created_at")
      .in("action", ["blocked", "detected"])
      .order("created_at", { ascending: false })
      .limit(8);
    if (recentError) throw new Error(`最新事件查询失败: ${recentError.message}`);

    return ok({
      totals: {
        apps: appsRes.count ?? 0,
        enabled_apps: enabledAppsRes.count ?? 0,
        rules: rulesRes.count ?? 0,
        enabled_rules: enabledRulesRes.count ?? 0,
        blocked_24h: blocked24h.count ?? 0,
        detected_24h: detected24h.count ?? 0,
        passed_24h: passed24h.count ?? 0,
      },
      trend,
      categories,
      top_ips: topIps,
      recent_events: recent ?? [],
    });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "统计失败", 500);
  }
}
