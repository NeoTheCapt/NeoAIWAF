// 仪表盘统计聚合

import { getSupabaseClient } from "@/storage/database/supabase-client";
import { parseEngineMode } from "@/lib/waf/mode";
import { ensureSeed } from "@/lib/waf/seed";
import { attackRankings, createTrafficStats } from "./aggregate";
import { ok, fail } from "@/lib/api";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const trafficStats = createTrafficStats();

export async function GET() {
  try {
    await ensureSeed();
    const client = getSupabaseClient();

    const now = Date.now();
    const until = new Date(now).toISOString();
    const countOptions = { count: "exact", head: true } as const;
    const [appsRes, enabledAppsRes, rulesRes, enabledRulesRes, mode, recent] = await Promise.all([
      client.from("protected_apps").select("id", countOptions),
      client.from("protected_apps").select("id", countOptions).eq("enabled", true),
      client.from("waf_rules").select("id", countOptions),
      client.from("waf_rules").select("id", countOptions).eq("enabled", true),
      client.from("waf_settings").select("value").eq("key", "engine_mode").maybeSingle(),
      client.from("waf_logs")
        .select("id, client_ip, method, uri, action, matched_rule_name, category, severity, created_at")
        .in("action", ["blocked", "detected"])
        .lt("created_at", until)
        .order("created_at", { ascending: false })
        .order("id", { ascending: false })
        .limit(8),
    ]);
    for (const res of [appsRes, enabledAppsRes, rulesRes, enabledRulesRes, mode, recent]) {
      if (res.error) throw new Error(`统计失败: ${res.error.message}`);
    }

    const [{ trend, lastDay }, rankings] = await Promise.all([
      trafficStats(now, async (action, start, end) => {
        const { count, error } = await client.from("waf_logs")
          .select("id", countOptions)
          .eq("action", action)
          .gte("created_at", start)
          .lt("created_at", end);
        if (error || count === null) throw new Error(`流量统计失败: ${error?.message ?? "缺少计数"}`);
        return count;
      }),
      attackRankings(async (offset, size) => {
        const { data, error, status } = await client.from("waf_logs")
          .select("category, client_ip")
          .in("action", ["blocked", "detected"])
          .lt("created_at", until)
          .order("created_at", { ascending: false })
          .order("id", { ascending: false })
          .range(offset, offset + size - 1);
        if (status === 416 && offset > 0) return [];
        if (error) throw new Error(`攻击统计失败: ${error.message}`);
        return data ?? [];
      }),
    ]);

    return ok({
      engine_mode: parseEngineMode(mode.data?.value) ?? "on",
      totals: {
        apps: appsRes.count ?? 0,
        enabled_apps: enabledAppsRes.count ?? 0,
        rules: rulesRes.count ?? 0,
        enabled_rules: enabledRulesRes.count ?? 0,
        blocked_24h: lastDay.blocked,
        detected_24h: lastDay.detected,
        passed_24h: lastDay.passed,
      },
      trend,
      ...rankings,
      recent_events: recent.data ?? [],
    });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "统计失败", 500);
  }
}
