import type { getSupabaseClient } from "@/storage/database/supabase-client";

export function auditWindow(hours: number, now = Date.now()) {
  return {
    since: new Date(now - hours * 3_600_000).toISOString(),
    until: new Date(now).toISOString(),
  };
}

export async function auditCounts(
  client: ReturnType<typeof getSupabaseClient>,
  window: ReturnType<typeof auditWindow>,
) {
  async function count(action: "blocked" | "detected") {
    const { count, error } = await client.from("waf_logs")
      .select("id", { count: "exact", head: true })
      .eq("action", action)
      .gte("created_at", window.since)
      .lt("created_at", window.until);
    if (error || count === null) throw new Error(`审计事件统计失败：${error?.message ?? "缺少计数"}`);
    return count;
  }
  const [blocked, detected] = await Promise.all([count("blocked"), count("detected")]);
  return { ...window, blocked, detected, event_count: blocked + detected };
}
