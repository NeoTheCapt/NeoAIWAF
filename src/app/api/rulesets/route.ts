// 规则集：列表（含规则统计）/ 创建

import { readPages } from "@/storage/database/pages";
import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ensureSeed } from "@/lib/waf/seed";
import { ok, fail } from "@/lib/api";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  try {
    await ensureSeed();
    const client = getSupabaseClient();
    const [sets, rules, apps] = await Promise.all([
      readPages("查询规则集", (from, to) => client.from("rule_sets")
        .select("id, name, version, source, description, status, is_default, created_at, updated_at", from === 0 ? { count: "exact" } : {})
        .order("created_at").order("id").range(from, to)),
      readPages("统计规则", (from, to) => client.from("waf_rules")
        .select("rule_set_id, enabled", from === 0 ? { count: "exact" } : {})
        .order("rule_set_id").order("rule_id").range(from, to)),
      readPages("统计绑定应用", (from, to) => client.from("protected_apps")
        .select("rule_set_id", from === 0 ? { count: "exact" } : {})
        .order("id").range(from, to)),
    ]);

    const stats = new Map<string, { total: number; enabled: number }>();
    for (const r of rules) {
      const entry = stats.get(r.rule_set_id) ?? { total: 0, enabled: 0 };
      entry.total += 1;
      if (r.enabled) entry.enabled += 1;
      stats.set(r.rule_set_id, entry);
    }

    // 绑定应用数（protected_apps 无 FK，两步查询后内存聚合）
    const boundCount = new Map<string, number>();
    for (const a of apps) {
      if (!a.rule_set_id) continue;
      boundCount.set(a.rule_set_id, (boundCount.get(a.rule_set_id) ?? 0) + 1);
    }

    const items = sets.map((s) => ({
      ...s,
      rule_count: stats.get(s.id)?.total ?? 0,
      enabled_rule_count: stats.get(s.id)?.enabled ?? 0,
      bound_app_count: boundCount.get(s.id) ?? 0,
    }));
    return ok({ items });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "查询失败", 500);
  }
}

export async function POST(request: NextRequest) {
  try {
    await ensureSeed();
    const body = (await request.json()) as {
      name?: string;
      version?: string;
      description?: string;
      status?: string;
    };
    if (!body.name?.trim()) return fail("规则集名称不能为空");

    const client = getSupabaseClient();
    const { data, error } = await client
      .from("rule_sets")
      .insert({
        name: body.name.trim(),
        version: body.version?.trim() || "1.0.0",
        source: "custom",
        description: body.description ?? null,
        status: body.status === "active" ? "active" : "draft",
      })
      .select()
      .single();
    if (error) throw new Error(`创建规则集失败: ${error.message}`);
    return ok(data);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "创建失败", 500);
  }
}
