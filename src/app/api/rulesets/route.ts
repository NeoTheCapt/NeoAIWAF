// 规则集：列表（含规则统计）/ 创建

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
    const { data: sets, error } = await client
      .from("rule_sets")
      .select("id, name, version, source, description, status, is_default, created_at, updated_at")
      .order("created_at", { ascending: true });
    if (error) throw new Error(`查询规则集失败: ${error.message}`);

    const { data: rules, error: rulesError } = await client
      .from("waf_rules")
      .select("rule_set_id, enabled")
      .limit(5000);
    if (rulesError) throw new Error(`统计规则失败: ${rulesError.message}`);

    const stats = new Map<string, { total: number; enabled: number }>();
    for (const r of rules ?? []) {
      const entry = stats.get(r.rule_set_id) ?? { total: 0, enabled: 0 };
      entry.total += 1;
      if (r.enabled) entry.enabled += 1;
      stats.set(r.rule_set_id, entry);
    }

    // 绑定应用数（protected_apps 无 FK，两步查询后内存聚合）
    const { data: apps, error: appsError } = await client
      .from("protected_apps")
      .select("id, rule_set_id");
    if (appsError) throw new Error(`统计绑定应用失败: ${appsError.message}`);
    const boundCount = new Map<string, number>();
    for (const a of apps ?? []) {
      if (!a.rule_set_id) continue;
      boundCount.set(a.rule_set_id, (boundCount.get(a.rule_set_id) ?? 0) + 1);
    }

    const items = (sets ?? []).map((s) => ({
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
