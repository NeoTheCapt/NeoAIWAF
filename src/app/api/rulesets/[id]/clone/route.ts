// 规则集版本克隆：复制规则集及其全部规则为新版本

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

export async function POST(request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const body = (await request.json().catch(() => ({}))) as { version?: string };
    const client = getSupabaseClient();

    const { data: source, error: sourceError } = await client
      .from("rule_sets")
      .select("id, name, version, source, description")
      .eq("id", id)
      .maybeSingle();
    if (sourceError) throw new Error(`查询规则集失败: ${sourceError.message}`);
    if (!source) return fail("规则集不存在", 404);

    const { data: newSet, error: setError } = await client
      .from("rule_sets")
      .insert({
        name: source.name,
        version: body.version?.trim() || bumpVersion(source.version),
        source: source.source,
        description: source.description,
        status: "draft",
        is_default: false,
      })
      .select()
      .single();
    if (setError) throw new Error(`创建新版本失败: ${setError.message}`);

    const { data: rules, error: rulesError } = await client
      .from("waf_rules")
      .select(
        "rule_id, name, description, category, severity, action, enabled, variables, operator, pattern, sec_rule"
      )
      .eq("rule_set_id", id)
      .limit(2000);
    if (rulesError) throw new Error(`读取源规则失败: ${rulesError.message}`);

    if (rules && rules.length > 0) {
      const rows = rules.map((r) => ({ ...r, rule_set_id: newSet.id }));
      const { error: insertError } = await client.from("waf_rules").insert(rows);
      if (insertError) throw new Error(`复制规则失败: ${insertError.message}`);
    }

    return ok({ ...newSet, rule_count: rules?.length ?? 0 });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "克隆失败", 500);
  }
}

function bumpVersion(version: string): string {
  const parts = version.split(".").map((p) => parseInt(p, 10));
  if (parts.length !== 3 || parts.some((p) => Number.isNaN(p))) return `${version}-copy`;
  parts[2] += 1;
  return parts.join(".");
}
