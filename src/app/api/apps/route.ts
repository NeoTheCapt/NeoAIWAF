// 受保护应用：列表 / 创建

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ensureSeed } from "@/lib/waf/seed";
import { ok, fail } from "@/lib/api";
import { triggerGatewayReload } from "@/lib/waf/reload";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  try {
    await ensureSeed();
    const client = getSupabaseClient();
    const { data: apps, error } = await client
      .from("protected_apps")
      .select("id, name, slug, domain, upstream_url, description, enabled, mode, rule_set_id, created_at, updated_at")
      .order("created_at", { ascending: true });
    if (error) throw new Error(`查询应用失败: ${error.message}`);

    const { data: sets, error: setError } = await client
      .from("rule_sets")
      .select("id, name, version");
    if (setError) throw new Error(`查询规则集失败: ${setError.message}`);
    const setMap = new Map((sets ?? []).map((s) => [s.id, s]));

    const items = (apps ?? []).map((a) => ({
      ...a,
      rule_set_name: a.rule_set_id ? (setMap.get(a.rule_set_id)?.name ?? null) : null,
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
      slug?: string;
      domain?: string | null;
      upstream_url?: string;
      description?: string;
      enabled?: boolean;
      mode?: string;
      rule_set_id?: string | null;
    };

    if (!body.name?.trim()) return fail("应用名称不能为空");
    if (!body.slug || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(body.slug)) {
      return fail("接入标识 slug 仅允许小写字母、数字与中划线");
    }
    if (!body.upstream_url || !/^https?:\/\/.+/.test(body.upstream_url)) {
      return fail("上游地址必须为 http(s):// 开头的合法 URL");
    }
    if (body.mode && !["protection", "detection"].includes(body.mode)) {
      return fail("模式仅支持 protection / detection");
    }
    if (body.domain && !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{2,5})?$/.test(body.domain)) {
      return fail("业务域名格式不合法（示例：shop.example.com）");
    }

    const client = getSupabaseClient();
    const { data, error } = await client
      .from("protected_apps")
      .insert({
        name: body.name.trim(),
        slug: body.slug,
        domain: body.domain?.trim().toLowerCase() || null,
        upstream_url: body.upstream_url.replace(/\/$/, ""),
        description: body.description ?? null,
        enabled: body.enabled ?? true,
        mode: body.mode ?? "protection",
        rule_set_id: body.rule_set_id ?? null,
      })
      .select()
      .single();
    if (error) {
      if (error.code === "23505") return fail(`接入标识 "${body.slug}" 已被占用`);
      throw new Error(`创建应用失败: ${error.message}`);
    }
    void triggerGatewayReload("应用创建");
    return ok(data);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "创建失败", 500);
  }
}
