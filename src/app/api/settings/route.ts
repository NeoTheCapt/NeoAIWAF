// 平台配置读取与更新

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ensureSeed } from "@/lib/waf/seed";
import { ok, fail } from "@/lib/api";
import { invalidateSettingsCache } from "@/lib/waf/store";
import { triggerGatewayReload } from "@/lib/waf/reload";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const EDITABLE_KEYS = new Set([
  "engine_mode",
  "paranoia_level",
  "anomaly_threshold",
  "ai_audit_enabled",
  "log_retention_days",
  "chat_retention_days",
]);

export async function GET() {
  try {
    await ensureSeed();
    const client = getSupabaseClient();
    const { data, error } = await client.from("waf_settings").select("key, value, updated_at");
    if (error) throw new Error(`读取配置失败: ${error.message}`);
    const settings: Record<string, unknown> = {};
    for (const row of data ?? []) {
      settings[row.key] = row.value;
    }
    return ok({ settings });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "读取失败", 500);
  }
}

export async function PUT(request: NextRequest) {
  try {
    const body = (await request.json()) as { key?: string; value?: unknown };
    if (!body.key || !EDITABLE_KEYS.has(body.key)) {
      return fail(`配置项不可编辑，允许: ${Array.from(EDITABLE_KEYS).join(", ")}`);
    }
    const client = getSupabaseClient();
    const { data, error } = await client
      .from("waf_settings")
      .upsert(
        { key: body.key, value: body.value as never, updated_at: new Date().toISOString() },
        { onConflict: "key" }
      )
      .select()
      .maybeSingle();
    if (error) throw new Error(`更新配置失败: ${error.message}`);
    invalidateSettingsCache();
    void triggerGatewayReload("平台设置更新");
    return ok(data);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "更新失败", 500);
  }
}
