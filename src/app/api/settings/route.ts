// 平台配置读取与更新

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ensureSeed } from "@/lib/waf/seed";
import { ok, fail } from "@/lib/api";
import { parseSettingsUpdate } from "@/lib/waf/settings-form";
import { isGuardFail, requireAdmin } from "@/lib/auth/guard";
import { invalidateSettingsCache, loadWafSettings } from "@/lib/waf/store";
import { triggerGatewayReload } from "@/lib/waf/reload";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  try {
    if (request.nextUrl.searchParams.get("scope") === "features") {
      const { aiAuditEnabled } = await loadWafSettings();
      return ok({ aiAuditEnabled });
    }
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
  const body: unknown = await request.json().catch(() => null);
  let update: ReturnType<typeof parseSettingsUpdate>;
  try {
    update = parseSettingsUpdate(body);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "配置格式错误");
  }
  try {
    if (update.adminOnly) {
      const guard = await requireAdmin(request);
      if (isGuardFail(guard)) return guard.response;
    }
    const updated_at = new Date().toISOString();
    const rows = update.rows.map(row => ({ ...row, updated_at }));
    const { data, error } = await getSupabaseClient()
      .from("waf_settings")
      .upsert(rows, { onConflict: "key" })
      .select();
    if (error) throw new Error(`更新配置失败: ${error.message}`);
    invalidateSettingsCache();
    void triggerGatewayReload("平台设置更新");
    return ok(update.batch ? data : data?.[0]);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "更新失败", 500);
  }
}
