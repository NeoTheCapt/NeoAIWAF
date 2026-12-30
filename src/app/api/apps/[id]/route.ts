// 受保护应用：更新 / 删除

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { triggerGatewayReload } from "@/lib/waf/reload";
import { serializeApp, validateGatewayConfig, validateAppTls } from "../serialize";
import { accessPatch, normalizeBasicAuth } from "../access-config";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

// 应用详情
export async function GET(_request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const db = getSupabaseClient();
    const { data, error } = await db.from("protected_apps").select("*").eq("id", id).maybeSingle();
    if (error) return fail(error.message, 500);
    if (!data) return fail("应用不存在", 404);
    const row = data as Record<string, unknown>;
    let ruleSetName: string | null = null;
    if (row.rule_set_id) {
      const { data: rs } = await db
        .from("rule_sets")
        .select("name")
        .eq("id", row.rule_set_id as string)
        .maybeSingle();
      ruleSetName = (rs?.name as string | undefined) ?? null;
    }
    return ok({ ...serializeApp(row), rule_set_name: ruleSetName });
  } catch (e) {
    return fail(e instanceof Error ? e.message : "查询失败", 500);
  }
}

export async function PATCH(request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const body = (await request.json().catch(() => null)) as Record<string, unknown>;
    if (!body || typeof body !== "object" || Array.isArray(body)) return fail("应用参数格式错误");
    const allowed = [
      "name",
      "domain",
      "upstream_url",
      "description",
      "enabled",
      "mode",
      "rule_set_id",
      "real_ip_header",
      "real_ip_custom_header",
      "ws_enabled",
      "host_mode",
      "custom_host",
      "upstream_timeout_sec",
      "max_body_kb",
      "tls_enabled",
      "tls_cert",
      "tls_key",
    ] as const;
    const patch: Record<string, unknown> = {};
    for (const key of allowed) {
      if (key in body) patch[key] = body[key];
    }
    const configError = validateGatewayConfig(patch);
    if (configError) return fail(configError);
    const access = accessPatch(body);
    if (typeof access === "string") return fail(access);
    Object.assign(patch, access);

    // 借用既有认证配置时，保存前检查版本，避免并发编辑时恢复已更换的配置。
    const client = getSupabaseClient();
    const checkTls = patch.tls_enabled === true || "tls_cert" in patch || "tls_key" in patch;
    let version: string | undefined;
    if (body.basic_auth !== undefined || checkTls) {
      const { data: current, error } = await client.from("protected_apps")
        .select("basic_auth, tls_enabled, tls_cert, tls_key, updated_at").eq("id", id).maybeSingle();
      if (error) return fail("读取应用配置失败", 500);
      if (!current) return fail("应用不存在", 404);
      version = current.updated_at;
      if (checkTls) {
        const tlsError = validateAppTls(patch, current);
        if (tlsError) return fail(tlsError);
      }
      if (body.basic_auth !== undefined) {
        const normalized = await normalizeBasicAuth(body.basic_auth, current.basic_auth);
        if (typeof normalized === "string") return fail(normalized);
        patch.basic_auth = normalized;
      }
    }
    // 关闭 HTTPS 时清空证书
    if (patch.tls_enabled === false) {
      patch.tls_cert = null;
      patch.tls_key = null;
    }
    if (Object.keys(patch).length === 0) return fail("没有可更新的字段");
    patch.updated_at = new Date().toISOString();

    const update = client.from("protected_apps").update(patch).eq("id", id);
    if (version) update.eq("updated_at", version);
    const { data, error } = await update.select().maybeSingle();
    if (error) return fail("更新应用失败", 500);
    if (!data && version) return fail("应用已变更或删除，请刷新后重试", 409);
    if (!data) return fail("应用不存在", 404);
    void triggerGatewayReload("应用更新");
    return ok(serializeApp(data as unknown as Record<string, unknown>));
  } catch (err) {
    return fail(err instanceof Error ? err.message : "更新失败", 500);
  }
}

export async function DELETE(_request: NextRequest, ctx: Ctx) {
  try {
    const { id } = await ctx.params;
    const client = getSupabaseClient();
    const { data, error } = await client
      .from("protected_apps")
      .delete()
      .eq("id", id)
      .select("id");
    if (error) throw new Error(`删除应用失败: ${error.message}`);
    if (!data || data.length === 0) return fail("应用不存在", 404);
    void triggerGatewayReload("应用删除");
    return ok({ deleted: true });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "删除失败", 500);
  }
}
