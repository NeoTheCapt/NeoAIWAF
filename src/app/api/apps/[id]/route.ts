// 受保护应用：更新 / 删除

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { appDatabaseError, appIssueResponse, appValidation } from "../validation";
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
    const validation = appValidation();
    const configError = validateGatewayConfig(patch, validation.report);
    if (configError) return validation.reject(configError);
    const access = accessPatch(body, validation.report);
    if (typeof access === "string") return validation.reject(access);
    Object.assign(patch, access);

    // 需要依赖未提交字段时，核对实际生效的配置，并按同一版本条件更新。
    const client = getSupabaseClient();
    const checkTls = patch.tls_enabled === true || "tls_cert" in patch || "tls_key" in patch;
    const clearHost = patch.custom_host === null && patch.host_mode === undefined;
    const clearRealIp = patch.real_ip_custom_header === null && patch.real_ip_header === undefined;
    let version: string | undefined;
    if (body.basic_auth !== undefined || checkTls || clearHost || clearRealIp) {
      const { data: current, error } = await client.from("protected_apps")
        .select("basic_auth, tls_enabled, tls_cert, tls_key, host_mode, real_ip_header, updated_at").eq("id", id).maybeSingle();
      if (error) return fail("读取应用配置失败", 500);
      if (!current) return fail("应用不存在", 404);
      version = current.updated_at;
      if (clearHost && current.host_mode === "custom") {
        return appIssueResponse({ error: "customHostRequired" });
      }
      if (clearRealIp && current.real_ip_header === "custom") {
        return appIssueResponse({ error: "realIpRequired" });
      }
      if (checkTls) {
        const tlsError = validateAppTls(patch, current, validation.report);
        if (tlsError) return validation.reject(tlsError);
      }
      if (body.basic_auth !== undefined) {
        const normalized = await normalizeBasicAuth(body.basic_auth, current.basic_auth, validation.report);
        if (typeof normalized === "string") return validation.reject(normalized);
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
    if (error) return appDatabaseError(error);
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
