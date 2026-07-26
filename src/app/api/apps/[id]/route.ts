// 受保护应用：更新 / 删除

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { triggerGatewayReload } from "@/lib/waf/reload";
import { serializeApp, validateGatewayConfig } from "../serialize";
import {
  normalizeBasicAuth,
  normalizeHeaderOps as normalizeHeaderOpsInput,
  normalizeIpAcl,
  normalizeLogConfig,
  normalizeMaintenance,
} from "../access-config";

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
    const body = (await request.json()) as Record<string, unknown>;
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
    if (patch.mode && !["protection", "detection"].includes(patch.mode as string)) {
      return fail("模式仅支持 protection / detection");
    }
    if (patch.domain && !/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{2,5})?$/.test(patch.domain as string)) {
      return fail("业务域名格式不合法（示例：shop.example.com）");
    }
    if (typeof patch.domain === "string") {
      patch.domain = patch.domain.trim().toLowerCase() || null;
    }
    const configError = validateGatewayConfig(patch);
    if (configError) return fail(configError);
    // 访问控制/日志配置归一化（独立字段，不随 allowed 透传）
    delete patch.log_config;
    delete patch.ip_acl;
    delete patch.maintenance;
    delete patch.header_ops;
    delete patch.basic_auth;
    if (body.log_config !== undefined) {
      const normalized = normalizeLogConfig(body.log_config);
      if (typeof normalized === "string") return fail(normalized);
      patch.log_config = normalized;
    }
    if (body.ip_acl !== undefined) {
      const normalized = normalizeIpAcl(body.ip_acl);
      if (typeof normalized === "string") return fail(normalized);
      patch.ip_acl = normalized;
    }
    if (body.maintenance !== undefined) {
      patch.maintenance = normalizeMaintenance(body.maintenance);
    }
    if (body.header_ops !== undefined) {
      const normalized = normalizeHeaderOpsInput(body.header_ops);
      if (typeof normalized === "string") return fail(normalized);
      patch.header_ops = normalized;
    }
    if (body.basic_auth !== undefined) {
      // 需要当前值以保留未改密码用户的哈希
      const { data: currentRow } = await getSupabaseClient()
        .from("protected_apps")
        .select("basic_auth")
        .eq("id", id)
        .maybeSingle();
      const normalized = await normalizeBasicAuth(body.basic_auth, currentRow?.basic_auth);
      if (typeof normalized === "string") return fail(normalized);
      patch.basic_auth = normalized;
    }
    // 证书/私钥留空表示保持不变
    if (typeof patch.tls_key === "string" && patch.tls_key.trim() === "") delete patch.tls_key;
    if (typeof patch.tls_cert === "string" && patch.tls_cert.trim() === "") delete patch.tls_cert;
    // 关闭 HTTPS 时清空证书
    if (patch.tls_enabled === false) {
      patch.tls_cert = null;
      patch.tls_key = null;
    }
    if (Object.keys(patch).length === 0) return fail("没有可更新的字段");
    patch.updated_at = new Date().toISOString();

    const client = getSupabaseClient();
    const { data, error } = await client
      .from("protected_apps")
      .update(patch)
      .eq("id", id)
      .select()
      .maybeSingle();
    if (error) throw new Error(`更新应用失败: ${error.message}`);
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
