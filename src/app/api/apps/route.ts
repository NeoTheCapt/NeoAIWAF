// 受保护应用：列表 / 创建

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ensureSeed } from "@/lib/waf/seed";
import { ok, fail } from "@/lib/api";
import { triggerGatewayReload } from "@/lib/waf/reload";
import { serializeApp, validateGatewayConfig } from "./serialize";
import {
  normalizeBasicAuth,
  normalizeHeaderOps as normalizeHeaderOpsInput,
  normalizeIpAcl,
  normalizeLogConfig,
  normalizeMaintenance,
} from "./access-config";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  try {
    await ensureSeed();
    const client = getSupabaseClient();
    const { data: apps, error } = await client
      .from("protected_apps")
      .select(
        "id, name, slug, domain, upstream_url, description, enabled, mode, rule_set_id, created_at, updated_at, real_ip_header, real_ip_custom_header, ws_enabled, host_mode, custom_host, upstream_timeout_sec, max_body_kb, tls_enabled, tls_cert, tls_key, log_config, basic_auth, ip_acl, maintenance, header_ops",
      )
      .order("created_at", { ascending: true });
    if (error) throw new Error(`查询应用失败: ${error.message}`);

    const { data: sets, error: setError } = await client
      .from("rule_sets")
      .select("id, name, version");
    if (setError) throw new Error(`查询规则集失败: ${setError.message}`);
    const setMap = new Map((sets ?? []).map((s) => [s.id, s]));

    const items = (apps ?? []).map((a) => ({
      ...serializeApp(a as unknown as Record<string, unknown>),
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
      real_ip_header?: string;
      real_ip_custom_header?: string | null;
      ws_enabled?: boolean;
      host_mode?: string;
      custom_host?: string | null;
      upstream_timeout_sec?: number;
      max_body_kb?: number;
      tls_enabled?: boolean;
      tls_cert?: string | null;
      tls_key?: string | null;
      log_config?: unknown;
      ip_acl?: unknown;
      maintenance?: unknown;
      header_ops?: unknown;
      basic_auth?: unknown;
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
    const configError = validateGatewayConfig(body);
    if (configError) return fail(configError);
    if (body.tls_enabled && (!body.tls_cert?.trim() || !body.tls_key?.trim())) {
      return fail("启用 HTTPS 证书时须同时提供证书与私钥（PEM）");
    }
    // 访问控制/日志配置（可选，归一化；Basic Auth 新建时密码必填）
    const normalizedLogConfig = body.log_config !== undefined ? normalizeLogConfig(body.log_config) : undefined;
    if (typeof normalizedLogConfig === "string") return fail(normalizedLogConfig);
    const normalizedIpAcl = body.ip_acl !== undefined ? normalizeIpAcl(body.ip_acl) : undefined;
    if (typeof normalizedIpAcl === "string") return fail(normalizedIpAcl);
    const normalizedMaintenance = body.maintenance !== undefined ? normalizeMaintenance(body.maintenance) : undefined;
    const normalizedHeaderOps = body.header_ops !== undefined ? normalizeHeaderOpsInput(body.header_ops) : undefined;
    if (typeof normalizedHeaderOps === "string") return fail(normalizedHeaderOps);
    const normalizedBasicAuth = body.basic_auth !== undefined ? await normalizeBasicAuth(body.basic_auth, null) : undefined;
    if (typeof normalizedBasicAuth === "string") return fail(normalizedBasicAuth);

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
        real_ip_header: body.real_ip_header ?? "remote",
        real_ip_custom_header: body.real_ip_custom_header ?? null,
        ws_enabled: body.ws_enabled ?? false,
        host_mode: body.host_mode ?? "origin",
        custom_host: body.custom_host ?? null,
        upstream_timeout_sec: body.upstream_timeout_sec ?? 30,
        max_body_kb: body.max_body_kb ?? 1024,
        tls_enabled: body.tls_enabled ?? false,
        tls_cert: body.tls_enabled ? (body.tls_cert ?? null) : null,
        tls_key: body.tls_enabled ? (body.tls_key ?? null) : null,
        ...(normalizedLogConfig ? { log_config: normalizedLogConfig } : {}),
        ...(normalizedIpAcl ? { ip_acl: normalizedIpAcl } : {}),
        ...(normalizedMaintenance ? { maintenance: normalizedMaintenance } : {}),
        ...(normalizedHeaderOps ? { header_ops: normalizedHeaderOps } : {}),
        ...(normalizedBasicAuth ? { basic_auth: normalizedBasicAuth } : {}),
      })
      .select()
      .single();
    if (error) {
      if (error.code === "23505") return fail(`接入标识 "${body.slug}" 已被占用`);
      throw new Error(`创建应用失败: ${error.message}`);
    }
    void triggerGatewayReload("应用创建");
    return ok(serializeApp(data as unknown as Record<string, unknown>));
  } catch (err) {
    return fail(err instanceof Error ? err.message : "创建失败", 500);
  }
}
