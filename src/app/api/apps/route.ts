// 受保护应用：列表 / 创建

import { readPages } from "@/storage/database/pages";
import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ensureSeed } from "@/lib/waf/seed";
import { ok, fail } from "@/lib/api";
import { appDatabaseError, appIssueResponse, appValidation } from "./validation";
import { triggerGatewayReload } from "@/lib/waf/reload";
import { serializeApp, validateGatewayConfig, validateAppTls } from "./serialize";
import { accessPatch, normalizeBasicAuth } from "./access-config";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  try {
    await ensureSeed();
    const client = getSupabaseClient();
    const [apps, sets] = await Promise.all([
      readPages("查询应用", (from, to) => client.from("protected_apps")
        .select(
          "id, name, slug, domain, upstream_url, description, enabled, mode, rule_set_id, created_at, updated_at, real_ip_header, real_ip_custom_header, ws_enabled, host_mode, custom_host, upstream_timeout_sec, max_body_kb, tls_enabled, tls_cert, tls_key, log_config, basic_auth, ip_acl, maintenance, header_ops",
          from === 0 ? { count: "exact" } : {},
        )
        .order("created_at").order("id").range(from, to)),
      readPages("查询规则集", (from, to) => client.from("rule_sets")
        .select("id, name", from === 0 ? { count: "exact" } : {})
        .order("id").range(from, to)),
    ]);
    const setMap = new Map(sets.map((s) => [s.id, s]));

    const items = apps.map((a) => ({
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
    const body = (await request.json().catch(() => null)) as {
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

    if (!body || typeof body !== "object" || Array.isArray(body)) return fail("应用参数格式错误");
    if (typeof body.name !== "string" || !body.name.trim()) return appIssueResponse({ error: "nameRequired" });
    if (!body.slug) return appIssueResponse({ error: "slugRequired" });
    if (!body.upstream_url) return appIssueResponse({ error: "upstreamRequired" });
    const validation = appValidation();
    const configError = validateGatewayConfig(body, validation.report);
    if (configError) return validation.reject(configError);
    const tlsError = validateAppTls(body, {}, validation.report);
    if (tlsError) return validation.reject(tlsError);
    const access = accessPatch(body, validation.report);
    if (typeof access === "string") return validation.reject(access);
    const normalizedBasicAuth = body.basic_auth !== undefined ? await normalizeBasicAuth(body.basic_auth, null, validation.report) : undefined;
    if (typeof normalizedBasicAuth === "string") return validation.reject(normalizedBasicAuth);

    await ensureSeed();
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
        ...access,
        ...(normalizedBasicAuth ? { basic_auth: normalizedBasicAuth } : {}),
      })
      .select()
      .single();
    if (error) return appDatabaseError(error);
    void triggerGatewayReload("应用创建");
    return ok(serializeApp(data as unknown as Record<string, unknown>));
  } catch (err) {
    return fail(err instanceof Error ? err.message : "创建失败", 500);
  }
}
