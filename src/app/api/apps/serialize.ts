// 受保护应用：响应序列化（私钥脱敏）与网关配置校验（列表/详情/新建/更新共用）

import { createSecureContext } from "node:tls";
import { isAppHost, normalizeAppFields } from "@/lib/waf/app-config";
import { appIssueMessage } from "@/lib/waf/app-issues";

export const REAL_IP_HEADERS = ["remote", "x-forwarded-for", "x-real-ip", "custom"] as const;
export const HOST_MODES = ["origin", "upstream", "custom"] as const;

// 私钥不回传，证书内容脱敏为存在性标记；Basic Auth 用户密码哈希不回传
export function serializeApp(app: Record<string, unknown>): Record<string, unknown> {
  const { tls_key, tls_cert, basic_auth, ...rest } = app;
  const auth = (basic_auth ?? null) as { enabled?: boolean; realm?: string; users?: unknown[] } | null;
  return {
    ...rest,
    basic_auth: auth
      ? {
          enabled: auth.enabled === true,
          realm: typeof auth.realm === "string" ? auth.realm : "Restricted",
          users: (Array.isArray(auth.users) ? auth.users : []).map((u) => ({
            username: String((u as { username?: unknown })?.username ?? ""),
            has_password: Boolean((u as { password_hash?: unknown })?.password_hash),
          })),
        }
      : { enabled: false, realm: "Restricted", users: [] },
    has_tls_cert: typeof tls_cert === "string" && tls_cert.includes("BEGIN CERTIFICATE"),
    has_tls_key: typeof tls_key === "string" && tls_key.includes("PRIVATE KEY"),
  };
}

// 仅校验 body 中实际出现的字段（PATCH 部分更新兼容）
export function validateGatewayConfig(body: Record<string, unknown>, report = appIssueMessage): string | null {
  const fieldError = normalizeAppFields(body, report);
  if (fieldError) return fieldError;
  if ("ws_enabled" in body && typeof body.ws_enabled !== "boolean") return report("wsEnabledInvalid");
  if ("tls_enabled" in body && typeof body.tls_enabled !== "boolean") return report("tlsEnabledInvalid");
  if ("real_ip_header" in body) {
    if (!REAL_IP_HEADERS.includes(body.real_ip_header as (typeof REAL_IP_HEADERS)[number])) {
      return report("realIpSourceInvalid");
    }
  }
  if (body.real_ip_header === "custom" || body.real_ip_custom_header != null) {
    const custom = body.real_ip_custom_header;
    if (typeof custom !== "string" || !/^[a-zA-Z0-9-]{1,64}$/.test(custom.trim())) {
      return report("realIpInvalid");
    }
    body.real_ip_custom_header = custom.trim().toLowerCase();
  }
  if ("host_mode" in body) {
    if (!HOST_MODES.includes(body.host_mode as (typeof HOST_MODES)[number])) {
      return report("hostModeInvalid");
    }
  }
  if (body.host_mode === "custom" || body.custom_host != null) {
    const host = typeof body.custom_host === "string" ? body.custom_host.trim().toLowerCase() : "";
    if (!isAppHost(host)) return report("customHostInvalid");
    body.custom_host = host;
  }
  if ("upstream_timeout_sec" in body) {
    const sec = typeof body.upstream_timeout_sec === "string" ? Number(body.upstream_timeout_sec) : body.upstream_timeout_sec;
    if (typeof sec !== "number" || !Number.isFinite(sec) || sec < 1 || sec > 600) {
      return report("timeoutInvalid");
    }
    body.upstream_timeout_sec = Math.round(sec);
  }
  if ("max_body_kb" in body) {
    const kb = typeof body.max_body_kb === "string" ? Number(body.max_body_kb) : body.max_body_kb;
    if (typeof kb !== "number" || !Number.isFinite(kb) || kb < 1 || kb > 10240) {
      return report("bodyLimitInvalid");
    }
    body.max_body_kb = Math.round(kb);
  }
  for (const key of ["tls_cert", "tls_key"]) {
    const value = body[key];
    if (value != null && typeof value !== "string") return report(key === "tls_cert" ? "tlsCertRequired" : "tlsKeyRequired");
    if (value?.trim()) body[key] = value.trim();
    else delete body[key];
  }
  return null;
}

/** 编辑时空白值沿用已保存的材料，校验实际交给 SNI 的证书组合。 */
export function validateAppTls(
  patch: Record<string, unknown>, current: Record<string, unknown> = {}, report = appIssueMessage,
): string | null {
  if (!(patch.tls_enabled ?? current.tls_enabled)) {
    return patch.tls_cert || patch.tls_key ? report("tlsDisabled") : null;
  }
  const cert = patch.tls_cert ?? current.tls_cert;
  const key = patch.tls_key ?? current.tls_key;
  if (typeof cert !== "string" || !cert) return report("tlsCertRequired");
  if (typeof key !== "string" || !key) return report("tlsKeyRequired");
  try {
    createSecureContext({ cert, key });
  } catch {
    return report(patch.tls_key && !patch.tls_cert ? "tlsKeyInvalid" : "tlsInvalid");
  }
  return null;
}

