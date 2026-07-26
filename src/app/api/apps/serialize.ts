// 受保护应用：响应序列化（私钥脱敏）与网关配置校验（列表/详情/新建/更新共用）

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
export function validateGatewayConfig(body: Record<string, unknown>): string | null {
  if ("real_ip_header" in body) {
    if (!REAL_IP_HEADERS.includes(body.real_ip_header as (typeof REAL_IP_HEADERS)[number])) {
      return "真实 IP 来源仅支持 remote / x-forwarded-for / x-real-ip / custom";
    }
  }
  const realIpHeader = (body.real_ip_header as string | undefined) ?? null;
  if (realIpHeader === "custom") {
    const custom = String(body.real_ip_custom_header ?? "").trim();
    if (!/^[a-zA-Z0-9-]{1,64}$/.test(custom)) {
      return "自定义真实 IP 头名称不合法（仅字母、数字、连字符）";
    }
    body.real_ip_custom_header = custom.toLowerCase();
  }
  if ("host_mode" in body) {
    if (!HOST_MODES.includes(body.host_mode as (typeof HOST_MODES)[number])) {
      return "Host 头模式仅支持 origin / upstream / custom";
    }
  }
  const hostMode = (body.host_mode as string | undefined) ?? null;
  if (hostMode === "custom") {
    const host = String(body.custom_host ?? "").trim().toLowerCase();
    if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$/.test(host)) {
      return "自定义 Host 头格式不合法（示例：origin.internal:8080）";
    }
    body.custom_host = host;
  }
  if ("upstream_timeout_sec" in body) {
    const sec = Number(body.upstream_timeout_sec);
    if (!Number.isFinite(sec) || sec < 1 || sec > 600) {
      return "上游超时需在 1-600 秒之间";
    }
    body.upstream_timeout_sec = Math.round(sec);
  }
  if ("max_body_kb" in body) {
    const kb = Number(body.max_body_kb);
    if (!Number.isFinite(kb) || kb < 1 || kb > 10240) {
      return "检测请求体上限需在 1-10240 KB 之间";
    }
    body.max_body_kb = Math.round(kb);
  }
  if (body.tls_enabled === true) {
    const cert = String(body.tls_cert ?? "").trim();
    const key = String(body.tls_key ?? "").trim();
    // 证书/私钥允许留空（编辑场景表示沿用已存值），由调用方结合存量数据保证完整
    if (cert && !cert.includes("BEGIN CERTIFICATE")) {
      return "证书格式不正确，需为 PEM 格式（-----BEGIN CERTIFICATE-----）";
    }
    if (key && !key.includes("PRIVATE KEY")) {
      return "私钥格式不正确，需为 PEM 格式（-----BEGIN ... PRIVATE KEY-----）";
    }
    if (cert) body.tls_cert = cert;
    if (key) body.tls_key = key;
  }
  return null;
}

