// 应用 Basic Auth 配置归一化：明文密码在写入前 bcrypt 哈希，留空则沿用既有哈希
import bcrypt from "bcryptjs";

interface ExistingUser {
  username?: unknown;
  password_hash?: unknown;
}

/** 归一化 basic_auth 入参；existing 为数据库当前值（用于保留未改密码用户的哈希）。返回错误消息或归一化结果 */
export async function normalizeBasicAuth(
  value: unknown,
  existing: unknown,
): Promise<Record<string, unknown> | string> {
  const input = (value && typeof value === "object" && !Array.isArray(value) ? value : {}) as Record<string, unknown>;
  const enabled = input.enabled === true;
  const realm = typeof input.realm === "string" && input.realm.trim() ? input.realm.trim().slice(0, 64) : "Restricted";
  const rawUsers = Array.isArray(input.users) ? input.users : [];

  const existingByName = new Map<string, string>();
  const existingAuth = existing && typeof existing === "object" && !Array.isArray(existing)
    ? (existing as { users?: unknown })
    : null;
  if (Array.isArray(existingAuth?.users)) {
    for (const u of existingAuth.users as ExistingUser[]) {
      const name = String(u?.username ?? "");
      const hash = String(u?.password_hash ?? "");
      if (name && hash) existingByName.set(name, hash);
    }
  }

  const users: Array<{ username: string; password_hash: string }> = [];
  const seen = new Set<string>();
  for (const raw of rawUsers) {
    const item = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
    const username = String(item.username ?? "").trim();
    if (!/^[a-zA-Z0-9_.@-]{1,64}$/.test(username)) {
      return `Basic Auth 用户名不合法：${username || "(空)"}（仅字母数字与 _ . @ -）`;
    }
    if (seen.has(username)) return `Basic Auth 用户名重复：${username}`;
    seen.add(username);
    const password = typeof item.password === "string" ? item.password : "";
    if (password) {
      if (password.length < 6) return `用户 ${username} 的密码至少 6 位`;
      const passwordHash = await bcrypt.hash(password, 10);
      users.push({ username, password_hash: passwordHash });
      continue;
    }
    const kept = existingByName.get(username);
    if (!kept) return `用户 ${username} 需要提供密码（新用户密码不能为空）`;
    users.push({ username, password_hash: kept });
  }
  if (enabled && users.length === 0) return "启用 Basic Auth 至少需要一名用户";
  return { enabled, realm, users };
}

// ---------- 请求日志记录配置归一化 ----------

export function normalizeLogConfig(input: unknown): Record<string, unknown> | string {
  const obj = (input ?? {}) as Record<string, unknown>;
  const headers = String(obj.headers ?? "all");
  if (!["all", "none", "list"].includes(headers)) return "日志 headers 记录模式不合法";
  const headerList = Array.isArray(obj.header_list)
    ? obj.header_list.map((h) => String(h).trim().toLowerCase()).filter(Boolean).slice(0, 50)
    : [];
  const maskHeaders = Array.isArray(obj.mask_headers)
    ? obj.mask_headers.map((h) => String(h).trim().toLowerCase()).filter(Boolean).slice(0, 50)
    : ["authorization", "cookie", "x-api-key", "proxy-authorization", "set-cookie"];
  return {
    headers,
    header_list: headerList,
    log_body: Boolean(obj.log_body),
    mask_headers: maskHeaders,
  };
}

// ---------- IP ACL 归一化 ----------

const IPV4_CIDR_RE = /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/;

export function normalizeIpAcl(input: unknown): Record<string, unknown> | string {
  const obj = (input ?? {}) as Record<string, unknown>;
  const parseList = (value: unknown): string[] | string => {
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value)) return "IP 列表必须是数组";
    const out: string[] = [];
    for (const item of value) {
      const s = String(item).trim();
      if (!s) continue;
      // 支持 IPv4/CIDR 与 IPv6 前缀（宽松校验）
      if (!IPV4_CIDR_RE.test(s) && !/^[0-9a-fA-F:]+(\/\d{1,3})?$/.test(s)) {
        return `IP/CIDR 格式不合法：${s}`;
      }
      if (out.length >= 200) return "IP 列表最多 200 条";
      out.push(s);
    }
    return out;
  };
  const allow = parseList(obj.allow);
  if (typeof allow === "string") return `白名单：${allow}`;
  const deny = parseList(obj.deny);
  if (typeof deny === "string") return `黑名单：${deny}`;
  return { allow, deny };
}

// ---------- 维护模式归一化 ----------

export function normalizeMaintenance(input: unknown): Record<string, unknown> {
  const obj = (input ?? {}) as Record<string, unknown>;
  return {
    enabled: Boolean(obj.enabled),
    message: String(obj.message ?? "").trim() || "系统维护中，请稍后重试",
  };
}

// ---------- Header 改写归一化 ----------

const HEADER_NAME_RE = /^[a-zA-Z0-9-]{1,64}$/;

export function normalizeHeaderOps(input: unknown): Record<string, unknown> | string {
  const obj = (input ?? {}) as Record<string, unknown>;
  const parseMap = (value: unknown, label: string): Record<string, string> | string => {
    if (value === undefined || value === null) return {};
    if (typeof value !== "object" || Array.isArray(value)) return `${label}必须是键值对象`;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const name = k.trim().toLowerCase();
      if (!HEADER_NAME_RE.test(name)) return `${label}包含不合法的 Header 名：${k}`;
      if (["host", "content-length", "connection", "transfer-encoding"].includes(name)) {
        return `${label}不允许改写高危 Header：${name}`;
      }
      const val = String(v ?? "");
      if (val.length > 2048) return `${label}中 ${name} 的值过长（>2048）`;
      out[name] = val;
    }
    if (Object.keys(out).length > 50) return `${label}最多 50 条`;
    return out;
  };
  const parseRemove = (value: unknown, label: string): string[] | string => {
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value)) return `${label}必须是数组`;
    const out: string[] = [];
    for (const item of value) {
      const name = String(item).trim().toLowerCase();
      if (!name) continue;
      if (!HEADER_NAME_RE.test(name)) return `${label}包含不合法的 Header 名：${name}`;
      out.push(name);
    }
    if (out.length > 50) return `${label}最多 50 条`;
    return out;
  };
  const requestSet = parseMap(obj.request_set, "请求头改写");
  if (typeof requestSet === "string") return requestSet;
  const responseSet = parseMap(obj.response_set, "响应头改写");
  if (typeof responseSet === "string") return responseSet;
  const requestRemove = parseRemove(obj.request_remove, "请求头删除");
  if (typeof requestRemove === "string") return requestRemove;
  const responseRemove = parseRemove(obj.response_remove, "响应头删除");
  if (typeof responseRemove === "string") return responseRemove;
  return {
    request_set: requestSet,
    response_set: responseSet,
    request_remove: requestRemove,
    response_remove: responseRemove,
  };
}
