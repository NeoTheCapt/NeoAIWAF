// 应用 Basic Auth 配置归一化：明文密码在写入前 bcrypt 哈希，留空则沿用既有哈希
import { validateHeaderName, validateHeaderValue } from "node:http";
import { parseIpRange } from "@/lib/waf/ip-range";
import { extraMaskHeaders } from "@/lib/waf/log-privacy";
import bcrypt from "bcryptjs";

interface ExistingUser {
  username?: unknown;
  password_hash?: unknown;
}

function isConfig(input: unknown): input is Record<string, unknown> {
  return !!input && typeof input === "object" && !Array.isArray(input);
}

/** 归一化 basic_auth 入参；existing 为数据库当前值（用于保留未改密码用户的哈希）。返回错误消息或归一化结果 */
export async function normalizeBasicAuth(
  value: unknown,
  existing: unknown,
): Promise<Record<string, unknown> | string> {
  if (!isConfig(value)) return "Basic Auth 配置格式错误";
  const input = value;
  if ("enabled" in input && typeof input.enabled !== "boolean") return "Basic Auth 开关必须为布尔值";
  if ("users" in input && !Array.isArray(input.users)) return "Basic Auth 用户列表必须是数组";
  if ("realm" in input && typeof input.realm !== "string") return "Basic Auth 认证域格式错误";
  const enabled = input.enabled === true;
  const realm = typeof input.realm === "string" && input.realm.trim() ? input.realm.trim().slice(0, 64) : "Restricted";
  if (/[^ -~]/.test(realm)) return "Basic Auth 认证域仅支持可打印 ASCII 字符";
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
    if (!isConfig(raw) || typeof raw.username !== "string") return "Basic Auth 用户名格式错误";
    const item = raw;
    const username = raw.username.trim();
    if (!/^[a-zA-Z0-9_.@-]{1,64}$/.test(username)) {
      return `Basic Auth 用户名不合法：${username || "(空)"}（仅字母数字与 _ . @ -）`;
    }
    if (seen.has(username)) return `Basic Auth 用户名重复：${username}`;
    seen.add(username);
    if (item.password != null && typeof item.password !== "string") return "Basic Auth 密码格式错误";
    const password = item.password ?? "";
    if (password) {
      if (password.length < 6) return `用户 ${username} 的密码至少 6 位`;
      const passwordHash = await bcrypt.hash(password, 12);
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

function logHeaderNames(value: unknown): string[] | string {
  if (value === undefined) return [];
  if (!Array.isArray(value)) return "日志请求头列表必须是数组";
  const names = new Set<string>();
  for (const item of value) {
    if (typeof item !== "string") return "日志请求头名称必须是字符串";
    const name = item.trim().toLowerCase();
    if (!name) continue;
    try {
      validateHeaderName(name);
    } catch {
      return "日志请求头名称无效";
    }
    names.add(name);
    if (names.size > 50) return "日志请求头列表最多 50 项";
  }
  return [...names];
}

export function normalizeLogConfig(obj: unknown): Record<string, unknown> | string {
  if (!isConfig(obj)) return "日志记录配置格式错误";
  if ("log_body" in obj && typeof obj.log_body !== "boolean") return "记录请求体开关必须为布尔值";
  const headers = obj.headers ?? "all";
  if (headers !== "all" && headers !== "none" && headers !== "list") return "日志 headers 记录模式不合法";
  const headerList = logHeaderNames(obj.header_list);
  if (typeof headerList === "string") return headerList;
  const maskHeaders = logHeaderNames(obj.mask_headers);
  if (typeof maskHeaders === "string") return maskHeaders;
  return {
    headers,
    header_list: headerList,
    log_body: obj.log_body === true,
    mask_headers: extraMaskHeaders(maskHeaders),
  };
}

// ---------- IP ACL 归一化 ----------

export function normalizeIpAcl(obj: unknown): Record<string, unknown> | string {
  if (!isConfig(obj)) return "IP 访问控制配置格式错误";
  const parseList = (value: unknown): string[] | string => {
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value)) return "IP 列表必须是数组";
    const out: string[] = [];
    for (const item of value) {
      if (typeof item !== "string") return "每一项都必须是 IP 字符串";
      const s = item.trim();
      if (!s) continue;
      if (!parseIpRange(s)) {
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

export function normalizeMaintenance(obj: unknown): Record<string, unknown> | string {
  if (!isConfig(obj)) return "维护模式配置格式错误";
  if ("enabled" in obj && typeof obj.enabled !== "boolean") return "维护模式开关必须为布尔值";
  if (obj.message != null && typeof obj.message !== "string") return "维护提示必须是字符串";
  return {
    enabled: obj.enabled === true,
    message: obj.message?.trim() || "系统维护中，请稍后重试",
  };
}

// ---------- Header 改写归一化 ----------

const HEADER_NAME_RE = /^[a-zA-Z0-9-]{1,64}$/;

const protectedNames = new Set(["host", "content-length", "connection", "transfer-encoding", "upgrade"]);

export function normalizeHeaderOps(obj: unknown): Record<string, unknown> | string {
  if (!isConfig(obj)) return "Header 改写配置格式错误";
  const parseMap = (value: unknown, label: string): Record<string, string> | string => {
    if (value === undefined || value === null) return {};
    if (typeof value !== "object" || Array.isArray(value)) return `${label}必须是键值对象`;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const name = k.trim().toLowerCase();
      if (!HEADER_NAME_RE.test(name)) return `${label}包含不合法的 Header 名：${k}`;
      if (protectedNames.has(name)) {
        return `${label}不允许改写高危 Header：${name}`;
      }
      if (typeof v !== "string") return `${label}中 ${name} 的值必须是字符串`;
      const val = v;
      if (val.length > 2048) return `${label}中 ${name} 的值过长（>2048）`;
      try {
        validateHeaderValue(name, val);
      } catch {
        return `${label}中 ${name} 的值包含不支持的字符`;
      }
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
      if (typeof item !== "string") return `${label}必须提供 Header 名称`;
      const name = item.trim().toLowerCase();
      if (!name) continue;
      if (!HEADER_NAME_RE.test(name)) return `${label}包含不合法的 Header 名：${name}`;
      if (protectedNames.has(name)) return `${label}不允许删除高危 Header：${name}`;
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

const accessFields = {
  log_config: normalizeLogConfig,
  ip_acl: normalizeIpAcl,
  maintenance: normalizeMaintenance,
  header_ops: normalizeHeaderOps,
};

/** 创建和部分更新共用，只写入调用方实际提交的字段。 */
export function accessPatch(body: Record<string, unknown>): Record<string, unknown> | string {
  const patch: Record<string, unknown> = {};
  for (const [name, normalize] of Object.entries(accessFields)) {
    if (!Object.hasOwn(body, name)) continue;
    const result = normalize(body[name]);
    if (typeof result === "string") return result;
    patch[name] = result;
  }
  return patch;
}
