// 应用 Basic Auth 配置归一化：明文密码在写入前 bcrypt 哈希，留空则沿用既有哈希
import { validateHeaderName, validateHeaderValue } from "node:http";
import { parseIpRange } from "@/lib/waf/ip-range";
import { extraMaskHeaders } from "@/lib/waf/log-privacy";
import bcrypt from "bcryptjs";
import { appIssueMessage } from "@/lib/waf/app-issues";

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
  report = appIssueMessage,
): Promise<Record<string, unknown> | string> {
  if (!isConfig(value)) return report("basicAuthInvalid");
  const input = value;
  if ("enabled" in input && typeof input.enabled !== "boolean") return report("basicEnabledInvalid");
  if ("users" in input && !Array.isArray(input.users)) return report("basicUsersInvalid");
  if ("realm" in input && typeof input.realm !== "string") return report("basicRealmInvalid");
  const enabled = input.enabled === true;
  const realm = typeof input.realm === "string" && input.realm.trim() ? input.realm.trim().slice(0, 64) : "Restricted";
  if (/[^ -~]/.test(realm)) return report("basicRealmInvalid");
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
  for (const [i, raw] of rawUsers.entries()) {
    const row = i + 1;
    if (!isConfig(raw) || typeof raw.username !== "string") return report("basicUserInvalid", row);
    const item = raw;
    const username = raw.username.trim();
    if (!/^[a-zA-Z0-9_.@-]{1,64}$/.test(username)) {
      return report(username ? "basicNameInvalid" : "basicUserInvalid", row);
    }
    if (seen.has(username)) return report("basicUserDuplicate", row);
    seen.add(username);
    if (item.password != null && typeof item.password !== "string") return report("basicPasswordRequired", row);
    const password = item.password ?? "";
    if (password) {
      if (password.length < 6) return report("basicPasswordShort", row);
      const passwordHash = await bcrypt.hash(password, 12);
      users.push({ username, password_hash: passwordHash });
      continue;
    }
    const kept = existingByName.get(username);
    if (!kept) return report("basicPasswordRequired", row);
    users.push({ username, password_hash: kept });
  }
  if (enabled && users.length === 0) return report("basicUsersRequired");
  return { enabled, realm, users };
}

// ---------- 请求日志记录配置归一化 ----------

function logHeaderNames(value: unknown, mask: boolean, report: typeof appIssueMessage): string[] | string {
  if (value === undefined) return [];
  const invalid = mask ? "logMaskInvalid" : "logListInvalid";
  if (!Array.isArray(value)) return report(invalid);
  const names = new Set<string>();
  for (const [i, item] of value.entries()) {
    if (typeof item !== "string") return report(invalid, i + 1);
    const name = item.trim().toLowerCase();
    if (!name) continue;
    try {
      validateHeaderName(name);
    } catch {
      return report(invalid, i + 1);
    }
    names.add(name);
    if (names.size > 50) return report(mask ? "logMaskLimit" : "logListLimit");
  }
  return [...names];
}

export function normalizeLogConfig(obj: unknown, report = appIssueMessage): Record<string, unknown> | string {
  if (!isConfig(obj)) return report("logConfigInvalid");
  if ("log_body" in obj && typeof obj.log_body !== "boolean") return report("logBodyInvalid");
  const headers = obj.headers ?? "all";
  if (headers !== "all" && headers !== "none" && headers !== "list") return report("logModeInvalid");
  const headerList = logHeaderNames(obj.header_list, false, report);
  if (typeof headerList === "string") return headerList;
  const maskHeaders = logHeaderNames(obj.mask_headers, true, report);
  if (typeof maskHeaders === "string") return maskHeaders;
  return {
    headers,
    header_list: headerList,
    log_body: obj.log_body === true,
    mask_headers: extraMaskHeaders(maskHeaders),
  };
}

// ---------- IP ACL 归一化 ----------

export function normalizeIpAcl(obj: unknown, report = appIssueMessage): Record<string, unknown> | string {
  if (!isConfig(obj)) return report("aclInvalid");
  const parseList = (key: "allow" | "deny"): string[] | string => {
    const value = obj[key];
    if (value === undefined || value === null) return [];
    const invalid = key === "allow" ? "allowIpInvalid" : "denyIpInvalid";
    if (!Array.isArray(value)) return report(invalid);
    const out: string[] = [];
    for (const [i, item] of value.entries()) {
      if (typeof item !== "string") return report(invalid, i + 1);
      const s = item.trim();
      if (!s) continue;
      if (!parseIpRange(s)) return report(invalid, i + 1);
      if (out.length >= 200) return report(key === "allow" ? "allowLimit" : "denyLimit");
      out.push(s);
    }
    return out;
  };
  const allow = parseList("allow");
  if (typeof allow === "string") return allow;
  const deny = parseList("deny");
  if (typeof deny === "string") return deny;
  return { allow, deny };
}

// ---------- 维护模式归一化 ----------

export function normalizeMaintenance(obj: unknown, report = appIssueMessage): Record<string, unknown> | string {
  if (!isConfig(obj)) return report("maintenanceInvalid");
  if ("enabled" in obj && typeof obj.enabled !== "boolean") return report("maintenanceEnabledInvalid");
  if (obj.message != null && typeof obj.message !== "string") return report("maintenanceMessageInvalid");
  return {
    enabled: obj.enabled === true,
    message: obj.message?.trim() || "系统维护中，请稍后重试",
  };
}

// ---------- Header 改写归一化 ----------

const HEADER_NAME_RE = /^[a-zA-Z0-9-]{1,64}$/;

const protectedNames = new Set(["host", "content-length", "connection", "transfer-encoding", "upgrade"]);

export function normalizeHeaderOps(obj: unknown, report = appIssueMessage): Record<string, unknown> | string {
  if (!isConfig(obj)) return report("headerOpsInvalid");
  const parseMap = (key: "request_set" | "response_set"): Record<string, string> | string => {
    const value = obj[key];
    if (value == null) return {};
    const request = key === "request_set";
    const invalid = request ? "requestHeaderInvalid" : "responseHeaderInvalid";
    if (!isConfig(value)) return report(invalid);
    const out: Record<string, string> = {};
    const entries = Object.entries(value);
    if (entries.length > 50) return report(request ? "requestSetLimit" : "responseSetLimit");
    for (const [i, [k, val]] of entries.entries()) {
      const name = k.trim().toLowerCase();
      if (!HEADER_NAME_RE.test(name) || Object.hasOwn(out, name)) return report(invalid, i + 1);
      if (protectedNames.has(name)) return report(request ? "requestSetProtected" : "responseSetProtected", i + 1);
      const invalidValue = request ? "requestValueInvalid" : "responseValueInvalid";
      if (typeof val !== "string" || val.length > 2048) return report(invalidValue, i + 1);
      try {
        validateHeaderValue(name, val);
      } catch {
        return report(invalidValue, i + 1);
      }
      out[name] = val;
    }
    return out;
  };
  const parseRemove = (key: "request_remove" | "response_remove"): string[] | string => {
    const value = obj[key];
    if (value == null) return [];
    const request = key === "request_remove";
    const invalid = request ? "requestRemoveInvalid" : "responseRemoveInvalid";
    if (!Array.isArray(value)) return report(invalid);
    const out: string[] = [];
    for (const [i, item] of value.entries()) {
      if (typeof item !== "string") return report(invalid, i + 1);
      const name = item.trim().toLowerCase();
      if (!name) continue;
      if (!HEADER_NAME_RE.test(name)) return report(invalid, i + 1);
      if (protectedNames.has(name)) return report(request ? "requestRemoveProtected" : "responseRemoveProtected", i + 1);
      out.push(name);
    }
    if (out.length > 50) return report(request ? "requestRemoveLimit" : "responseRemoveLimit");
    return out;
  };
  const requestSet = parseMap("request_set");
  if (typeof requestSet === "string") return requestSet;
  const responseSet = parseMap("response_set");
  if (typeof responseSet === "string") return responseSet;
  const requestRemove = parseRemove("request_remove");
  if (typeof requestRemove === "string") return requestRemove;
  const responseRemove = parseRemove("response_remove");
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
export function accessPatch(body: Record<string, unknown>, report = appIssueMessage): Record<string, unknown> | string {
  const patch: Record<string, unknown> = {};
  for (const [name, normalize] of Object.entries(accessFields)) {
    if (!Object.hasOwn(body, name)) continue;
    const result = normalize(body[name], report);
    if (typeof result === "string") return result;
    patch[name] = result;
  }
  return patch;
}
