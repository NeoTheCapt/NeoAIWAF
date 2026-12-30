// 应用级访问控制与流量整形：路径路由 / IP ACL / Basic Auth / 维护模式 / 日志字段过滤
// 一体化网关与 /__waf/inspect 外置检测端点共用（OpenResty 模式仅执行决策结果）

import { matchesIp } from "./ip-range";
import { logHeaders } from "./log-privacy";
import { AsyncCache } from "../async-cache";
import bcrypt from "bcryptjs";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import type { AppBasicAuth, AppHeaderOps, AppIpAcl, AppLogConfig, AppRouteRow } from "./types";

/* ---------------- 路径路由规则（app_routes，15s 缓存热生效） ---------------- */

const appRoutesCache = new AsyncCache<AppRouteRow[]>();

export async function loadAppRoutes(appId: string): Promise<AppRouteRow[]> {
  try {
    return await appRoutesCache.get(appId, () => fetchAppRoutes(appId));
  } catch (err) {
    console.error("[waf] 路由规则加载失败", err);
    return appRoutesCache.peek(appId) ?? [];
  }
}

async function fetchAppRoutes(appId: string): Promise<AppRouteRow[]> {
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("app_routes")
    .select("*")
    .eq("app_id", appId)
    .eq("enabled", true);
  if (error) throw new Error(error.message);
  const routes = ((data ?? []) as AppRouteRow[]).sort(
    (a, b) => b.path_prefix.length - a.path_prefix.length || b.priority - a.priority,
  );
  return routes;
}

/** 管理端变更路由规则后调用，立即失效缓存（挂 reload 体系） */
export function invalidateAppRoutesCache(): void {
  appRoutesCache.clear();
}

export interface AppRouteMatch {
  /** 命中规则的 upstream 基地址（去尾斜杠） */
  upstreamBase: string;
  /** 重写后的业务路径（未配置 rewrite_prefix 时为原路径） */
  rewrittenPath: string;
  route: AppRouteRow;
}

/** 段边界前缀匹配：/api 命中 /api 与 /api/users，不命中 /apix */
function prefixMatches(pathname: string, prefix: string): boolean {
  if (prefix === "/") return true;
  if (!pathname.startsWith(prefix)) return false;
  return pathname.length === prefix.length || pathname[prefix.length] === "/";
}

/** 匹配路径路由规则（routes 已预排序，取首个命中） */
export function matchAppRoute(routes: AppRouteRow[], pathname: string): AppRouteMatch | null {
  for (const route of routes) {
    if (!prefixMatches(pathname, route.path_prefix)) continue;
    let rewrittenPath = pathname;
    const rewrite = route.rewrite_prefix?.trim();
    if (rewrite) {
      const rest = route.path_prefix === "/" && pathname !== "/" ? pathname : pathname.slice(route.path_prefix.length);
      rewrittenPath = rewrite === "/" ? rest || "/" : rewrite.replace(/\/$/, "") + rest;
      if (!rewrittenPath.startsWith("/")) rewrittenPath = `/${rewrittenPath}`;
    }
    return {
      upstreamBase: route.upstream_url.replace(/\/$/, ""),
      rewrittenPath,
      route,
    };
  }
  return null;
}

/* ---------------- IP 访问控制（CIDR / 单 IP） ---------------- */

/**
 * IP ACL 判定：deny 命中 → "deny"；allow 非空且未命中 → "deny"（白名单语义）；
 * 否则 "allow"。acl 为空配置时直接 "allow"。
 */
export function checkIpAcl(acl: AppIpAcl | null | undefined, clientIp: string): "allow" | "deny" {
  if (!acl) return "allow";
  const deny = acl.deny ?? [];
  const allow = acl.allow ?? [];
  if (matchesIp(deny, clientIp)) return "deny";
  if (allow.length > 0 && !matchesIp(allow, clientIp)) return "deny";
  return "allow";
}

/* ---------------- Basic Auth 校验 ---------------- */

/** 从 Authorization 头解析 Basic 凭据 */
function parseBasicCredentials(authHeader: string): { username: string; password: string } | null {
  const match = /^Basic\s+(.+)$/i.exec(authHeader.trim());
  if (!match) return null;
  try {
    const decoded = Buffer.from(match[1], "base64").toString("utf-8");
    const idx = decoded.indexOf(":");
    if (idx < 0) return null;
    return { username: decoded.slice(0, idx), password: decoded.slice(idx + 1) };
  } catch {
    return null;
  }
}

/** Basic Auth 校验：未启用/凭据正确 → true；否则 false（调用方返回 401） */
export async function verifyBasicAuth(
  config: AppBasicAuth | null | undefined,
  authorizationHeader: string | undefined,
): Promise<boolean> {
  if (!config?.enabled) return true;
  const users = config.users ?? [];
  if (users.length === 0) return false; // 启用但无用户：全部拒绝（fail-close）
  const creds = authorizationHeader ? parseBasicCredentials(authorizationHeader) : null;
  if (!creds) return false;
  const user = users.find((u) => u.username === creds.username);
  if (!user) return false;
  try {
    return await bcrypt.compare(creds.password, user.password_hash);
  } catch {
    return false;
  }
}

/** 401 响应的 WWW-Authenticate 头值 */
export function basicAuthChallenge(config: AppBasicAuth | null | undefined): string {
  const realm = (config?.realm ?? "").replace(/[^ -~]|["\\]/g, "").trim() || "Restricted";
  return `Basic realm="${realm}", charset="UTF-8"`;
}

/* ---------------- 请求/响应头改写（返回给接入层执行） ---------------- */

export interface HeaderOpsResult {
  request_set: Record<string, string>;
  request_remove: string[];
  response_set: Record<string, string>;
  response_remove: string[];
}

/** 归一化 header_ops 配置（key 统一小写，过滤空值） */
export function normalizeHeaderOps(ops: AppHeaderOps | null | undefined): HeaderOpsResult {
  const cleanSet = (input?: Record<string, string>): Record<string, string> => {
    const out: Record<string, string> = {};
    for (const [key, value] of Object.entries(input ?? {})) {
      const k = key.trim().toLowerCase();
      if (k && typeof value === "string") out[k] = value;
    }
    return out;
  };
  const cleanRemove = (input?: string[]): string[] =>
    (input ?? []).map((h) => h.trim().toLowerCase()).filter(Boolean);
  return {
    request_set: cleanSet(ops?.request_set),
    request_remove: cleanRemove(ops?.request_remove),
    response_set: cleanSet(ops?.response_set),
    response_remove: cleanRemove(ops?.response_remove),
  };
}

/** header_ops 是否为空配置（避免每请求多余判断） */
export function isHeaderOpsEmpty(ops: HeaderOpsResult): boolean {
  return (
    Object.keys(ops.request_set).length === 0 &&
    ops.request_remove.length === 0 &&
    Object.keys(ops.response_set).length === 0 &&
    ops.response_remove.length === 0
  );
}

/* ---------------- 日志字段过滤（按应用 log_config） ---------------- */

const LOG_BODY_MAX_LEN = 4096;

/**
 * 按应用 log_config 过滤请求头与请求体：
 * - headers=none → null；headers=all → 全量；headers=list → 仅 header_list 指定
 * - mask_headers 命中的头值一律遮罩（三种模式均生效）
 * - log_body=false → body 为 null；开启时截断 4KB
 */
export function applyLogConfig(
  config: AppLogConfig | null | undefined,
  headers: Record<string, string>,
  bodyText: string,
): { headers: Record<string, string> | null; body: string | null } {
  const cfg: AppLogConfig = config ?? {};
  const body = cfg.log_body ? bodyText.slice(0, LOG_BODY_MAX_LEN) : null;
  return { headers: logHeaders(headers, cfg), body };
}
