import { matchesIp } from "./ip-range";
import { compareAppRoutes, isRoutePath } from "./route-input";
import type { AppIpAcl, AppRouteRow } from "./types";

// 网关与 MCP 配置预览共用，无数据库查询和网络请求。
export interface AppRouteMatch {
  /** 命中规则的 upstream 基地址（去尾斜杠） */
  upstreamBase: string;
  /** 重写后的业务路径（未配置 rewrite_prefix 时为原路径） */
  rewrittenPath: string;
  route: AppRouteRow;
}

function uppercaseEscapes(path: string) {
  return path.includes("%") ? path.replace(/%[\da-f]{2}/gi, hex => hex.toUpperCase()) : path;
}

// 只在加载配置时编码一次。保留原始文本供后台显示，不将旧配置中的相对路径折叠为更宽的前缀。
function routePath(path: string) {
  return isRoutePath(path) ? new URL(path, "https://route.invalid").pathname : path;
}

export function prepareAppRoutes(rows: AppRouteRow[]): AppRouteRow[] {
  return rows.filter(row => row.enabled).map(row => ({
    ...row,
    path_prefix: uppercaseEscapes(routePath(row.path_prefix)),
    rewrite_prefix: row.rewrite_prefix ? routePath(row.rewrite_prefix) : null,
  })).sort(compareAppRoutes);
}

/** 段边界前缀匹配：/api 命中 /api 与 /api/users，不命中 /apix */
function prefixMatches(pathname: string, prefix: string): boolean {
  if (prefix === "/") return true;
  if (!pathname.startsWith(prefix)) return false;
  return pathname.length === prefix.length || pathname[prefix.length] === "/";
}

/** 匹配路径路由规则（routes 已预排序，取首个命中） */
export function matchAppRoute(routes: AppRouteRow[], pathname: string): AppRouteMatch | null {
  if (!routes.length) return null;
  // 比较时统一百分号编码的大小写，转发时保留未重写部分的原始字节表示。
  const path = uppercaseEscapes(pathname);
  for (const route of routes) {
    if (!prefixMatches(path, route.path_prefix)) continue;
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
