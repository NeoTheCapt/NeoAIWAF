import { isUpstreamBase } from "./app-config";
import type { AppRouteRow } from "./types";

export type RouteConfig = Pick<AppRouteRow, "path_prefix" | "upstream_url" | "rewrite_prefix" | "priority" | "enabled">;
export const routeVersionPattern = /^(?:empty|[0-9a-f]{64})$/;
export type RouteUpdate = { items: RouteConfig[]; expected_version?: string };

type RouteError = {
  error: "routesPayloadInvalid" | "routesVersionInvalid" | "routesTooMany" | "routeInvalid" | "routeEnabledInvalid" | "routePathInvalid"
    | "routeUpstreamInvalid" | "routeRewriteInvalid" | "routePriorityInvalid";
  row?: number;
};

/** 路由仅匹配 URL.pathname。含查询、片段或会被 URL 解析器折叠的相对路径段无法按原意匹配。 */
export function isRoutePath(value: string) {
  return /^\/(?!\/)[^?#\\\s\p{Cc}]*$/u.test(value) && !/\/(?:\.|%2e){1,2}(?:\/|$)/i.test(value);
}

export function compareAppRoutes(a: RouteConfig, b: RouteConfig) {
  return b.path_prefix.length - a.path_prefix.length || b.priority - a.priority;
}

/** 全量替换仅接受显式的 items 数组，缺失或解析失败绝不能按清空处理。 */
export function parseRouteUpdate(body: unknown): RouteUpdate | RouteError {
  if (!body || typeof body !== "object" || !("items" in body) || !Array.isArray(body.items)) {
    return { error: "routesPayloadInvalid" };
  }
  if (body.items.length > 50) return { error: "routesTooMany" };
  const version = "expected_version" in body ? body.expected_version : undefined;
  if (version !== undefined && (typeof version !== "string" || !routeVersionPattern.test(version))) {
    return { error: "routesVersionInvalid" };
  }

  const items: RouteConfig[] = [];
  for (const [i, input] of body.items.entries()) {
    const row = i + 1;
    if (!input || typeof input !== "object" || Array.isArray(input)) return { error: "routeInvalid", row };
    const item = input as Record<string, unknown>;
    const path = typeof item.path_prefix === "string" ? item.path_prefix.trim() : "";
    const upstream = typeof item.upstream_url === "string" ? item.upstream_url.trim() : "";
    if (path.length > 200 || !isRoutePath(path)) return { error: "routePathInvalid", row };
    if (!isUpstreamBase(upstream)) return { error: "routeUpstreamInvalid", row };
    if (item.enabled !== undefined && typeof item.enabled !== "boolean") return { error: "routeEnabledInvalid", row };
    if (item.rewrite_prefix != null && typeof item.rewrite_prefix !== "string") return { error: "routeRewriteInvalid", row };
    const rewrite = item.rewrite_prefix?.trim();
    if (rewrite && (rewrite.length > 512 || !isRoutePath(rewrite))) return { error: "routeRewriteInvalid", row };
    const priority = item.priority === undefined ? 0 : item.priority;
    if (typeof priority !== "number" || !Number.isInteger(priority) || priority < -2147483648 || priority > 2147483647) {
      return { error: "routePriorityInvalid", row };
    }
    items.push({
      path_prefix: path.replace(/\/+$/, "") || "/",
      upstream_url: upstream.replace(/\/+$/, ""),
      rewrite_prefix: rewrite ? rewrite.replace(/\/+$/, "") || "/" : null,
      priority,
      enabled: item.enabled ?? true,
    });
  }
  return version === undefined ? { items } : { items, expected_version: version };
}
