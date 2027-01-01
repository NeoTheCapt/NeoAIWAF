import { z } from "zod";
import { effectiveRuleMode, parseEngineMode } from "../lib/waf/mode";
import { normalizeMappedIp } from "../lib/waf/ip-range";
import { isRoutePath } from "../lib/waf/route-input";
import { checkIpAcl, matchAppRoute, prepareAppRoutes } from "../lib/waf/routing";
import { byId, id } from "./definition";
import type { ConsoleHttp } from "./http";
import { McpError } from "./security";

export const previewInput = byId.extend({
  path: z.string().max(2048).refine(isRoutePath, { params: { hint: "请填写不含查询串、片段或相对路径段的站内路径" } })
    .describe("应用内部路径，以 / 开头，不含 slug 挂载前缀、查询串或片段"),
  client_ip: z.union([z.ipv4(), z.ipv6()]).optional().describe("网关还原后的客户端 IP，省略时不判断 IP ACL"),
});

const toggle = z.object({ enabled: z.boolean().optional() }).nullish();
const site = z.object({
  id, enabled: z.boolean(), mode: z.enum(["protection", "detection"]), upstream_url: z.string(),
  rule_set_id: id.nullish(), maintenance: toggle, basic_auth: toggle, ws_enabled: z.boolean(),
  ip_acl: z.object({ allow: z.array(z.string()).optional(), deny: z.array(z.string()).optional() }).nullish(),
});
const routeList = z.object({
  items: z.array(z.object({
    id, app_id: id, path_prefix: z.string(), upstream_url: z.string(), rewrite_prefix: z.string().nullable(),
    priority: z.number(), enabled: z.boolean(), created_at: z.string(),
  })),
});
const platform = z.object({ settings: z.object({ engine_mode: z.string().optional() }) });

/** 只读取控制台配置。模拟路径和 IP 不发给网关、业务站点或控制台。 */
export async function previewRoute(
  http: ConsoleHttp, session: string, signal: AbortSignal, args: Record<string, unknown>,
) {
  const input = previewInput.parse(args);
  const read = (path: string) => http.json({ method: "GET", path }, session, signal);
  const [app, routes, settings] = await Promise.all([
    read("/apps/" + input.id).then(value => site.parse(value)),
    read("/apps/" + input.id + "/routes").then(value => routeList.parse(value)),
    read("/settings").then(value => platform.parse(value)),
  ]);
  if (app.id !== input.id || routes.items.some(row => row.app_id !== input.id)) throw new McpError("预览所需的配置不属于同一应用");
  const path = new URL(input.path, http.base).pathname;
  const route = matchAppRoute(prepareAppRoutes(routes.items), path);
  const engine = parseEngineMode(settings.settings.engine_mode) ?? "on";
  const ip = input.client_ip ? checkIpAcl(app.ip_acl, normalizeMappedIp(input.client_ip)) : "not_evaluated";
  const stage = !app.enabled ? "disabled" : app.maintenance?.enabled ? "maintenance"
    : ip === "deny" ? "ip_denied"
    : !input.client_ip && (app.ip_acl?.allow?.length || app.ip_acl?.deny?.length) ? "ip_required"
    : app.basic_auth?.enabled ? "basic_auth_required" : "access_checks_passed";
  return {
    app_id: app.id, path, access_stage: stage, ip_acl: ip,
    basic_auth_enabled: Boolean(app.basic_auth?.enabled), ws_enabled: app.ws_enabled,
    engine_mode: engine, app_mode: app.mode, effective_rule_mode: effectiveRuleMode(engine, app.mode),
    rule_set_id: app.rule_set_id ?? null, use_default_rule_set: !app.rule_set_id,
    route_id: route?.route.id ?? null, matched_prefix: routes.items.find(row => row.id === route?.route.id)?.path_prefix ?? null,
    upstream_base: route?.upstreamBase ?? app.upstream_url,
    rewritten_path: route?.rewrittenPath ?? path,
    note: "仅预览已保存的配置。未验证密码、执行规则或连接上游，路由结果以通过前置检查为条件。",
  };
}
