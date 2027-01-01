import { z } from "zod";
import { isAppHost, isUpstreamBase } from "../lib/waf/app-config";
import { parseIpRange } from "../lib/waf/ip-range";
import { isRoutePath, routeVersionPattern } from "../lib/waf/route-input";
import { byId, description, empty, hasChanges, id, label, ref, tool, type ToolContext } from "./definition";
import { previewInput } from "./preview";
import { McpError, sensitiveKey } from "./security";

const header = z.string().regex(/^[a-zA-Z0-9-]{1,64}$/);
const headerList = z.array(header).max(50);
const logHeaders = z.array(z.string().min(1).max(128).regex(/^[!#$%&'*+.^_\x60|~a-zA-Z0-9-]+$/)).max(50);
const headerMap = z.record(header, z.string().max(2048).regex(/^[^\r\n\0]*$/))
  .refine(values => Object.keys(values).length <= 50);
const acl = z.array(z.string().trim().min(1).max(128).refine(value => Boolean(parseIpRange(value)))).max(200);
const host = z.string().trim().min(1).max(255).refine(isAppHost);
const upstream = z.string().trim().max(2048).refine(value => isUpstreamBase(value, true));

const app = z.strictObject({
  name: label,
  upstream_url: upstream.describe("HTTP(S) 上游基地址，不含账号、查询串或片段"),
  domain: host.nullish(),
  description: description.nullish(),
  enabled: z.boolean().optional(),
  mode: z.enum(["protection", "detection"]).optional(),
  rule_set_id: id.nullish().describe("绑定规则集 ID，传 null 解绑"),
  real_ip_header: z.enum(["remote", "x-forwarded-for", "x-real-ip", "custom"]).optional(),
  real_ip_custom_header: header.nullish(),
  ws_enabled: z.boolean().optional(),
  host_mode: z.enum(["origin", "upstream", "custom"]).optional(),
  custom_host: host.nullish(),
  upstream_timeout_sec: z.int().min(1).max(600).optional(),
  max_body_kb: z.int().min(1).max(10240).optional(),
  tls_enabled: z.boolean().optional().describe("关闭时控制台会清除已有证书和私钥"),
  tls_cert_ref: ref.optional(),
  tls_key_ref: ref.optional(),
  basic_auth: z.strictObject({
    enabled: z.boolean(), realm: z.string().regex(/^[ -~]{1,64}$/).optional(),
    users: z.array(z.strictObject({
      username: z.string().regex(/^[a-zA-Z0-9_.@-]{1,64}$/),
      password_ref: ref.optional().describe("新用户必填，已有用户名省略时保留已保存的密码"),
    })).max(100),
  }).optional(),
  maintenance: z.strictObject({ enabled: z.boolean(), message: description.optional() }).optional(),
  ip_acl: z.strictObject({ allow: acl, deny: acl }).optional(),
  log_config: z.strictObject({
    headers: z.enum(["all", "none", "list"]), header_list: logHeaders.optional(),
    mask_headers: logHeaders.optional(), log_body: z.boolean(),
  }).optional(),
  header_ops: z.strictObject({
    request_set: headerMap, response_set: headerMap,
    request_remove: headerList, response_remove: headerList,
    request_refs: z.array(z.strictObject({ name: header, ref })).max(50).optional()
      .describe("敏感请求头使用 REQUEST_HEADER 引用，禁止在响应头中回显凭据"),
  }).optional(),
});

type AppInput = Partial<z.infer<typeof app>> & { id?: string; slug?: string };

/** 凭据只能通过专用引用字段传递，在向用户请求确认之前先校验各引用的使用条件。 */
function checkApp(input: AppInput, ctx: z.RefinementCtx) {
  const issue = (path: (string | number)[], message: string) => ctx.addIssue({ code: "custom", path, params: { hint: message } });
  const creating = input.slug !== undefined;
  if (input.real_ip_header === "custom" && !input.real_ip_custom_header) {
    issue(["real_ip_custom_header"], "使用自定义真实 IP 来源时需指定请求头");
  }
  if (input.host_mode === "custom" && !input.custom_host) issue(["custom_host"], "自定义 Host 模式需提供域名");
  if (creating && input.tls_enabled) {
    if (!input.tls_cert_ref) issue(["tls_cert_ref"], "新站点启用 HTTPS 需指定证书别名");
    if (!input.tls_key_ref) issue(["tls_key_ref"], "新站点启用 HTTPS 需指定私钥别名");
  } else if ((creating || input.tls_enabled === false) && (input.tls_cert_ref || input.tls_key_ref)) {
    issue(["tls_enabled"], "未启用 HTTPS 时请移除证书和私钥别名");
  }
  if (input.basic_auth?.enabled && !input.basic_auth.users.length) {
    issue(["basic_auth", "users"], "启用 Basic Auth 至少需要一个用户");
  }
  const users = new Set<string>();
  input.basic_auth?.users.forEach(({ username, password_ref }, index) => {
    if (users.has(username)) issue(["basic_auth", "users", index, "username"], "用户名重复");
    users.add(username);
    if (creating && !password_ref) issue(["basic_auth", "users", index, "password_ref"], "新用户需要密码别名");
  });
  if (!input.header_ops) return;
  const names = new Set(Object.keys(input.header_ops.request_set).map(key => key.toLowerCase()));
  input.header_ops.request_refs?.forEach(({ name }, index) => {
    if (!sensitiveKey(name) || names.has(name.toLowerCase())) {
      issue(["header_ops", "request_refs", index, "name"], "只接受不重复的敏感请求头名称");
    }
    names.add(name.toLowerCase());
  });
  if (names.size > 50) issue(["header_ops", "request_refs"], "引用与普通请求头合计不能超过 50 个");
}

function appBody(input: AppInput, context: ToolContext) {
  const { tls_cert_ref, tls_key_ref, basic_auth, header_ops, ...rest } = input;
  delete rest.id;
  const { config, redactor } = context;
  const body: Record<string, unknown> = rest;
  if (tls_cert_ref) body.tls_cert = redactor.protect(config.reference("TLS_CERT", tls_cert_ref)!);
  if (tls_key_ref) body.tls_key = redactor.protect(config.reference("TLS_KEY", tls_key_ref)!);
  if (basic_auth) {
    body.basic_auth = {
      ...basic_auth,
      users: basic_auth.users.map(({ username, password_ref }) => {
        if (!password_ref) return { username };
        const password = config.reference("BASIC_PASSWORD", password_ref)!;
        if (password.length < 6) throw new McpError("Basic Auth 用户密码配置长度不足");
        return { username, password: redactor.protect(password) };
      }),
    };
  }
  if (header_ops) {
    const { request_refs, ...ops } = header_ops;
    const request_set = { ...ops.request_set };
    for (const { name, ref } of request_refs ?? []) {
      const value = config.reference("REQUEST_HEADER", ref)!;
      if (value.length > 2048 || /[^\t\x20-\x7e\x80-\xff]/.test(value)) {
        throw new McpError("header_ops.request_refs 对应的请求头值格式无效");
      }
      request_set[name] = redactor.protect(value);
    }
    body.header_ops = { ...ops, request_set };
  }
  return body;
}

const route = z.strictObject({
  path_prefix: z.string().trim().max(200).refine(isRoutePath, { params: { hint: "请填写以 / 开头且不含查询串、片段或相对路径段的站内路径" } }),
  upstream_url: z.string().trim().max(2048).refine(value => isUpstreamBase(value)),
  rewrite_prefix: z.string().trim().max(512).refine(path => !path || isRoutePath(path),
    { params: { hint: "请填写有效的站内路径，填 / 剥离前缀，留空保留原路径" } }).nullish()
    .describe("以 / 开头，/ 表示剥离前缀，留空不重写"),
  priority: z.int32().optional(), enabled: z.boolean().optional(),
});

export const appTools = [
  tool("apps_list", "read", "GET", "/apps", empty, "列出应用、绑定规则集及接入配置"),
  tool("apps_get", "read", "GET", "/apps/[id]", byId, "查看站点配置、访问控制、TLS 状态、Header 和日志策略"),
  tool("apps_create", "adminWrite", "POST", "/apps", app.extend({
    slug: z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}$/),
  }).superRefine(checkApp), "创建接入应用。路径路由在创建成功后通过 routes_replace 单独设置", { body: appBody }),
  tool("apps_update", "adminWrite", "PATCH", "/apps/[id]", app.partial().extend({ id }).refine(hasChanges).superRefine(checkApp),
    "更新站点指定字段。每个嵌套配置整体替换，请先用 apps_get 核对，slug 不可修改", { body: appBody }),
  tool("apps_delete", "adminWrite", "DELETE", "/apps/[id]", byId, "删除站点并停止其流量接入"),
  tool("routes_preview", "read", "GET", "/apps/[id]", previewInput,
    "预览站点路由、路径重写、访问控制与有效引擎模式。只读站点、路由和全局配置，不对目标发请求"),
  tool("routes_list", "read", "GET", "/apps/[id]/routes", byId, "按匹配优先级列出指定应用的路径路由"),
  tool("routes_replace", "adminWrite", "PUT", "/apps/[id]/routes", z.strictObject({
    id, items: z.array(route).max(50).describe("完整的新路由列表。显式传 [] 会清空所有路由"),
    expected_version: z.string().regex(routeVersionPattern).optional()
      .describe("传入 routes_list 返回的 version 防止覆盖其他人的修改，空列表版本为 empty"),
  }), "全量替换站点路径路由，先用 routes_list 读取版本并保留未变更项。409 时重新核对"),
];
