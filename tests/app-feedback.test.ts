import assert from "node:assert/strict";
import { test } from "node:test";
import { NextRequest } from "next/server";
import { POST } from "../src/app/api/apps/route";
import { PATCH } from "../src/app/api/apps/[id]/route";
import { appDatabaseError, appIssueResponse } from "../src/app/api/apps/validation";
import { normalizeBasicAuth } from "../src/app/api/apps/access-config";
import { EMPTY_ACCESS_FORM } from "../src/app/apps/app-access-form";
import { locateAppIssue } from "../src/app/apps/app-save";
import { describeAppIssue, isAppIssue, type AppIssue } from "../src/lib/waf/app-issues";
import { zhCN } from "../src/lib/i18n/zh-CN";
import { enUS } from "../src/lib/i18n/en-US";

const base = { name: "站点", slug: "site", upstream_url: "https://origin.invalid" };

async function checkIssue(response: Response, issue: AppIssue) {
  assert.equal(response.status, 400);
  const result = await response.json();
  assert.equal(result.success, false);
  assert.deepEqual(result.issue, issue);
  const detail = describeAppIssue(zhCN.apps, issue);
  assert.ok(result.error.includes(detail.path));
  assert.ok(result.error.includes(detail.message));
  assert.ok(isAppIssue(result.issue));
}

test("表单错误使用实际标签，区分默认上游与第几条路由的上游", () => {
  for (const a of [zhCN.apps, enUS.apps]) {
    assert.equal(describeAppIssue(a, { error: "upstreamRequired" }).path, [a.tabBasic, a.fieldUpstream].join(" › "));
    assert.equal(describeAppIssue(a, { error: "routeUpstreamInvalid", row: 2 }).path,
      [a.tabRoutes, a.routeNumber.replace("{row}", "2"), a.routeUpstream].join(" › "));
    assert.equal(describeAppIssue(a, { error: "basicPasswordRequired", row: 3 }).path,
      [a.tabAccess, a.userNumber.replace("{row}", "3"), a.baPassword].join(" › "));
    assert.equal(describeAppIssue(a, { error: "responseHeaderInvalid", row: 4 }).path,
      [a.tabHeaders, a.hoResponseSet, a.lineNumber.replace("{row}", "4")].join(" › "));
    assert.equal(describeAppIssue(a, { error: "logMaskInvalid", row: 2 }).path,
      [a.tabLog, a.lcMask, a.itemNumber.replace("{row}", "2")].join(" › "));
  }
  for (const issue of [null, {}, { error: "unknown" }, { error: "constructor" }, { error: "logMaskInvalid", row: -1 }]) {
    assert.equal(isAppIssue(issue), false);
  }
});

test("创建和编辑接口返回具体错误字段和条目，校验失败时不访问存储", async () => {
  const rows: [Record<string, unknown>, AppIssue][] = [
    [{ name: "" }, { error: "nameRequired" }],
    [{ domain: "https://example.invalid/" }, { error: "domainInvalid" }],
    [{ upstream_url: "" }, { error: "upstreamRequired" }],
    [{ upstream_url: "invalid" }, { error: "upstreamInvalid" }],
    [{ mode: "bad" }, { error: "modeInvalid" }],
    [{ real_ip_header: "unknown" }, { error: "realIpSourceInvalid" }],
    [{ host_mode: "unknown" }, { error: "hostModeInvalid" }],
    [{ host_mode: "custom", custom_host: "" }, { error: "customHostInvalid" }],
    [{ real_ip_header: "custom", real_ip_custom_header: "bad name" }, { error: "realIpInvalid" }],
    [{ upstream_timeout_sec: 0 }, { error: "timeoutInvalid" }],
    [{ max_body_kb: 10241 }, { error: "bodyLimitInvalid" }],
    [{ ws_enabled: 1 }, { error: "wsEnabledInvalid" }],
    [{ tls_enabled: 1 }, { error: "tlsEnabledInvalid" }],
    [{ maintenance: { enabled: "yes" } }, { error: "maintenanceEnabledInvalid" }],
    [{ ip_acl: { allow: ["192.0.2.1", "invalid"] } }, { error: "allowIpInvalid", row: 2 }],
    [{ ip_acl: { deny: ["invalid"] } }, { error: "denyIpInvalid", row: 1 }],
    [{ header_ops: { request_set: { "X-First": "one", Host: "invalid" } } }, { error: "requestSetProtected", row: 2 }],
    [{ header_ops: { response_set: { "X-Test": "bad\nvalue" } } }, { error: "responseValueInvalid", row: 1 }],
    [{ header_ops: { request_remove: ["x-foo", "x-bar", "Connection"] } }, { error: "requestRemoveProtected", row: 3 }],
    [{ header_ops: { response_remove: ["bad name"] } }, { error: "responseRemoveInvalid", row: 1 }],
    [{ log_config: { header_list: ["bad name"] } }, { error: "logListInvalid", row: 1 }],
    [{ log_config: { mask_headers: ["x-label", "bad name"] } }, { error: "logMaskInvalid", row: 2 }],
    [{ log_config: { headers: "invalid" } }, { error: "logModeInvalid" }],
    [{ log_config: { log_body: "invalid" } }, { error: "logBodyInvalid" }],
  ];
  for (const [patch, expected] of rows) {
    const body = JSON.stringify({ ...base, ...patch });
    await checkIssue(await POST(new NextRequest("https://console.invalid/api/apps", { method: "POST", body })), expected);
    await checkIssue(await PATCH(new NextRequest("https://console.invalid/api/apps/site", { method: "PATCH", body }),
      { params: Promise.resolve({ id: "site" }) }), expected);
  }
  for (const [patch, expected] of [
    [{ slug: "" }, { error: "slugRequired" }],
    [{ slug: "spaces here" }, { error: "slugInvalid" }],
    [{ tls_enabled: true }, { error: "tlsCertRequired" }],
    [{ basic_auth: { users: {} } }, { error: "basicUsersInvalid" }],
    [{ basic_auth: { enabled: true, users: [] } }, { error: "basicUsersRequired" }],
    [{ basic_auth: { enabled: true, users: [{ username: "new-user" }] } }, { error: "basicPasswordRequired", row: 1 }],
  ] as const) {
    const body = JSON.stringify({ ...base, ...patch });
    await checkIssue(await POST(new NextRequest("https://console.invalid/api/apps", { method: "POST", body })), expected);
  }
  const message = await normalizeBasicAuth({ users: [{ username: "invalid name" }] }, null);
  assert.match(String(message), /第 1 个用户 › 用户名/);
  await checkIssue(appIssueResponse({ error: "routesPayloadInvalid" }), { error: "routesPayloadInvalid" });
});

test("数据库唯一约束分别定位业务域名、接入标识，未知冲突不猜测字段", async () => {
  await checkIssue(appDatabaseError({ code: "23505", message: "protected_apps_domain_uidx" }), { error: "domainTaken" });
  await checkIssue(appDatabaseError({ code: "23505", message: "duplicate", details: "Key (slug) already exists" }), { error: "slugTaken" });
  const response = appDatabaseError({ code: "23505", message: "other constraint" });
  assert.equal(response.status, 409);
  assert.equal((await response.json()).issue, undefined);
});

test("将服务端的序号还原为表单位置，保留原始空行和额外脱敏列表顺序", () => {
  const state = {
    ...EMPTY_ACCESS_FORM,
    hoRequestSet: "X-First: 1\n\nHost: site.invalid",
    hoResponseSet: "\nX-Other: value\nX-Second: value",
    lcMaskHeaders: "cookie, x-test, X-test, bad name",
    baUsers: [{ username: "", password: "" }, { username: "new", password: "" }],
  };
  assert.deepEqual(locateAppIssue({ error: "requestSetProtected", row: 2 }, state), { error: "requestSetProtected", row: 3 });
  assert.deepEqual(locateAppIssue({ error: "responseValueInvalid", row: 1 }, state), { error: "responseValueInvalid", row: 2 });
  assert.deepEqual(locateAppIssue({ error: "logMaskInvalid", row: 2 }, state), { error: "logMaskInvalid", row: 4 });
  assert.deepEqual(locateAppIssue({ error: "basicPasswordRequired", row: 1 }, state), { error: "basicPasswordRequired", row: 2 });
});
