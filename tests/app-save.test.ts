import assert from "node:assert/strict";
import { test } from "node:test";
import { accessFormFromApp, EMPTY_ACCESS_FORM, type RouteItem } from "../src/app/apps/app-access-form";
import { EMPTY_FORM, prepareAppSave, savedAppSnapshot, type AppSnapshot } from "../src/app/apps/app-save";
import { accessPatch } from "../src/app/api/apps/access-config";
import { compareAppRoutes, parseRouteUpdate } from "../src/lib/waf/route-input";

const route: RouteItem = {
  path_prefix: "/api", upstream_url: "https://origin.invalid", rewrite_prefix: "/", priority: 7, enabled: false,
};
const form = { ...EMPTY_FORM, name: "站点", slug: "site", upstream_url: "https://site.invalid" };

function site(routes: RouteItem[] = []): AppSnapshot {
  return { form, access: { ...EMPTY_ACCESS_FORM, routes } };
}

function prepare(current: AppSnapshot, saved: AppSnapshot | null, canSaveRoutes = true) {
  const result = prepareAppSave(current, saved, canSaveRoutes);
  if ("error" in result) assert.fail(result.error);
  return result;
}

test("修改站点名称只提交名称，不替换未改动、尚未加载或无权保存的路由", () => {
  for (const routes of [[], [route]]) {
    const saved = site(routes);
    const next = { ...site(routes.map(item => ({ ...item }))), form: { ...form, name: "新名称" } };
    const expected = { payload: { name: "新名称" }, routeUpdate: null };
    assert.deepEqual(prepare(next, saved), expected);
    assert.deepEqual(prepare({ ...next, access: EMPTY_ACCESS_FORM }, saved, false), expected);
  }
  assert.equal(prepare(site([route]), site(), false).routeUpdate, null);
  assert.equal(prepare(site(), null).routeUpdate, null);
});

test("创建和编辑均从路由表单发送 items 数组，只有显式删除最后一条才发送空数组", () => {
  for (const saved of [null, site()]) {
    const { payload, routeUpdate } = prepare(site([route]), saved);
    assert.ok(!("routes" in payload) && !("items" in payload));
    assert.deepEqual(JSON.parse(JSON.stringify(routeUpdate)), saved ? { items: [route] } : { items: [route], expected_version: "empty" });
    assert.deepEqual(parseRouteUpdate(JSON.parse(JSON.stringify(routeUpdate))), routeUpdate);
    if (saved) assert.deepEqual(payload, {});
  }
  assert.deepEqual(prepare(site(), site([route])), { payload: {}, routeUpdate: { items: [] } });
  assert.deepEqual(prepare(site([route]), site([route])), { payload: {}, routeUpdate: null });
});

test("应用保存成功后路由写入失败，重试只重新提交用户修改的部分", () => {
  const current = site([route]);
  for (const before of [null, { ...site(), form: { ...form, name: "原名称" } }]) {
    const saved = savedAppSnapshot(current, before);
    assert.deepEqual(prepare(current, saved), {
      payload: {}, routeUpdate: before ? { items: [route] } : { items: [route], expected_version: "empty" },
    });
    const edited = { ...current, form: { ...form, domain: "site.invalid" } };
    assert.deepEqual(prepare(edited, saved).payload, { domain: "site.invalid" });
  }
});

test("旧版丢失 items、错误类型和无效列表都不能触发清空或部分写入", () => {
  const missing = JSON.parse(JSON.stringify({ items: undefined }));
  for (const body of [missing, null, [], { routes: [] }, { items: null }, { items: {} }, { items: "[]" }]) {
    assert.deepEqual(parseRouteUpdate(body), { error: "routesPayloadInvalid" });
  }
  assert.deepEqual(parseRouteUpdate({ items: [] }), { items: [] });
  assert.deepEqual(parseRouteUpdate({ items: Array(51).fill(route) }), { error: "routesTooMany" });
  for (const bad of [null, [], { path_prefix: ["/"] }, { upstream_url: [route.upstream_url] },
    { rewrite_prefix: 3 }, { priority: 3.5 }, { priority: 2147483648 }, { enabled: "false" }]) {
    const result = parseRouteUpdate({ items: [route, !bad || Array.isArray(bad) ? bad : { ...route, ...bad }] });
    assert.ok("error" in result);
    assert.equal(result.row, 2);
  }
  const next = site([route, { ...route, upstream_url: "" }]);
  const invalid = prepareAppSave({ ...next, form: { ...form, name: "新名称" } }, site(), true);
  assert.deepEqual(invalid, { error: "routeUpstreamInvalid", row: 2 });
});

test("回填和提交保留禁用状态、零优先级和空改写，显示顺序与网关一致", () => {
  const dbRoute = { ...route, priority: 0, rewrite_prefix: null };
  const loaded = accessFormFromApp({ routes: [dbRoute] });
  assert.equal(loaded.routes[0].rewrite_prefix, "");
  assert.deepEqual(prepare({ form, access: loaded }, site()).routeUpdate, { items: [dbRoute] });
  const deep = { ...dbRoute, path_prefix: "/api/v1" };
  const short = { ...route, path_prefix: "/z" };
  assert.deepEqual([short, dbRoute, route, deep].sort(compareAppRoutes), [deep, route, dbRoute, short]);
});

test("访问控制、头改写和日志列表从表单到 API 均保持数组，空列表明确提交", () => {
  const access = {
    ...EMPTY_ACCESS_FORM,
    baUsers: [{ username: "operator", password: "" }],
    aclAllow: "192.0.2.1, 192.0.2.2", aclDeny: "198.51.100.0/24",
    hoRequestRemove: "X-Old, X-Debug", hoResponseRemove: "X-Test",
    lcHeaders: "list" as const, lcHeaderList: "Accept\nContent-Type", lcMaskHeaders: "X-Extra",
  };
  const update = prepare({ form, access }, site());
  assert.equal(update.routeUpdate, null);
  const body = JSON.parse(JSON.stringify(update.payload));
  assert.deepEqual(body.basic_auth.users, [{ username: "operator" }]);
  assert.deepEqual(body.ip_acl, { allow: ["192.0.2.1", "192.0.2.2"], deny: ["198.51.100.0/24"] });
  assert.deepEqual(body.header_ops.request_remove, ["x-old", "x-debug"]);
  assert.deepEqual(body.header_ops.response_remove, ["x-test"]);
  assert.deepEqual(body.log_config.header_list, ["accept", "content-type"]);
  assert.deepEqual(body.log_config.mask_headers, ["x-extra"]);
  assert.equal(typeof accessPatch(body), "object");
  const clear = prepare({ form, access: { ...access, aclAllow: "" } }, { form, access });
  assert.deepEqual(clear.payload, { ip_acl: { allow: [], deny: ["198.51.100.0/24"] } });
});

test("改写头缺少分隔符或名称重复时定位到错误行，允许显式清空和含冒号的值", () => {
  const saved = { form, access: { ...EMPTY_ACCESS_FORM, hoRequestSet: "X-Old: previous" } };
  for (const [field, error] of [["hoRequestSet", "requestHeaderInvalid"], ["hoResponseSet", "responseHeaderInvalid"]]) {
    for (const line of ["no colon", "x-label: duplicate", "bad name: test", ": empty"]) {
      const access = { ...saved.access, [field]: "X-Label: first\n\n" + line };
      assert.deepEqual(prepareAppSave({ form, access }, saved, true), { error, row: 3 });
    }
  }
  assert.deepEqual(prepare(site(), saved).payload.header_ops?.request_set, {});
  const access = { ...saved.access, hoRequestSet: "X-Target: https://site.invalid:443" };
  assert.deepEqual(prepare({ form, access }, saved).payload.header_ops?.request_set, {
    "x-target": "https://site.invalid:443",
  });
});

test("编辑认证用户时空用户名不能静默删除，未修改的其他访问配置不会覆盖", () => {
  const saved = { form, access: accessFormFromApp({
    basic_auth: { enabled: true, realm: "Site", users: [{ username: "operator" }] },
    ip_acl: { allow: ["192.0.2.2"] }, log_config: { headers: "none" },
  }) };
  const emptyUser = { ...saved.access, baUsers: [{ username: " ", password: "" }] };
  assert.deepEqual(prepareAppSave({ form, access: emptyUser }, saved, true), { error: "basicUserInvalid", row: 1 });
  const access = { ...saved.access, mtEnabled: true, mtMessage: "维护", baUsers: [...saved.access.baUsers] };
  assert.deepEqual(prepare({ form, access }, saved).payload, { maintenance: { enabled: true, message: "维护" } });
});

test("新旧站点均保留原路由版本，冲突后的重试不能覆盖别人刚保存的配置", () => {
  const version = "a".repeat(64);
  const saved = { ...site([route]), routeVersion: version };
  const cleared = prepare(site(), saved);
  assert.deepEqual(cleared.routeUpdate, { items: [], expected_version: version });
  const retry = savedAppSnapshot(site(), saved);
  assert.deepEqual(prepare(site(), retry), cleared);
  assert.equal(prepare(site([route]), null).routeUpdate?.expected_version, "empty");
  assert.equal(prepare(site(), saved, false).routeUpdate, null);
  for (const expected_version of [null, 1, "", [], "old", "a".repeat(65)]) {
    assert.deepEqual(parseRouteUpdate({ items: [], expected_version }), { error: "routesVersionInvalid" });
  }
});

test("路径路由只允许站内路径，校验指出对应的行和匹配或重写字段", () => {
  for (const value of ["/news?q=abc", "/section#intro", "/file name", "//catalog", "/a\\b", "/a/../b", "/a/%2e/b", "/a\u0000b"]) {
    for (const key of ["path_prefix", "rewrite_prefix"]) {
      const current = site([route, { ...route, [key]: value }]);
      assert.deepEqual(prepareAppSave(current, site(), true), {
        error: key === "path_prefix" ? "routePathInvalid" : "routeRewriteInvalid", row: 2,
      });
    }
  }
  for (const value of ["/", "/商品", "/file%20name", "/abc%3F", "/.well-known", "/a.b"]) {
    const current = site([{ ...route, path_prefix: value, rewrite_prefix: value }]);
    assert.equal(prepare(current, site()).routeUpdate?.items[0].path_prefix, value);
  }
});
