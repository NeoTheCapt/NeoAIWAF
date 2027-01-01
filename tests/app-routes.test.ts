import assert from "node:assert/strict";
import { test } from "node:test";
import { replaceRoutes, RouteConflict, routeVersion, RouteWriteUncertain } from "../src/app/api/apps/replace-routes";
import { matchAppRoute } from "../src/lib/waf/access";
import { accessFormFromApp } from "../src/app/apps/app-access-form";
import { accessPatch, normalizeBasicAuth } from "../src/app/api/apps/access-config";
import { validateAppTls, validateGatewayConfig } from "../src/app/api/apps/serialize";

test("路由回填保留关闭状态、优先级和重写前缀", () => {
  const item = { path_prefix: "/api", upstream_url: "https://example.invalid", rewrite_prefix: "/v1", enabled: false, priority: 7 };
  assert.deepEqual(accessFormFromApp({ routes: [item] }).routes, [item]);
});

test("根路由重写保留路径分隔符，普通路由按段匹配", () => {
  const root = { id: "1", app_id: "app", path_prefix: "/", upstream_url: "https://example.invalid/",
    rewrite_prefix: "/v1", priority: 0, enabled: true, created_at: "" };
  const api = { ...root, path_prefix: "/api", rewrite_prefix: "/" };
  assert.equal(matchAppRoute([api, root], "/apix")?.rewrittenPath, "/v1/apix");
  assert.equal(matchAppRoute([api, root], "/api/users")?.rewrittenPath, "/users");
  assert.equal(matchAppRoute([api, root], "/api")?.rewrittenPath, "/");
  assert.equal(matchAppRoute([root], "/")?.rewrittenPath, "/v1");
});

test("新路由插入失败不删除原配置，重试只清理旧行", async () => {
  const removed: string[][] = [];
  const live = new Set(["old"]);
  const store = {
    currentIds: async () => [...live],
    insert: async () => { live.add("new"); return ["new"]; },
    remove: async (ids: string[]) => { removed.push(ids); ids.forEach(id => live.delete(id)); },
  };
  await assert.rejects(replaceRoutes({ ...store, insert: async () => { throw new Error("写入失败"); } }));
  assert.equal(removed.length, 0);
  await replaceRoutes(store);
  assert.deepEqual(removed, [["old"]]);
});

test("旧路由删除失败时撤销本次新增的行", async () => {
  const removed: string[][] = [];
  const live = new Set(["old"]);
  await assert.rejects(replaceRoutes({
    currentIds: async () => [...live],
    insert: async () => { live.add("new"); return ["new"]; },
    remove: async ids => {
      removed.push(ids);
      if (ids.includes("old")) throw new Error("删除失败");
      ids.forEach(id => live.delete(id));
    },
  }), /删除失败/);
  assert.deepEqual([...live], ["old"]);
  assert.deepEqual(removed, [["old"], ["new"]]);
});

test("配置保存前校验请求和响应头的值，保留合法改写", async () => {
  const { normalizeHeaderOps } = await import("../src/app/api/apps/access-config");
  for (const field of ["request_set", "response_set"]) {
    assert.equal(typeof normalizeHeaderOps({ [field]: { "X-Label": "line\nnext" } }), "string");
    assert.equal(typeof normalizeHeaderOps({ [field]: { "X-Label": "simple" } }), "object");
  }
});

test("新建和编辑应用均拒绝错误类型的开关及不完整的访问配置", async () => {
  for (const key of ["enabled", "tls_enabled", "ws_enabled"]) {
    assert.ok(validateGatewayConfig({ [key]: "false" }));
    assert.equal(validateGatewayConfig({ [key]: false }), null);
  }
  for (const patch of [
    { host_mode: "custom", custom_host: "origin.invalid:65536" },
    { custom_host: ["invalid"] }, { real_ip_custom_header: ["x-client"] },
    { max_body_kb: true }, { upstream_timeout_sec: [30] },
  ]) assert.ok(validateGatewayConfig(patch));
  assert.equal(typeof await normalizeBasicAuth({ enabled: "false" }, null), "string");
  assert.equal(typeof await normalizeBasicAuth({ users: "invalid" }, null), "string");
  for (const body of [
    { maintenance: { enabled: "false" } }, { log_config: { log_body: "false" } },
    { log_config: { header_list: "accept" } }, { log_config: { mask_headers: ["invalid header"] } },
    { log_config: { mask_headers: Array.from({ length: 51 }, (_, index) => "x-" + index) } },
    { header_ops: { request_remove: ["Host"] } }, { header_ops: { response_set: { Upgrade: "abc" } } },
    { header_ops: [] }, { ip_acl: false },
  ]) assert.equal(typeof accessPatch(body), "string");
  assert.deepEqual(accessPatch({ name: "应用" }), {});
  assert.deepEqual(accessPatch({ maintenance: { enabled: false, message: "  暂停服务 " } }), {
    maintenance: { enabled: false, message: "暂停服务" },
  });
});

test("启用 HTTPS 需要完整的证书配置，编辑时空白字段沿用现有配置", () => {
  const patch = { tls_enabled: true, tls_cert: "  " };
  assert.equal(validateGatewayConfig(patch), null);
  assert.deepEqual(patch, { tls_enabled: true });
  assert.match(validateAppTls(patch) ?? "", /同时提供/);
  assert.equal(validateAppTls({ tls_enabled: false }, { tls_enabled: true }), null);
});

test("应用接口在访问存储前拒绝无效的 WebSocket 开关和配置格式", async () => {
  const { NextRequest } = await import("next/server");
  const { POST } = await import("../src/app/api/apps/route");
  const { PATCH } = await import("../src/app/api/apps/[id]/route");
  const base = { name: "应用", slug: "example", upstream_url: "https://example.invalid" };
  for (const body of ["{", JSON.stringify({ ...base, ws_enabled: "false" }),
    JSON.stringify({ ...base, maintenance: { enabled: 1 } })]) {
    const create = await POST(new NextRequest("https://console.invalid/api/apps", { method: "POST", body }));
    const update = await PATCH(new NextRequest("https://console.invalid/api/apps/row", { method: "PATCH", body }),
      { params: Promise.resolve({ id: "row" }) });
    assert.equal(create.status, 400);
    assert.equal(update.status, 400);
  }
});

test("同一站点并发替换路由不得把两次提交的列表拼在一起", async () => {
  const live = new Set(["old"]);
  const store = (id: string) => ({
    currentIds: async () => [...live],
    insert: async () => {
      live.add(id);
      return [id];
    },
    remove: async (ids: string[]) => { ids.forEach(key => live.delete(key)); },
  });
  const results = await Promise.allSettled([replaceRoutes(store("first")), replaceRoutes(store("second"))]);
  assert.ok(results.some(r => r.status === "rejected"));
  assert.equal(live.size, 1);
  if (results.every(r => r.status === "rejected")) assert.deepEqual([...live], ["old"]);
});

test("旧路由已在存储中删除但返回时断线，不能再把新路由误删", async () => {
  const live = new Set(["old"]);
  await replaceRoutes({
    currentIds: async () => [...live],
    insert: async () => { live.add("new"); return ["new"]; },
    remove: async ids => {
      ids.forEach(id => live.delete(id));
      if (ids.includes("old")) throw new Error("回包中断");
    },
  });
  assert.deepEqual([...live], ["new"]);
});

test("版本比较与行顺序无关，覆盖旧表单和清空路由时先检查版本", async () => {
  const live = new Set(["b", "a"]);
  const version = routeVersion(["a", "b"]);
  assert.equal(routeVersion([...live]), version);
  let inserted = 0;
  const store = {
    currentIds: async () => [...live],
    insert: async () => { inserted++; return []; },
    remove: async (ids: string[]) => { for (const id of ids) live.delete(id); },
  };
  await assert.rejects(replaceRoutes(store, routeVersion(["a"])), RouteConflict);
  await assert.rejects(replaceRoutes(store, "empty"), RouteConflict);
  assert.equal(inserted, 0);
  assert.equal(live.size, 2);
  assert.equal(await replaceRoutes(store, version), "empty");
  assert.equal(live.size, 0);
  await assert.rejects(replaceRoutes(store, version), RouteConflict);
  assert.equal(inserted, 1);
});

test("旧路由删除结果未知且无法回读时保留新路由，提示人工核对", async () => {
  let lost = false;
  const live = new Set(["old"]);
  await assert.rejects(replaceRoutes({
    currentIds: async () => {
      if (lost) throw new Error("暂不可用");
      return [...live];
    },
    insert: async () => { live.add("new"); return ["new"]; },
    remove: async ids => {
      for (const id of ids) live.delete(id);
      lost = true;
      throw new Error("暂不可用");
    },
  }), RouteWriteUncertain);
  assert.deepEqual([...live], ["new"]);
});

test("HTTPS 未开启时拒绝隐式写入证书材料，关闭 HTTPS 仍能清除旧配置", () => {
  assert.match(validateAppTls({ tls_cert: "invalid" }, { tls_enabled: false }) ?? "", /启用 HTTPS/);
  assert.match(validateAppTls({ tls_enabled: false, tls_cert: "invalid" }) ?? "", /启用 HTTPS/);
  assert.equal(validateAppTls({ tls_enabled: false }, { tls_enabled: true }), null);
});
