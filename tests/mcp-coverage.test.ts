import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, sep } from "node:path";
import { test } from "node:test";
import { NextRequest } from "next/server";
import { POST as testRule } from "../src/app/api/rules/test/route";
import { catalog, tools } from "../src/mcp/catalog";
import { formDefaults } from "../src/lib/waf/settings-form";
import { fixture, ok, profile, textOf } from "./mcp-fixture";

test("所有管理 API 主操作都有工具或认证流程覆盖，新增路由必须显式分配", () => {
  const directory = join(process.cwd(), "src/app/api");
  const source = new Set<string>();
  for (const file of readdirSync(directory, { recursive: true, encoding: "utf8" })) {
    if (!file.endsWith(sep + "route.ts")) continue;
    const code = readFileSync(join(directory, file), "utf8");
    const path = "/" + file.split(sep).slice(0, -1).join("/");
    for (const match of code.matchAll(/export async function (GET|POST|PATCH|PUT|DELETE)\(/g)) {
      source.add(match[1] + " " + path);
    }
  }
  const mapped = new Set(tools.map(item => item.method + " " + item.route));
  // 登录流程专用，不开放成模型可调用的匿名接口。POST /apps/[id]/routes 是 PUT 的别名。
  for (const internal of ["POST /auth/session", "GET /supabase-config", "POST /auth/event"]) {
    assert.ok(!mapped.has(internal));
    mapped.add(internal);
  }
  assert.deepEqual(mapped, source);
  assert.equal(tools.length, catalog.size);
  for (const tool of tools) {
    if (tool.method !== "GET" && tool.name !== "rules_test") assert.ok(tool.write, tool.name);
    if (tool.route.startsWith("/admin/") || tool.route.startsWith("/llm-") || tool.route === "/settings/geoip") {
      assert.ok(tool.admin, tool.name);
    }
  }
  const schema = catalog.get("settings_update")!.schema;
  assert.ok(schema.safeParse({ changes: formDefaults }).success);
});

test("接入文档中的权限表与管理员、分析师实际看到的工具完全一致", async t => {
  const guide = readFileSync(join(process.cwd(), "docs/mcp.md"), "utf8");
  const matrix = guide.split("## 2. 功能和权限")[1].split("## 3. 常用工作流")[0];
  const names = (field: string) => Array.from(field.matchAll(/`([a-z_]+)`/g), match => match[1]);
  const base: string[] = [];
  const extended: string[] = [];
  for (const line of matrix.split("\n").filter(line => line.startsWith("|"))) {
    const columns = line.split("|");
    base.push(...names(columns[2]));
    extended.push(...names(columns[3]));
  }
  assert.deepEqual([...base, ...extended].sort(), tools.map(tool => tool.name).sort());
  for (const role of ["analyst", "admin"]) {
    const allowed = role === "admin" ? [...base, ...extended] : base;
    for (const write of [true, false]) {
      const setup = await fixture(t, { account: () => ok(profile(role)), write, approval: () => true });
      const expected = allowed.filter(name => write || !catalog.get(name)!.write);
      assert.deepEqual((await setup.list()).sort(), expected.sort());
      assert.equal(expected.length, role === "admin" ? (write ? 62 : 27) : (write ? 28 : 21));
    }
  }
});

test("规则调试通过真实 Next 沙箱执行无害样本，支持查询参数、命中和不命中", async t => {
  const setup = await fixture(t, {
    response: async (url, init) => testRule(new NextRequest(url, { method: init.method, body: init.body })),
  });
  const sec_rule = 'SecRule ARGS:color "@streq blue" "id:1000021,phase:2,deny,status:403,msg:\'color\'"';
  for (const color of ["blue", "green"]) {
    const result = await setup.call("rules_test", { sec_rule, input: { uri: "/catalog?color=" + color } });
    assert.ok(!result.isError, textOf(result));
    assert.equal(JSON.parse(textOf(result)).data.blocked, color === "blue");
  }
  assert.equal(setup.requests.length, 2);
  assert.ok(setup.requests.every(req => req.url.pathname === "/console/api/rules/test"));
});

test("预览复用网关匹配顺序、段边界、IP ACL 与全局模式，模拟路径不会被实际请求", async t => {
  const app = {
    id: "site", enabled: true, mode: "protection", upstream_url: "https://default.invalid",
    ip_acl: { deny: ["192.0.2.0/24"] }, maintenance: { enabled: false }, ws_enabled: true,
  };
  const rule = {
    app_id: app.id, created_at: new Date().toISOString(), enabled: true, priority: 0, rewrite_prefix: "/",
    upstream_url: "https://api.invalid", path_prefix: "/api",
  };
  const routes = [
    { ...rule, id: "generic" },
    { ...rule, id: "products", path_prefix: "/商品", rewrite_prefix: "/库存" },
    { ...rule, id: "disabled", path_prefix: "/api/team/details", enabled: false },
    { ...rule, id: "team", path_prefix: "/api/team", rewrite_prefix: "/v1" },
  ];
  const setup = await fixture(t, {
    scope: "routes_preview",
    response: url => {
      if (url.pathname.endsWith("/settings")) return ok({ settings: { engine_mode: "detection" } });
      if (url.pathname.endsWith("/routes")) return ok({ items: routes });
      return ok(app);
    },
  });
  const explain = async (path: string, client_ip?: string) => {
    const value = await setup.call("routes_preview", { id: "site", path, client_ip });
    assert.ok(!value.isError, textOf(value));
    return JSON.parse(textOf(value)).data;
  };
  const detail = await explain("/api/team/details", "192.0.2.7");
  assert.equal(detail.access_stage, "ip_denied");
  assert.equal(detail.route_id, "team");
  assert.equal(detail.rewritten_path, "/v1/details");
  assert.equal(detail.effective_rule_mode, "detection");
  for (const path of ["/商品/blue", "/%e5%95%86%e5%93%81/blue"]) {
    const matched = await explain(path);
    assert.equal(matched.route_id, "products");
    assert.equal(matched.matched_prefix, "/商品");
    assert.equal(matched.rewritten_path, "/" + encodeURIComponent("库存") + "/blue");
  }
  const fallback = await explain("/apix");
  assert.equal(fallback.route_id, null);
  assert.equal(fallback.access_stage, "ip_required");
  assert.equal(fallback.upstream_base, app.upstream_url);
  app.maintenance.enabled = true;
  assert.equal((await explain("/api", "192.0.2.7")).access_stage, "maintenance");
  for (const { url, method } of setup.requests) {
    assert.equal(method, "GET");
    assert.equal(url.search, "");
    assert.ok(["/console/api/settings", "/console/api/apps/site", "/console/api/apps/site/routes"].includes(url.pathname));
  }
});

test("路由使用 items 全量替换，模型操作使用原接口的 action，报告和日志使用查询参数", async t => {
  const setup = await fixture(t, { write: true, approval: () => true });
  const calls = [
    ["routes_replace", { id: "app", items: [] }, "PUT", "/apps/app/routes", { items: [] }],
    ["llm_default", { id: "model" }, "POST", "/llm-configs/model?action=default", {}],
    ["llm_test", { id: "model" }, "POST", "/llm-configs/model?action=test", {}],
    ["audit_get", { id: "report" }, "GET", "/audit?id=report", undefined],
    ["audit_delete", { id: "report" }, "DELETE", "/audit?id=report", undefined],
    ["logs_verdict", { id: "row", verdict: "missed", expected_verdict_at: null }, "POST", "/logs/row/verdict",
      { verdict: "missed", expected_verdict_at: null }],
    ["rules_create", { rule_set_id: "set", sec_rule: "sample", action_override: "log" }, "POST", "/rules",
      { rule_set_id: "set", sec_rule: "sample", action_override: "log" }],
    ["settings_update", { changes: { engine_mode: "detection" } }, "PUT", "/settings",
      { changes: { engine_mode: "detection" } }],
  ] as const;
  for (const [name, args, method, path, body] of calls) {
    const result = await setup.call(name, args);
    assert.ok(!result.isError, textOf(result));
    const request = setup.requests.at(-1)!;
    assert.equal(request.method, method);
    assert.equal(request.url.pathname + request.url.search, "/console/api" + path);
    assert.deepEqual(request.body, body);
  }
});

test("MCP 使用每个站点独立的路由版本，确认条件与实际提交一致。409 后不自动重试", async t => {
  const previous = "a".repeat(64);
  const setup = await fixture(t, {
    write: true, approval: () => true,
    response: (url, init) => {
      if (init.method === "GET") return ok({ items: [], version: url.pathname.endsWith("/first/routes") ? previous : "empty" });
      if (url.pathname.endsWith("/first/routes")) return Response.json({ success: false, error: "路由已变化" }, { status: 409 });
      return ok({ count: 0, version: "empty" });
    },
  });
  for (const id of ["first", "second"]) await setup.call("routes_list", { id });
  const result = await setup.call("routes_replace", { id: "first", items: [] });
  assert.equal(JSON.parse(textOf(result)).status, 409);
  assert.equal(setup.requests.length, 3);
  assert.deepEqual(setup.requests[2].body, { items: [], expected_version: previous });
  assert.ok(setup.reviews[0].includes(previous));
  assert.ok(!(await setup.call("routes_replace", { id: "second", items: [] })).isError);
  assert.deepEqual(setup.requests[3].body, { items: [], expected_version: "empty" });
  assert.ok((await setup.call("routes_replace", { id: "second", items: [], expected_version: "invalid" })).isError);
  assert.equal(setup.reviews.length, 2);
});

test("路由写入状态不明时给出重新读取提示，不将后端异常正文转发给 Agent", async t => {
  const setup = await fixture(t, {
    write: true, approval: () => true,
    response: () => Response.json({ error: "测试服务异常详情" }, { status: 503 }),
  });
  const result = await setup.call("routes_replace", { id: "site", items: [] });
  assert.equal(JSON.parse(textOf(result)).status, 503);
  assert.match(textOf(result), /routes_list/);
  assert.doesNotMatch(textOf(result), /测试服务异常详情/);
  assert.equal(setup.requests.length, 1);
});
