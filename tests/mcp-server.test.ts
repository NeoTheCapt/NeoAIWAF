import assert from "node:assert/strict";
import { test } from "node:test";
import { tools } from "../src/mcp/catalog";
import { approvalTimeout } from "../src/mcp/approvals";
import { base, fixture, marker, ok, profile, textOf } from "./mcp-fixture";

for (const era of ["legacy", "auto"] as const) {
  test("MCP " + era + " 读取工具与提示词，确认后仅执行一次指定更新", async t => {
    const setup = await fixture(t, { era, write: true, approval: () => true });
    assert.equal(setup.client.getNegotiatedProtocolVersion(), era === "legacy" ? "2025-11-25" : "2026-07-28");
    const listed = await setup.client.listTools();
    assert.deepEqual(listed.tools.map(item => item.name), tools.map(item => item.name));
    for (const item of listed.tools) {
      assert.equal(item.inputSchema.type, "object");
      assert.equal(item.inputSchema.additionalProperties, false, item.name);
    }
    const templates = await setup.client.listPrompts();
    assert.deepEqual(templates.prompts.map(prompt => prompt.name), ["audit", "fp", "situation", "secrule"]);
    assert.equal((await setup.client.getPrompt({ name: "fp" })).messages[0].role, "user");
    const result = await setup.call("apps_update", { id: "site-1", mode: "detection" });
    assert.ok(!result.isError, textOf(result));
    assert.equal(setup.reviews.length, 1);
    assert.ok(setup.reviews[0].includes(base));
    for (const field of ["apps_update", "site-1", "detection"]) assert.ok(setup.reviews[0].includes(field));
    assert.equal(setup.requests.length, 1);
    assert.equal(setup.requests[0].method, "PATCH");
    assert.equal(setup.requests[0].url.href, base + "/api/apps/site-1");
    assert.deepEqual(setup.requests[0].body, { mode: "detection" });
    assert.equal(setup.verifications(), 5);
    assert.deepEqual(setup.audit.map(row => JSON.parse(row).status), ["pending", "ok"]);
    assert.doesNotMatch(setup.audit.join(""), /site-1|detection/);
    assert.ok(!JSON.stringify([result, setup.audit, setup.reviews]).includes(marker));
  });
}

test("确认后不能更换参数、工具或重放上一次的确认状态", async t => {
  for (const update of [{ arguments: { id: "other" } }, { name: "rules_delete" }]) {
    const changed = await fixture(t, {
      era: "auto", write: true, approval: () => true, reviewRound: params => Object.assign(params, update),
    });
    const result = await changed.call("apps_delete", { id: "one" });
    assert.equal(result.isError, true);
    assert.equal(changed.requests.length, 0);
  }
  let state: unknown;
  const repeated = await fixture(t, {
    era: "auto", write: true, approval: () => true,
    reviewRound(params) {
      if (state) params.requestState = state;
      else state = params.requestState;
    },
  });
  assert.ok(!(await repeated.call("apps_delete", { id: "one" })).isError);
  assert.ok(state);
  await assert.rejects(repeated.call("apps_delete", { id: "one" }), /Invalid or expired requestState/);
  assert.equal(repeated.requests.length, 1);
});

test("客户端返回确认时已过期，不能继续执行", async t => {
  let now = Date.now();
  t.mock.method(Date, "now", () => now);
  const setup = await fixture(t, {
    era: "auto", write: true, approval: () => true,
    reviewRound: () => { now += approvalTimeout; },
  });
  await assert.rejects(setup.call("apps_delete", { id: "one" }), /Invalid or expired requestState/);
  assert.equal(setup.reviews.length, 1);
  assert.equal(setup.requests.length, 0);
});

test("默认只读，白名单和角色同时限制发现和直接调用", async t => {
  const setup = await fixture(t, { account: () => ok(profile("analyst")), scope: "stats,users_list,apps_delete" });
  assert.deepEqual(await setup.list(), ["stats"]);
  for (const name of ["users_list", "apps_delete", "rules_test", "constructor", "unknown"]) {
    assert.equal((await setup.call(name, { id: "site-1" })).isError, true);
  }
  assert.equal(setup.requests.length, 0);
  const admin = await fixture(t, { approval: () => true });
  assert.ok(!(await admin.list()).includes("apps_delete"));
  assert.equal((await admin.call("apps_delete", { id: "site-1" })).isError, true);
  assert.equal(admin.reviews.length, 0);
  assert.equal(admin.requests.length, 0);
});

test("客户端缺少表单功能、拒绝或未勾选时，不能执行任何写入", async t => {
  for (const approval of [undefined, () => false, () => "decline" as const]) {
    const setup = await fixture(t, { write: true, approval });
    const status = JSON.parse(textOf(await setup.call("auth_status"))).data;
    assert.equal(status.can_write, Boolean(approval));
    assert.equal((await setup.list()).includes("apps_delete"), Boolean(approval));
    const result = await setup.call("apps_delete", { id: "old" });
    assert.equal(result.isError, true);
    assert.equal(setup.requests.length, 0);
  }
});

test("每次调用和批准后都复核控制台身份，降权、禁用、身份切换均中止", async t => {
  for (const next of [
    profile("analyst"), profile("unknown"), { ...profile(), status: "disabled" }, { ...profile(), userId: "other" },
  ]) {
    let active = profile();
    const setup = await fixture(t, {
      write: true, account: () => ok(active),
      approval: () => { active = next; return true; },
    });
    const result = await setup.call("apps_delete", { id: "old" });
    assert.equal(result.isError, true);
    assert.equal(setup.requests.length, 0);
    assert.equal(setup.verifications(), 2);
  }
});

test("认证失败时不返回工具、模板或业务数据，也不透传认证服务错误", async t => {
  const setup = await fixture(t, { account: () => Response.json({ error: marker }, { status: 401 }) });
  await assert.rejects(setup.list(), /会话无效/);
  await assert.rejects(setup.client.listPrompts(), /会话无效/);
  const result = await setup.call("stats");
  assert.ok(result.isError);
  assert.ok(!textOf(result).includes(marker));
  assert.equal(setup.requests.length, 0);
});

test("拒绝未知字段、跨路径 ID、不完整的站点和路由更新，并安全编码筛选条件", async t => {
  const setup = await fixture(t, { write: true, approval: () => true });
  for (const [name, args] of [
    ["stats", { path: "/settings" }], ["apps_get", { id: "site/other" }],
    ["apps_get", { id: "%2e" }], ["apps_update", { id: "site" }],
    ["apps_update", { id: "site", slug: "changed" }],
    ["routes_replace", { id: "site", routes: [] }],
    ["routes_replace", { id: "site", items: [{}] }],
    ["routes_replace", { id: "site", items: [{ path_prefix: "/catalog?q=3", upstream_url: "https://origin.invalid" }] }],
    ["routes_replace", { id: "site", items: [{ path_prefix: "/", upstream_url: "https://origin.invalid", rewrite_prefix: "/catalog#tab" }] }],
    ["routes_preview", { id: "site", path: "/a/../b" }],
    ["settings_update", { changes: { ai_temperature: 3 } }],
    ["settings_update", { changes: { arbitrary: 7 } }],
    ["users_create", { role: "admin", email: "user@example.invalid" }],
    ["logs_verdict", { id: "row", verdict: "confirmed" }],
  ] as const) {
    assert.equal((await setup.call(name, args)).isError, true, name);
  }
  assert.equal(setup.reviews.length + setup.requests.length, 0);
  const q = "资料 &page=3";
  assert.ok(!(await setup.call("logs_list", { q, page: 1 })).isError);
  assert.equal(setup.requests[0].url.searchParams.get("q"), q);
  assert.deepEqual(setup.requests[0].url.searchParams.getAll("page"), ["1"]);
});
