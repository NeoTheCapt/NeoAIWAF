import assert from "node:assert/strict";
import { test } from "node:test";
import { NextRequest } from "next/server";
import { aiSetting, appPatch, finishChange, requireChangedRow, restoreApp, reversePatch, rollbackOnce } from "../src/lib/ai/changes";
import { isUpstreamBase } from "../src/lib/waf/app-config";
import { POST as rollback } from "../src/app/api/changes/[id]/rollback/route";
import { POST as generateAudit } from "../src/app/api/ai/audit/route";
import { DELETE as deleteAudit } from "../src/app/api/audit/route";
import { consumeConfirmation, getPendingConfirmation, queueConfirmation } from "../src/lib/ai/confirmations";

test("两个请求同时读取确认项时仅能执行一次，到期即失效", (t) => {
  let now = 1000;
  t.mock.method(Date, "now", () => now);
  const queue = () => queueConfirmation({
    userId: "admin", sessionId: "chat", messages: [],
    prepared: { tool: "mark_log", args: {}, targetId: "row", targetType: "log", summary: "研判", before: null },
  });
  const p = queue();
  const other = getPendingConfirmation(p.id);
  assert.ok(other);
  assert.equal(other, p);
  assert.equal(consumeConfirmation({ ...p }), false);
  assert.equal(consumeConfirmation(p), true);
  assert.equal(consumeConfirmation(other), false);
  assert.equal(getPendingConfirmation(p.id), null);
  const expires = queue();
  const checked = queue();
  now = expires.expiresAt;
  assert.equal(consumeConfirmation(expires), false);
  assert.equal(getPendingConfirmation(checked.id), null);
});

test("审计归档和删除在访问数据库或调用模型前要求认证", async () => {
  const create = await generateAudit(new NextRequest("https://console.invalid/api/ai/audit", { method: "POST" }));
  const remove = await deleteAudit(new NextRequest("https://console.invalid/api/audit", { method: "DELETE" }));
  assert.equal(create.status, 401);
  assert.equal(remove.status, 401);
});

test("直接回滚接口在访问变更记录前要求认证", async () => {
  const res = await rollback(new NextRequest("https://console.invalid/api/changes/example/rollback", { method: "POST" }),
    { params: Promise.resolve({ id: "example" }) });
  assert.equal(res.status, 401);
});

test("应用修改使用数据库规则集字段名，统一验证界面和助手的输入", () => {
  assert.deepEqual(appPatch({ id: "app", ruleset_id: "rules", enabled: false, domain: " Example.Invalid " }), {
    rule_set_id: "rules", enabled: false, domain: "example.invalid",
  });
  assert.deepEqual(appPatch({ ruleset_id: null }), { rule_set_id: null });
  assert.throws(() => appPatch({ id: "app" }));
  assert.throws(() => appPatch({ mode: "invalid" }));
  assert.throws(() => appPatch({ upstream_url: "invalid" }));
  assert.throws(() => appPatch({ enabled: "false" }));
  assert.ok(isUpstreamBase("http://demo.invalid:{PORT}", true));
  assert.ok(isUpstreamBase("https://demo.invalid:8443/service"));
  for (const url of ["https://", "file:///app", "http://demo.invalid:65536", "https://example.invalid?x=2", "https://demo.invalid/#fragment"]) {
    assert.equal(isUpstreamBase(url), false);
  }
});

test("AI 修改配置使用与设置页相同的类型和范围校验，不接受未授权的键", () => {
  assert.deepEqual(aiSetting({ key: " engine_mode ", value: "detection" }), { key: "engine_mode", value: "detection" });
  assert.equal(aiSetting({ key: "chat_retention_days", value: 0 }).value, 0);
  for (const value of [1.5, -1, 366, "15", null]) {
    assert.throws(() => aiSetting({ key: "chat_retention_days", value }));
  }
  assert.throws(() => aiSetting({ key: "ai_system_prompt", value: "" }));
});

const snapshot = {
  id: "app", enabled: true, ip_acl: { allow: ["192.0.2.1"] }, maintenance: { enabled: true },
  app_routes: [{ app_id: "app", path_prefix: "/news", enabled: true }],
};
function restoreStore(calls: string[]) {
  return {
    async insertApp(app: Record<string, unknown>) {
      assert.equal(app.enabled, false);
      assert.deepEqual(app.ip_acl, snapshot.ip_acl);
      assert.deepEqual(app.maintenance, snapshot.maintenance);
      assert.ok(!("app_routes" in app));
      calls.push("app");
    },
    async insertRoutes(routes: Record<string, unknown>[]) {
      assert.deepEqual(routes, snapshot.app_routes);
      calls.push("routes");
    },
    async enable() { calls.push("enable"); },
    async removeDisabled() { calls.push("cleanup"); },
  };
}

test("应用及访问控制先恢复，路由写完才恢复启用状态", async () => {
  for (const enabled of [true, false]) {
    const calls: string[] = [];
    await restoreApp({ ...snapshot, enabled }, restoreStore(calls));
    assert.deepEqual(calls, enabled ? ["app", "routes", "enable"] : ["app", "routes"]);
  }
});

test("路由写入失败清理临时应用，快照关联错误时不发起写入", async () => {
  const calls: string[] = [];
  await assert.rejects(restoreApp({ ...snapshot, app_routes: [{ app_id: "other" }] }, restoreStore(calls)));
  assert.deepEqual(calls, []);
  await assert.rejects(restoreApp(snapshot, {
    ...restoreStore(calls),
    async insertRoutes() { throw new Error("写入失败"); },
  }), /写入失败/);
  assert.deepEqual(calls, ["app", "cleanup"]);
});

test("并发回滚只允许一个执行者，执行失败后可重试", async () => {
  let state = "applied";
  const transition = async (from: string, to: string) => {
    if (state !== from) return false;
    state = to;
    return true;
  };
  await assert.rejects(rollbackOnce(transition, async () => { throw new Error("执行失败"); }));
  assert.equal(state, "applied");
  let count = 0;
  const apply = async () => ++count;
  const results = await Promise.allSettled([rollbackOnce(transition, apply), rollbackOnce(transition, apply)]);
  assert.equal(results.filter(item => item.status === "fulfilled").length, 1);
  assert.equal(state, "rolled_back");
  assert.equal(count, 1);
});

test("回滚已执行但状态保存失败时不释放重试权限", async () => {
  const transitions: string[] = [];
  await assert.rejects(rollbackOnce(async (_, to) => {
    transitions.push(to);
    return to !== "rolled_back";
  }, async () => 1), /勿重复操作/);
  assert.deepEqual(transitions, ["rolling_back", "rolled_back"]);
});

test("回滚只恢复已改字段，要求前后快照同源并带写入版本", () => {
  const before = { id: "a", name: "旧", domain: null, enabled: false, updated_at: "v1", sort_order: 1 };
  const after = { id: "a", domain: "example.invalid", updated_at: "v2", sort_order: 2 };
  assert.deepEqual(reversePatch("update_app", before, after), {
    id: "a", version: "v2", patch: { domain: null },
  });
  assert.deepEqual(reversePatch("update_rule", before, { ...after, enabled: true }).patch, { enabled: false });
  assert.throws(() => reversePatch("update_rule", before, after));
  assert.throws(() => reversePatch("update_app", before, { ...after, id: "b" }));
  assert.throws(() => reversePatch("update_app", before, { ...after, updated_at: undefined }));
  assert.throws(() => reversePatch("update_app", null, after));
});

test("版本变化或写入失败时不标记为回滚成功，记录可供重新核对", async () => {
  for (const error of [null, new Error("写入失败")]) {
    const states: string[] = [];
    await assert.rejects(rollbackOnce(async (_, to) => { states.push(to); return true; },
      async () => requireChangedRow({ data: null, error }, "回滚")));
    assert.deepEqual(states, ["rolling_back", "applied"]);
  }
  assert.deepEqual(requireChangedRow({ data: { id: 1 }, error: null }, "写入"), { id: 1 });
});

test("变更记录写入失败时仍刷新网关，提示操作已执行", async () => {
  const calls: string[] = [];
  const reload = async () => { calls.push("reload"); };
  await assert.rejects(finishChange(async () => { throw new Error("数据库繁忙"); }, reload), /操作已执行/);
  assert.equal(await finishChange(async () => "change", reload), "change");
  assert.equal(await finishChange(async () => "log"), "log");
  assert.deepEqual(calls, ["reload", "reload"]);
});

test("新建或启用默认 AI 规则集需确认，显式指定草稿时保留草稿状态", async () => {
  const { planRuleTarget, confirmRuleTarget } = await import("../src/lib/ai/rule-target");
  const calls: string[] = [];
  const store = {
    async create() { calls.push("create"); return "new"; },
    async activate(id: string) { calls.push(id); },
  };
  const draft = { id: "draft", name: "AI", status: "draft" };
  const create = planRuleTarget(null, false);
  const activate = planRuleTarget(draft, false);
  const explicit = planRuleTarget(draft, true);
  assert.throws(() => planRuleTarget(null, true));
  assert.throws(() => planRuleTarget({ ...draft, status: "archived" }, true));
  await assert.rejects(confirmRuleTarget(create, activate, store), /重新确认/);
  assert.equal(await confirmRuleTarget(explicit, explicit, store), "draft");
  assert.deepEqual(calls, []);
  assert.equal(await confirmRuleTarget(activate, activate, store), "draft");
  assert.equal(await confirmRuleTarget(create, create, store), "new");
  assert.deepEqual(calls, ["draft", "create"]);
});
