import assert from "node:assert/strict";
import { createServer, type ServerResponse } from "node:http";
import { once } from "node:events";
import { copyFile, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { marker, profile, textOf } from "./mcp-fixture";

function answer(response: ServerResponse, path: string) {
  const send = (data: unknown) => response.end(JSON.stringify({ success: true, data }));
  const events = (...items: unknown[]) => {
    response.setHeader("content-type", "text/event-stream");
    response.end(items.map(item => "data: " + JSON.stringify(item) + "\n\n").join(""));
  };
  switch (path) {
    case "GET /stats":
      return send({ engine_mode: "detection" });
    case "GET /apps/site":
      return send({ id: "site", enabled: true, mode: "protection", upstream_url: "https://example.invalid", ws_enabled: true });
    case "GET /apps/site/routes":
      return send({ items: [] });
    case "GET /settings":
      return send({ settings: { engine_mode: "on" } });
    case "GET /logs?id=row":
    case "GET /logs?request_id=event":
      return send({ items: [{ id: "row", request_id: "event" }] });
    case "GET /logs/export":
      response.setHeader("content-type", "text/csv");
      return response.end("id,action\nrow,passed");
    case "GET /chat/sessions/thread":
      return send({ id: "thread", messages: [] });
    case "POST /chat":
      return events({ type: "session", session_id: "thread" }, {
        type: "confirmation_required", tool: "update_app", confirmation_id: "proposal",
        summary: "更新站点", args: { id: "site", enabled: true },
      }, { type: "done" });
    case "POST /chat/confirm":
      return events({ type: "delta", content: "已完成" }, { type: "done" });
    case "POST /ai/audit":
      return events({ text: "报告" }, { report_id: "report" });
    default:
      return send({ id: "row" });
  }
}

async function launch(t: TestContext, role: "admin" | "analyst") {
  const requests: string[] = [];
  let checks = 0;
  const mock = createServer((req, res) => {
    req.resume();
    res.setHeader("content-type", "application/json");
    if (!req.url?.startsWith("/console/api/") || req.headers["x-session"] !== marker) {
      res.statusCode = 401;
      return res.end(JSON.stringify({ success: false }));
    }
    const path = req.method + " " + req.url.slice("/console/api".length);
    if (path === "GET /auth/session") {
      checks++;
      return res.end(JSON.stringify({ success: true, data: profile(role) }));
    }
    requests.push(path);
    answer(res, path);
  });
  t.after(() => {
    mock.closeAllConnections();
    mock.close();
  });
  mock.listen(0, "127.0.0.1");
  await once(mock, "listening");
  const address = mock.address();
  assert.ok(address && typeof address !== "string");
  const admin = role === "admin";
  const client = new Client({ name: "stdio-test", version: "1.0.0" }, {
    versionNegotiation: { mode: "auto" },
    capabilities: admin ? { elicitation: { form: {} } } : {},
  });
  const reviews: string[] = [];
  if (admin) client.setRequestHandler("elicitation/create", request => {
    reviews.push(request.params.message);
    return { action: "accept", content: { approve: true } };
  });
  const dir = await mkdtemp(join(tmpdir(), "neoaiwaf-mcp-standalone-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  let args = ["--import", "tsx", "src/mcp/stdio.ts"];
  if (process.env.NEOAIWAF_TEST_MCP_BUILD === "true") {
    const entry = join(dir, "stdio.cjs");
    await copyFile("dist/mcp/stdio.cjs", entry);
    args = [entry];
  }
  const env: Record<string, string> = {
    NEOAIWAF_URL: "http://127.0.0.1:" + address.port + "/console",
    NEOAIWAF_SESSION: marker,
  };
  if (admin) {
    const file = join(dir, "sample.mmdb");
    await writeFile(file, "sample\xab\xcd\xefMaxMind.com", "latin1");
    env.NEOAIWAF_MCP_WRITE = "true";
    env.NEOAIWAF_MCP_USER_PASSWORD_TEAM = marker;
    env.NEOAIWAF_MCP_LLM_URL_TEAM = "https://model.invalid/v1";
    env.NEOAIWAF_MCP_GEOIP_FILE_TEAM = file;
  } else {
    env.NEOAIWAF_MCP_TOOLS = "stats,users_list";
  }
  const transport = new StdioClientTransport({ command: process.execPath, args, env, stderr: "pipe" });
  const errors: Error[] = [];
  client.onerror = error => { errors.push(error); };
  let stderr = "";
  transport.stderr?.on("data", chunk => { stderr += String(chunk); });
  t.after(async () => {
    await client.close();
    assert.deepEqual(errors, []);
    assert.ok(!stderr.includes(marker) && !reviews.join("").includes(marker));
    assert.match(stderr, /"tool":"stats".*"status":"ok"/);
  });
  await client.connect(transport, { timeout: 10000 });
  return { client, requests, reviews, checks: () => checks };
}

test("真实 stdio 子进程通过挂载前缀连接本地模拟控制台，stdout 仅承载协议，stderr 仅含审计摘要", async t => {
  const { client, requests, checks } = await launch(t, "analyst");
  assert.deepEqual((await client.listTools()).tools.map(item => item.name), ["stats"]);
  const result = await client.callTool({ name: "stats" });
  assert.equal(JSON.parse(textOf(result)).data.engine_mode, "detection");
  assert.equal(checks(), 2);
  assert.deepEqual(requests, ["GET /stats"]);
});

test("管理员通过 stdio 逐项调用全部工具，核对 HTTP 方法、挂载路径、确认次数和二次身份验证", async t => {
  const { client, requests, reviews, checks } = await launch(t, "admin");
  const { tools } = await client.listTools();
  const sec_rule = 'SecRule ARGS:color "@streq blue" "id:1000021,phase:2,log"';
  const cases: [name: string, expected: string | string[], args?: Record<string, unknown>][] = [
    ["auth_status", []],
    ["stats", "GET /stats"],
    ["system_info", "GET /system/info"],
    ["apps_list", "GET /apps"],
    ["apps_get", "GET /apps/site", { id: "site" }],
    ["apps_create", "POST /apps", { name: "Site", slug: "site", upstream_url: "https://example.invalid" }],
    ["apps_update", "PATCH /apps/site", { id: "site", enabled: true }],
    ["routes_preview", ["GET /apps/site", "GET /apps/site/routes", "GET /settings"], { id: "site", path: "/catalog" }],
    ["routes_list", "GET /apps/site/routes", { id: "site" }],
    ["routes_replace", "PUT /apps/site/routes", { id: "site", items: [] }],
    ["apps_delete", "DELETE /apps/site", { id: "site" }],
    ["rulesets_list", "GET /rulesets"],
    ["rulesets_get", "GET /rulesets/set", { id: "set" }],
    ["rulesets_create", "POST /rulesets", { name: "测试集" }],
    ["rulesets_update", "PATCH /rulesets/set", { id: "set", status: "active" }],
    ["rulesets_clone", "POST /rulesets/set/clone", { id: "set" }],
    ["crs_latest", "GET /rulesets/set/sync-upstream", { id: "set" }],
    ["crs_sync", "POST /rulesets/set/sync-upstream", { id: "set" }],
    ["rulesets_delete", "DELETE /rulesets/set", { id: "set" }],
    ["rules_list", "GET /rules?enabled=false", { enabled: false }],
    ["rules_get", "GET /rules/row", { id: "row" }],
    ["rules_create", "POST /rules", { rule_set_id: "set", sec_rule }],
    ["rules_update", "PATCH /rules/row", { id: "row", enabled: true }],
    ["rules_delete", "DELETE /rules/row", { id: "row" }],
    ["rules_test", "POST /rules/test", { sec_rule }],
    ["rules_generate", "POST /ai/generate-rule", { description: "标记蓝色商品" }],
    ["logs_list", "GET /logs?request_id=event", { request_id: "event" }],
    ["logs_get", "GET /logs?id=row", { id: "row" }],
    ["logs_export", "GET /logs/export"],
    ["logs_verdict", "POST /logs/row/verdict", { id: "row", verdict: null, expected_verdict_at: null }],
    ["logs_handoff", "POST /chat", { log_id: "row" }],
    ["chat_sessions_list", "GET /chat/sessions"],
    ["chat_sessions_get", "GET /chat/sessions/thread", { id: "thread" }],
    ["chat_sessions_create", "POST /chat/sessions"],
    ["chat_send", "POST /chat", { session_id: "thread", template: "situation" }],
    ["chat_confirm", "POST /chat/confirm", { session_id: "thread", confirmation_id: "proposal", approved: true }],
    ["chat_sessions_delete", "DELETE /chat/sessions/thread", { id: "thread" }],
    ["changes_list", "GET /changes?limit=10", { limit: 10 }],
    ["changes_rollback", "POST /changes/item/rollback", { id: "item" }],
    ["audit_list", "GET /audit"],
    ["audit_get", "GET /audit?id=report", { id: "report" }],
    ["audit_chat", "POST /chat", { range: "7d" }],
    ["audit_generate", "POST /ai/audit", { range: "30d" }],
    ["audit_delete", "DELETE /audit?id=report", { id: "report" }],
    ["settings_get", "GET /settings?scope=features", { scope: "features" }],
    ["settings_update", "PUT /settings", { changes: { engine_mode: "detection" } }],
    ["geoip_status", "GET /settings/geoip"],
    ["geoip_reload", "POST /settings/geoip"],
    ["geoip_download", "POST /settings/geoip"],
    ["geoip_upload", "POST /settings/geoip", { file_ref: "TEAM" }],
    ["llm_list", "GET /llm-configs"],
    ["llm_create", "POST /llm-configs", { name: "测试模型", provider: "anthropic", endpoint_ref: "TEAM", model: "test" }],
    ["llm_update", "PATCH /llm-configs/item", { id: "item", enabled: true }],
    ["llm_default", "POST /llm-configs/item?action=default", { id: "item" }],
    ["llm_test", "POST /llm-configs/item?action=test", { id: "item" }],
    ["llm_delete", "DELETE /llm-configs/item", { id: "item" }],
    ["users_list", "GET /admin/users?page=1"],
    ["users_create", "POST /admin/users", { email: "test@example.invalid", role: "analyst", password_ref: "TEAM" }],
    ["users_update", "PATCH /admin/users/other", { id: "other", role: "analyst" }],
    ["security_logs", "GET /admin/security-logs"],
    ["system_logs", "GET /admin/system-logs"],
    ["auth_logout", "DELETE /auth/session"],
  ];
  assert.deepEqual(cases.map(([name]) => name).sort(), tools.map(item => item.name).sort());
  for (const [name, expected, args = {}] of cases) {
    const start = checks();
    const approvals = reviews.length;
    const read = tools.find(tool => tool.name === name)!.annotations?.readOnlyHint;
    const result = await client.callTool({ name, arguments: args }, { timeout: 5000 });
    assert.ok(!result.isError, name + " 调用失败");
    assert.ok(!textOf(result).includes(marker));
    assert.equal(checks() - start, read ? 1 : 2, name);
    assert.equal(reviews.length - approvals, read ? 0 : 1, name);
    if (!read) assert.ok(reviews.at(-1)?.includes(name));
    assert.deepEqual(requests.splice(0).sort(), typeof expected === "string" ? [expected] : expected.sort(), name);
  }
  assert.equal(reviews.length, 35);
});
