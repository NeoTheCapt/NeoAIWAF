import assert from "node:assert/strict";
import { test } from "node:test";
import { NextRequest } from "next/server";
import { PUT } from "../src/app/api/settings/route";
import { parseSettingsUpdate, readForm } from "../src/lib/waf/settings-form";

test("读取配置保留已保存的 AI 参数、模板和零值", () => {
  const values = {
    ai_max_tool_rounds: 12, ai_temperature: 0, ai_system_prompt: "简洁回复",
    ai_audit_enabled: false, chat_retention_days: 0, block_page_html: "<p>维护</p>",
  };
  const form = readForm({ ...values, ai_max_tokens: "8192", engine_mode: "On", unrelated: true });
  assert.deepEqual(form, { ...readForm({}), ...values, ai_max_tokens: 8192 });
});

test("界面和引擎读取到不合法的历史数值时使用一致的默认值", () => {
  const form = readForm({ paranoia_level: "5", anomaly_threshold: 0.5, ai_max_tokens: "not a number",
    ai_temperature: "", chat_retention_days: false, ai_max_tool_rounds: Infinity });
  assert.deepEqual(form, readForm({}));
});

test("单项写入兼容旧格式，混合批次按管理员操作处理", () => {
  const single = parseSettingsUpdate({ key: "engine_mode", value: "On" });
  assert.deepEqual(single.rows, [{ key: "engine_mode", value: "on" }]);
  assert.equal(single.adminOnly, false);
  const changes = { ai_temperature: 0, chat_retention_days: 0, ai_audit_enabled: false };
  const batch = parseSettingsUpdate({ changes });
  assert.equal(batch.adminOnly, true);
  assert.deepEqual(Object.fromEntries(batch.rows.map(r => [r.key, r.value])), changes);
  for (const key of ["ai_system_prompt", "maintenance_page_html", "block_page_html"]) {
    assert.equal(parseSettingsUpdate({ key, value: "" }).adminOnly, true);
  }
});

test("整批配置包含未知项、越界值或错误类型时拒绝保存", () => {
  for (const changes of [
    {}, [], null, { unknown: 1 }, { ai_temperature: 2.1 }, { ai_max_tokens: 255 },
    { ai_temperature: 0, ai_max_tool_rounds: 1.5 }, { engine_mode: "other" },
    { ai_context_messages: 201 }, { chat_retention_days: -1 }, { ai_audit_enabled: "false" },
    { block_page_html: {} }, { log_retention_days: 0 }, { anomaly_threshold: 101 },
  ]) assert.throws(() => parseSettingsUpdate({ changes }));
});

test("设置接口在写库前拒绝无效批次和未登录的管理配置写入", async () => {
  const save = (body: unknown) => PUT(new NextRequest("http://localhost/api/settings", {
    method: "PUT", body: JSON.stringify(body),
  }));
  assert.equal((await save({ changes: { ai_temperature: 3 } })).status, 400);
  assert.equal((await save({ changes: { ai_temperature: 0, paranoia_level: 2 } })).status, 401);
  assert.equal((await save({ key: "block_page_html", value: "" })).status, 401);
});
