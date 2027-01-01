import assert from "node:assert/strict";
import { test } from "node:test";
import { readChat } from "../src/mcp/streams";
import { fixture, marker, ok, profile, textOf } from "./mcp-fixture";

const sse = (items: unknown[]) => new Response(items.map(item => "data: " + JSON.stringify(item) + "\r\n\r\n").join(""), {
  headers: { "content-type": "text/event-stream; charset=utf-8" },
});
const pending = {
  type: "confirmation_required", confirmation_id: "change-request", tool: "update_app",
  summary: "切换站点模式", args: { id: "test-site", mode: "detection" },
};
const sent = { type: "session", session_id: "conversation" };
const changed = { type: "change_applied", change_id: "change-1", summary: "已切换", can_rollback: true };
const done = { type: "done" };

test("对话流保留上下文，AI 请求必须单独核对原操作、用户与会话，确认不可重放", async t => {
  const setup = await fixture(t, {
    write: true, approval: () => true,
    response: url => url.pathname.endsWith("/confirm")
      ? sse([changed, { type: "delta", content: "完成" }, done])
      : sse([sent, { type: "tool", name: "get_app", status: "done" }, pending, done]),
  });
  const result = await setup.call("chat_send", { message: "查看站点配置" });
  const data = JSON.parse(textOf(result)).data;
  assert.equal(data.session_id, "conversation");
  assert.equal(data.confirmation.confirmation_id, pending.confirmation_id);
  assert.equal(data.activities[0].name, "get_app");
  assert.equal(setup.requests.length, 1);
  const args = { session_id: "conversation", confirmation_id: pending.confirmation_id, approved: true };
  assert.equal((await setup.call("chat_confirm", { ...args, session_id: "another" })).isError, true);
  assert.equal(setup.requests.length, 1);
  const confirmed = await setup.call("chat_confirm", args);
  assert.ok(!confirmed.isError, textOf(confirmed));
  assert.match(setup.reviews[1], /test-site/);
  assert.match(setup.reviews[1], /detection/);
  assert.deepEqual(setup.requests[1].body, args);
  const decision = JSON.parse(textOf(confirmed)).data;
  assert.equal(decision.session_id, "conversation");
  assert.equal(decision.change.change_id, "change-1");
  assert.equal(decision.text, "完成");
  assert.equal((await setup.call("chat_confirm", args)).isError, true);
  assert.equal(setup.requests.length, 2);
});

test("敏感、超限和未知的 AI 操作不进入确认表单，保留显式拒绝能力", async t => {
  for (const proposal of [
    { ...pending, args: { id: "site", password: marker } },
    { ...pending, args: { comment: marker } },
    { ...pending, args: { text: "x".repeat(256 * 1024) } },
    { ...pending, tool: "unknown" },
  ]) {
    const setup = await fixture(t, {
      write: true, approval: () => true,
      response: url => url.pathname.endsWith("/confirm") ? sse([done]) : sse([sent, proposal, done]),
    });
    const args = { session_id: "conversation", confirmation_id: pending.confirmation_id };
    const response = await setup.call("chat_send", { message: "检查配置" });
    assert.equal(JSON.parse(textOf(response)).data.confirmation.tool, "unavailable");
    assert.ok(!textOf(response).includes(marker));
    assert.equal((await setup.call("chat_confirm", { ...args, approved: true })).isError, true);
    assert.equal(setup.reviews.length, 1);
    assert.ok(!(await setup.call("chat_confirm", { ...args, approved: false })).isError);
    assert.deepEqual(setup.requests[1].body, { ...args, approved: false });
    assert.ok(!setup.reviews.join("").includes(marker));
  }
});

test("分析师只能列出、读取和续聊本连接创建的会话，切换到另一个进程后不会串号", async t => {
  const options = {
    write: true, account: () => ok(profile("analyst")), approval: () => true,
    response: (url: URL) => url.pathname.endsWith("/chat") ? sse([sent, done])
      : ok({ items: [{ id: "private" }, { id: "conversation" }] }),
  };
  const a = await fixture(t, options);
  const b = await fixture(t, options);
  assert.equal((await a.call("chat_sessions_get", { id: "private" })).isError, true);
  assert.equal((await a.call("chat_send", { session_id: "private", message: "继续" })).isError, true);
  assert.equal(a.requests.length + a.reviews.length, 0);
  assert.ok(!(await a.call("chat_send", { message: "开始" })).isError);
  assert.ok(!(await a.call("chat_send", { session_id: "conversation", message: "继续" })).isError);
  assert.deepEqual(JSON.parse(textOf(await a.call("chat_sessions_list"))).data.items, [{ id: "conversation" }]);
  assert.deepEqual(JSON.parse(textOf(await b.call("chat_sessions_list"))).data.items, []);
  assert.equal((await b.call("chat_sessions_get", { id: "conversation" })).isError, true);
});

test("白名单不能借 chat_confirm 间接修改配置，仍允许明确拒绝", async t => {
  const setup = await fixture(t, {
    write: true, approval: () => true, scope: "chat_send,chat_confirm",
    response: url => url.pathname.endsWith("/confirm") ? sse([done]) : sse([sent, pending, done]),
  });
  const args = { session_id: "conversation", confirmation_id: pending.confirmation_id };
  assert.ok(!(await setup.call("chat_send", { template: "situation" })).isError);
  assert.equal((await setup.call("chat_confirm", { ...args, approved: true })).isError, true);
  assert.ok(!(await setup.call("chat_confirm", { ...args, approved: false })).isError);
  assert.deepEqual(setup.requests[1].body, { ...args, approved: false });
  assert.equal(setup.requests.length, 2);
});

test("审计、研判和快捷模板沿用页面提示词，续聊不丢 session_id，流式报告只在归档后完成", async t => {
  const setup = await fixture(t, {
    write: true, approval: () => true,
    response: url => url.pathname.endsWith("/ai/audit")
      ? sse([{ text: "第一段" }, { text: "第二段" }, { report_id: "report" }])
      : sse([sent, { type: "delta", content: "回复" }, done]),
  });
  await setup.call("audit_chat", { range: "7d" });
  await setup.call("logs_handoff", { log_id: "entry", verdict: "false_positive", session_id: "conversation" });
  await setup.call("chat_send", { session_id: "conversation", template: "fp" });
  assert.match(JSON.stringify(setup.requests[0].body), /range_hours=168/);
  assert.match(JSON.stringify(setup.requests[1].body), /误报.*ID=entry/);
  assert.match(JSON.stringify(setup.requests[2].body), /疑似误报/);
  for (const request of setup.requests.slice(1)) assert.match(JSON.stringify(request.body), /conversation/);
  const report = await setup.call("audit_generate", { range: "24h" });
  assert.deepEqual(JSON.parse(textOf(report)).data, { report: "第一段第二段", report_id: "report" });
});

test("AI 总结中断保留变更编号，SSE 不返回未完成的报告或原始错误", async t => {
  const setup = await fixture(t, {
    write: true, approval: () => true, response: () => sse([{ text: "部分内容" }, { message: marker }]),
  });
  const result = await setup.call("audit_generate", { range: "7d" });
  assert.equal(result.isError, true);
  assert.ok(!textOf(result).includes(marker));
  await assert.rejects(readChat(sse([sent, changed, { type: "error", message: marker }]),
    new AbortController().signal, () => undefined), /conversation.*change-1.*请勿重复提交/);
});

test("按 ID 读取日志不能把旧版控制台列表的第一行当作目标记录", async t => {
  const setup = await fixture(t, { response: () => ok({ items: [{ id: "another" }] }) });
  assert.equal((await setup.call("logs_get", { id: "wanted" })).isError, true);
  assert.equal(setup.requests[0].url.search, "?id=wanted");
});

test("旧控制台忽略 request_id 时，日志列表与 CSV 导出拒绝返回范围外的数据", async t => {
  const setup = await fixture(t, {
    response: url => url.pathname.endsWith("/export")
      ? new Response('备注,请求ID\r\n"首行，已匹配",event\r\n"换行\n其他记录",other', { headers: { "content-type": "text/csv" } })
      : ok({ items: [{ request_id: "event" }, { request_id: "other", uri: "其他记录" }] }),
  });
  for (const name of ["logs_list", "logs_export"]) {
    const result = await setup.call(name, { request_id: "event" });
    assert.equal(result.isError, true, name);
    assert.match(textOf(result), /request_id/);
    assert.ok(!textOf(result).includes("其他记录"));
  }
});

test("按请求 ID 导出兼容 BOM、转义逗号、换行、空结果和防公式前缀", async t => {
  const setup = await fixture(t, {
    response: url => {
      const id = url.searchParams.get("request_id");
      const header = "\ufeff时间,请求ID,备注\r\n";
      const row = id === "none" ? "" : 'now,"' + (id === "-entry" ? "'-entry" : id) + '","含,逗号\n下一行"';
      return new Response(header + row, { headers: { "content-type": "text/csv" } });
    },
  });
  for (const request_id of ["item", "-entry", "none"]) {
    const result = await setup.call("logs_export", { request_id });
    assert.ok(!result.isError, textOf(result));
    assert.equal(textOf(result).includes("下一行"), request_id !== "none");
  }
});

test("MCP 拒绝返回与所选会话不对应的历史记录和消息", async t => {
  const row = { role: "assistant", content: "其他历史内容" };
  for (const detail of [
    { id: "another", messages: [row] },
    { id: "current", messages: [{ ...row, session_id: "another" }] },
    { id: "current", messages: [{ ...row, content: [row.content] }] },
  ]) {
    const setup = await fixture(t, { response: () => ok(detail) });
    const result = await setup.call("chat_sessions_get", { id: "current" });
    assert.ok(result.isError);
    assert.ok(!textOf(result).includes(row.content));
  }
});
