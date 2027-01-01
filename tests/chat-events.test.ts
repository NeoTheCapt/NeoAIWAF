import assert from "node:assert/strict";
import { test } from "node:test";
import { chatResponse, consumeChat, type ChatEvent } from "../src/lib/ai/chat-events";
import { retentionDays } from "../src/lib/ai/chat-store";

async function* reply(): AsyncGenerator<ChatEvent> {
  yield { type: "delta", content: "第一段" };
  yield { type: "delta", content: "第二段" };
  yield { type: "done" };
}

const signal = new AbortController().signal;

test("会话在保存完整回复后才结束", async () => {
  const seen: string[] = [];
  const response = chatResponse(reply(), {
    sessionId: "session",
    async save(text) {
      await new Promise(resolve => setTimeout(resolve, 5));
      seen.push(text);
    },
  });
  await consumeChat(response, event => seen.push(event.type), "中断", signal);
  assert.deepEqual(seen, ["session", "delta", "delta", "第一段第二段"]);
});

test("持久化失败时上报错误，不能先宣告完成", async () => {
  const response = chatResponse(reply(), { async save() { throw new Error("写入失败"); } });
  await assert.rejects(consumeChat(response, () => {}, "中断", signal), /写入失败/);
});

test("支持 CRLF 和无换行末行，识别截断、损坏的事件流", async () => {
  const seen: ChatEvent[] = [];
  const delta = 'data: {"type":"delta","content":"文本"}';
  await consumeChat(new Response(delta + '\r\n\r\ndata: {"type":"done"}'), e => seen.push(e), "中断", signal);
  assert.deepEqual(seen, [{ type: "delta", content: "文本" }]);
  for (const body of ["", delta, "data: {"]) {
    await assert.rejects(consumeChat(new Response(body), () => {}, "中断", signal), /中断/);
  }
});

test("明确取消请求后忽略已缓冲的旧回复", async () => {
  const controller = new AbortController();
  const seen: ChatEvent[] = [];
  await consumeChat(chatResponse(reply()), event => {
    seen.push(event);
    controller.abort();
  }, "中断", controller.signal);
  assert.deepEqual(seen, [{ type: "delta", content: "第一段" }]);
});

test("保留策略仅在配置确实缺失时使用七天默认值", () => {
  assert.equal(retentionDays(null, false), 7);
  assert.equal(retentionDays(null, true), 0);
  assert.equal(retentionDays({ value: "30" }, false), 30);
  for (const value of [null, false, {}, "invalid", 0, -1, 0.5, 1e12]) {
    assert.equal(retentionDays({ value }, false), 0);
  }
});

test("聊天流拒绝无效事件字段和不完整的确认操作，已应用的变更仍可追踪", async () => {
  const valid = { type: "confirmation_required", confirmation_id: "item", tool: "update_app", summary: "更新", args: {} };
  const data = (events: unknown[]) => new Response(events.map(item => "data: " + JSON.stringify(item) + "\n\n").join(""));
  for (const malformed of [
    { type: "session", session_id: " " },
    { type: "delta", content: {} },
    { type: "tool", name: {}, status: "running" },
    { type: "tool", name: "stats", status: "broken" },
    { ...valid, summary: {} },
    { type: "change_applied", change_id: "row", summary: {} },
  ]) {
    const seen: ChatEvent[] = [];
    await assert.rejects(consumeChat(data([malformed, { type: "done" }]), e => seen.push(e), "中断", signal), /中断/);
    assert.deepEqual(seen, []);
  }
  for (const events of [[valid], [valid, valid, { type: "done" }], [valid, { type: "error", message: "失败" }]]) {
    const seen: ChatEvent[] = [];
    await assert.rejects(consumeChat(data(events), e => seen.push(e), "中断", signal));
    assert.deepEqual(seen, []);
  }
  const applied = { type: "change_applied", change_id: "row", summary: "已保存" };
  const seen: ChatEvent[] = [];
  await assert.rejects(consumeChat(data([applied]), e => seen.push(e), "中断", signal), /中断/);
  assert.deepEqual(seen, [applied]);
});

test("跨分块 CR 和 CRLF、多行 data 与中文字符均能恢复完整事件", async () => {
  const raw = ': keepalive\rdata: {"type":"delta",\r\ndata: "content":"商品"}\r\rdata: {"type":"done"}\r\r';
  const response = new Response(new ReadableStream<Uint8Array>({
    start(controller) {
      for (const byte of new TextEncoder().encode(raw)) controller.enqueue(Uint8Array.of(byte));
      controller.close();
    },
  }));
  const seen: ChatEvent[] = [];
  await consumeChat(response, e => seen.push(e), "中断", signal);
  assert.deepEqual(seen, [{ type: "delta", content: "商品" }]);
});

test("取消正在等待读取的会话会立即释放流，即使服务端没有继续发消息", async () => {
  const controller = new AbortController();
  let cancelled = false;
  const response = new Response(new ReadableStream({ cancel() { cancelled = true; } }));
  const reading = consumeChat(response, () => assert.fail("不应收到消息"), "中断", controller.signal);
  controller.abort();
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(cancelled);
  await reading;
  assert.equal(response.body?.locked, false);
});

test("多行 JSON 的嵌套对象在行末结束时仍能合并下行，普通 data 行也支持多行和末尾无换行", async () => {
  const { dataLines } = await import("../src/lib/sse");
  const raw = 'data: {"type":"delta","metadata":{"source":"ui"}\ndata: ,"content":"完成"}\n\ndata: {"type":"done"}\n';
  const seen: ChatEvent[] = [];
  await consumeChat(new Response(raw), event => seen.push(event), "中断", signal);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].type === "delta" && seen[0].content, "完成");
  const lines: string[] = [];
  for await (const line of dataLines(new Response("data: 一\ndata: 二\n\n: 注释\ndata: 三"))) lines.push(line);
  assert.deepEqual(lines, ["一\n二", "三"]);
});
