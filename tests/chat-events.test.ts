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

test("切换会话后忽略已缓冲的旧回复", async () => {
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
