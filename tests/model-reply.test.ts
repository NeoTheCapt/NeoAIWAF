import assert from "node:assert/strict";
import { test } from "node:test";
import { streamReply } from "../src/lib/ai/model-reply";
import { readModelStream } from "../src/lib/llm/response";

async function* pieces(...values: string[]) {
  yield* values;
}

const call = '```tool_call\n{"tool":"list_apps","args":{"limit":3}}\n```';

test("普通文本立即输出首段，后续引用的工具示例仅作为正文", async () => {
  let advanced = false;
  async function* model() {
    yield "第一段";
    advanced = true;
    yield call;
  }
  const reply = streamReply(model());
  assert.deepEqual(await reply.next(), { done: false, value: { type: "delta", content: "第一段" } });
  assert.equal(advanced, false);
  assert.deepEqual(await reply.next(), { done: false, value: { type: "delta", content: call } });
  assert.deepEqual(await reply.next(), { done: true, value: null });
});

test("工具标记在任意字符处切分均能识别，JSON 和参数不会作为正文流出", async () => {
  const text = " \n" + call + "\n ";
  for (let i = 0; i <= text.length; i++) {
    const reply = streamReply(pieces(text.slice(0, i), text.slice(i)));
    assert.deepEqual(await reply.next(), { done: true, value: { text, tool: "list_apps", args: { limit: 3 } } });
  }
  const code = streamReply(pieces("\n``", "`ts\n", "const n = 3\n```"));
  assert.deepEqual((await code.next()).value, { type: "delta", content: "\n```ts\n" });
});

test("不完整、含多段或参数非法的工具调用均不能执行", async () => {
  for (const invalid of [call.slice(0, -1), call + call, call + "说明", call.replace('{"limit":3}', '[]'),
    call.replace('"list_apps"', 'false'), " "]) {
    await assert.rejects(streamReply(pieces(invalid)).next(), /模型/);
  }
  const payload = JSON.stringify({ choices: [{ delta: { content: call } }] });
  const incomplete = readModelStream(new Response("data: " + payload), "openai");
  await assert.rejects(streamReply(incomplete).next(), /中断/);
});
