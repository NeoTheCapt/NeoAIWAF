import assert from "node:assert/strict";
import { test } from "node:test";
import { readModelStream, readModelText } from "../src/lib/llm/response";
import { validateModelOptions } from "../src/app/api/llm-configs/config";

test("模型配置拒绝非法供应商、错误的额外参数和无效上限", () => {
  assert.equal(validateModelOptions({ provider: "anthropic", extra_params: {}, max_tokens: 256 }), null);
  assert.equal(validateModelOptions({ extra_params: null, max_tokens: null }), null);
  assert.ok(validateModelOptions({ provider: "unknown" }));
  assert.ok(validateModelOptions({ extra_params: [] }));
  for (const max_tokens of [0, -1, 0.5, "20"]) assert.ok(validateModelOptions({ max_tokens }));
});

test("普通调用识别错误、空文本及输出耗尽", () => {
  assert.throws(() => readModelText({ error: { message: "失败" } }, "openai"), /失败/);
  assert.throws(() => readModelText({ choices: [{ finish_reason: "length" }] }, "openai"), /上限/);
  assert.throws(() => readModelText({ content: [] }, "anthropic"), /有效文本/);
  assert.equal(readModelText({ content: [{ type: "text", text: "你好" }] }, "anthropic"), "你好");
});

test("逐字节读取中文并在 DONE 时关闭上游连接", async () => {
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const data = 'data: {"choices":[{"delta":{"content":"你好"}}]}\r\n\r\ndata: [DONE]\n\n';
      for (const byte of new TextEncoder().encode(data)) controller.enqueue(Uint8Array.of(byte));
    },
    cancel() { cancelled = true; },
  });
  const result = [];
  for await (const text of readModelStream(new Response(stream), "openai")) result.push(text);
  assert.deepEqual(result, ["你好"]);
  assert.equal(cancelled, true);
  assert.equal(stream.locked, false);
});

test("两种协议均上报流中途错误和空流，末行无需换行", async () => {
  for (const protocol of ["openai", "anthropic"] as const) {
    const start = protocol === "openai"
      ? '{"choices":[{"delta":{"content":"开始"}}]}'
      : '{"type":"content_block_delta","delta":{"text":"开始"}}';
    const response = new Response(`data: ${start}\n\nevent: error\ndata: {"type":"error","error":{"message":"中断"}}`);
    const stream = readModelStream(response, protocol);
    assert.equal((await stream.next()).value, "开始");
    await assert.rejects(stream.next(), /中断/);
    await assert.rejects(readModelStream(new Response("data: [DONE]"), protocol).next(), /有效文本/);
  }
});
