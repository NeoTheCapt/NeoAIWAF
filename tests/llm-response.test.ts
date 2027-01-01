import assert from "node:assert/strict";
import { test } from "node:test";
import { readModelStream, readModelText } from "../src/lib/llm/response";
import { serializeConfig, validateModelOptions } from "../src/app/api/llm-configs/config";

test("模型配置拒绝非法供应商、错误的额外参数和无效上限", () => {
  assert.equal(validateModelOptions({ provider: "anthropic", extra_params: {}, max_tokens: 256 }), null);
  assert.equal(validateModelOptions({ extra_params: null, max_tokens: null }), null);
  assert.ok(validateModelOptions({ provider: "unknown" }));
  assert.ok(validateModelOptions({ extra_params: [] }));
  for (const max_tokens of [0, -1, 0.5, "20"]) assert.ok(validateModelOptions({ max_tokens }));
  for (const extra_params of [{ max_tokens: 0 }, { max_completion_tokens: -1 }, { temperature: false }]) {
    assert.ok(validateModelOptions({ extra_params }));
  }
  for (const base_url of ["", "https://example.invalid:66000", "http://example.invalid/path?x=1"]) {
    assert.ok(validateModelOptions({ base_url }));
  }
  assert.ok(validateModelOptions({ is_default: "false" }));
  assert.ok(validateModelOptions({ enabled: 0 }));
  assert.equal(validateModelOptions({ base_url: "https://example.invalid/v1", temperature: 0 }), null);
});

test("模型列表仅输出必要字段，扩展参数和未知数据库字段不返回浏览器", () => {
  const response = serializeConfig({ id: "1", name: "配置", extra_params: { top_p: 1 }, extra_column: "未展示" });
  assert.deepEqual(response, { id: "1", name: "配置", api_key_masked: null, has_api_key: false });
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

test("兼容接口返回完整 JSON 时直接使用已有内容，不需要再次生成", async () => {
  const response = Response.json({ choices: [{ message: { content: "完整回复" } }] });
  const result = readModelStream(response, "openai");
  assert.equal((await result.next()).value, "完整回复");
  assert.equal((await result.next()).done, true);
  const error = readModelStream(Response.json({ error: { message: "模型不可用" } }), "anthropic");
  await assert.rejects(error.next(), /不可用/);
});

test("流式输出截断或耗尽额度时，已有部分文字也不能当成完整结果", async () => {
  for (const protocol of ["openai", "anthropic"] as const) {
    const start = protocol === "openai"
      ? { choices: [{ delta: { content: "开始" } }] }
      : { type: "content_block_delta", delta: { text: "开始" } };
    const end = protocol === "openai"
      ? { choices: [{ finish_reason: "stop" }] }
      : { type: "message_stop" };
    const limit = protocol === "openai"
      ? { choices: [{ finish_reason: "length" }] }
      : { type: "message_delta", delta: { stop_reason: "max_tokens" } };
    const run = async (last?: object) => {
      const stream = readModelStream(new Response(`data: ${JSON.stringify(start)}\n\n` +
        (last ? `data: ${JSON.stringify(last)}` : "")), protocol);
      assert.equal((await stream.next()).value, "开始");
      return stream.next();
    };
    assert.equal((await run(end)).done, true);
    await assert.rejects(run(), /中断/);
    await assert.rejects(run(limit), /上限/);
  }
});

test("兼容流的单行 JSON 和结束标志无需再等空行或服务端断开", async () => {
  for (const protocol of ["openai", "anthropic"] as const) {
    const start = protocol === "openai"
      ? '{"choices":[{"delta":{"content":"完整"}}]}'
      : '{"type":"content_block_delta","delta":{"text":"完整"}}';
    const end = protocol === "openai" ? "[DONE]" : '{"type":"message_stop"}';
    const lines = [start, end];
    let cancelled = false;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        const line = lines.shift();
        if (!line) throw new Error("结束标志后不应继续等待下一行");
        controller.enqueue(new TextEncoder().encode("data: " + line + "\n"));
      },
      cancel() { cancelled = true; },
    }, { highWaterMark: 0 });
    const result = readModelStream(new Response(stream), protocol);
    assert.equal((await result.next()).value, "完整");
    assert.equal(lines.length, 1);
    assert.equal((await result.next()).done, true);
    assert.equal(cancelled, true);
  }
});
