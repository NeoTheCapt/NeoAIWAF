import assert from "node:assert/strict";
import { test } from "node:test";
import { testConnection, type LLMConfigRow } from "../src/lib/llm/provider";

const config: LLMConfigRow = {
  id: "test", name: "test", provider: "openai-compatible", model: "deployment",
  base_url: "https://example.invalid", api_key: null, temperature: null,
  max_tokens: null, reasoning_effort: null, extra_params: null, is_default: false, enabled: true,
};

const unsupported = "Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.";

test("模型别名收到指定的 400 后仅替换上限字段并重试一次", async (t) => {
  const bodies: Record<string, unknown>[] = [];
  t.mock.method(globalThis, "fetch", async (_url: unknown, init: RequestInit) => {
    bodies.push(JSON.parse(String(init.body)));
    return bodies.length === 1
      ? Response.json({ error: { message: unsupported } }, { status: 400 })
      : Response.json({ choices: [{ message: { content: "pong" } }] });
  });
  const result = await testConnection(config);
  assert.equal(result.reply, "pong");
  assert.equal(bodies.length, 2);
  const { max_tokens, ...rest } = bodies[0];
  assert.equal(max_tokens, 16);
  assert.deepEqual(bodies[1], { ...rest, max_completion_tokens: 16 });
});

test("带前缀的 GPT-5 将旧字段转换为新字段，显式新字段优先", async (t) => {
  const bodies: Record<string, unknown>[] = [];
  t.mock.method(globalThis, "fetch", async (_url: unknown, init: RequestInit) => {
    bodies.push(JSON.parse(String(init.body)));
    return Response.json({ choices: [{ message: { content: "pong" } }] });
  });
  for (const extra_params of [{ max_tokens: 32 }, { max_tokens: 32, max_completion_tokens: 64 }]) {
    await testConnection({ ...config, model: "openai/gpt-5.4", extra_params });
  }
  assert.deepEqual(bodies.map(b => b.max_completion_tokens), [32, 64]);
  assert.ok(bodies.every(b => !("max_tokens" in b) && !("temperature" in b)));
});

test("普通 400 不重试，同一参数错误最多重试一次", async (t) => {
  let message = "Invalid request";
  const send = t.mock.method(globalThis, "fetch", async () =>
    Response.json({ error: { message } }, { status: 400 }));
  assert.equal((await testConnection(config)).ok, false);
  assert.equal(send.mock.callCount(), 1);
  message = unsupported;
  assert.equal((await testConnection(config)).ok, false);
  assert.equal(send.mock.callCount(), 3);
});

test("HTTP 200 携带错误或空内容时连接测试不能显示成功", async (t) => {
  const replies = [{ error: { message: "模型不可用" } }, { choices: [] }];
  t.mock.method(globalThis, "fetch", async () => Response.json(replies.shift()));
  assert.equal((await testConnection(config)).error, "模型不可用");
  assert.equal((await testConnection(config)).ok, false);
});
