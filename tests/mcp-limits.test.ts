import assert from "node:assert/strict";
import { test } from "node:test";
import { fixture, marker, ok, textOf } from "./mcp-fixture";

test("响应大小按实际流量和已声明长度同时限制，拒绝错误类型和失败外壳", async t => {
  for (const response of [
    () => Response.json({ success: true, data: {} }, { headers: { "content-length": "5000000" } }),
    () => Response.json({ success: true, data: { text: "x".repeat(4 * 1024 * 1024) } }),
    () => new Response("html", { headers: { "content-type": "text/html" } }),
    () => Response.json({ success: false, error: marker }),
    () => Response.json({ error: marker }, { status: 500 }),
  ]) {
    const setup = await fixture(t, { response });
    const result = await setup.call("stats");
    assert.equal(result.isError, true);
    assert.ok(!textOf(result).includes(marker));
    assert.equal(setup.requests.length, 1);
  }
});

test("客户端取消传递至控制台，中断后仍能继续查询", async t => {
  let started!: () => void;
  const ready = new Promise<void>(resolve => { started = resolve; });
  let aborted!: () => void;
  const cancelled = new Promise<void>(resolve => { aborted = resolve; });
  const setup = await fixture(t, {
    response: (url, init) => {
      if (url.pathname.endsWith("/system/info")) return ok({});
      return new Promise<Response>((_, reject) => {
        init.signal?.addEventListener("abort", () => {
          aborted();
          reject(new Error("已取消"));
        }, { once: true });
        started();
      });
    },
  });
  const controller = new AbortController();
  const request = setup.client.callTool({ name: "stats" }, { signal: controller.signal, timeout: 3000 });
  await ready;
  controller.abort();
  await assert.rejects(request);
  await cancelled;
  assert.ok(!(await setup.call("system_info")).isError);
  assert.equal(setup.requests.length, 2);
});

test("并发确认期间一次只执行一个写入，失败不会重试，执行结束后释放写入权限", async t => {
  let release!: (response: Response) => void;
  let started!: () => void;
  const ready = new Promise<void>(resolve => { started = resolve; });
  const hold = new Promise<Response>(resolve => { release = resolve; });
  const setup = await fixture(t, {
    write: true, approval: () => true,
    response: url => {
      if (!url.pathname.endsWith("/first")) return ok({});
      started();
      return hold;
    },
  });
  const first = setup.call("apps_update", { id: "first", enabled: false });
  await ready;
  const second = await setup.call("apps_update", { id: "second", enabled: false });
  assert.equal(second.isError, true);
  assert.equal(setup.requests.length, 1);
  release(Response.json({ success: false }, { status: 503 }));
  assert.equal((await first).isError, true);
  assert.ok(!(await setup.call("apps_update", { id: "third", enabled: true })).isError);
  assert.equal(setup.requests.length, 2);
});

test("错误响应为空或过大时仍返回原始 HTTP 状态码，不透传错误页", async t => {
  for (const status of [401, 403, 409, 429, 502]) {
    for (const length of [0, 20_000]) {
      const setup = await fixture(t, {
        response: () => new Response(length ? "x".repeat(length) : null, {
          status, headers: { "content-type": "application/json", "content-length": String(length) },
        }),
      });
      const result = await setup.call("stats");
      assert.equal(result.isError, true);
      assert.equal(JSON.parse(textOf(result)).status, status);
      assert.ok(textOf(result).length < 500);
    }
  }
});
