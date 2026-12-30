import assert from "node:assert/strict";
import { test } from "node:test";
import { AsyncCache } from "../src/lib/async-cache";

test("同时加载合并，热更新后迟到的旧结果不会覆盖新配置", async () => {
  const cache = new AsyncCache<string>();
  let finish!: (value: string) => void;
  const old = cache.get("app", () => new Promise(resolve => { finish = resolve; }));
  assert.equal(old, cache.get("app", async () => "重复"));
  await Promise.resolve();
  cache.clear();
  assert.equal(await cache.get("app", async () => "新"), "新");
  finish("旧");
  assert.equal(await old, "旧");
  assert.equal(await cache.get("app", async () => "重复"), "新");
});

test("过期条目刷新失败后可读取旧值并立即重试，删除后清除旧值", async () => {
  const cache = new AsyncCache<number>(0);
  await cache.get("a", async () => 1);
  await assert.rejects(cache.get("a", async () => { throw new Error("失败"); }));
  assert.equal(cache.peek("a"), 1);
  assert.equal(await cache.get("a", async () => 2), 2);
  cache.delete("a");
  assert.equal(cache.peek("a"), undefined);
});

test("缓存达到容量时移除最早条目，未命中结果不阻止再次查询", async () => {
  const cache = new AsyncCache<number | undefined>(5000, 2);
  await cache.get("a", async () => 1);
  await cache.get("b", async () => 2);
  await cache.get("c", async () => 3);
  assert.equal(cache.peek("a"), undefined);
  assert.equal(cache.peek("b"), 2);
  assert.equal(cache.peek("c"), 3);
  assert.equal(await cache.get("d", async () => undefined), undefined);
  assert.equal(await cache.get("d", async () => 4), 4);
});
