import assert from "node:assert/strict";
import { test } from "node:test";
import { readPages } from "../src/storage/database/pages";

test("规则超过 5000 行且服务端限制单页时仍按顺序读完", async () => {
  const rows = Array.from({ length: 5231 }, (_, i) => i);
  const actual = await readPages("规则", async (from, to) => ({
    data: rows.slice(from, Math.min(to + 1, from + 207)),
    error: null, count: from === 0 ? rows.length : null, status: 206,
  }));
  assert.deepEqual(actual, rows);
});

test("有上限的导出不需要全表计数，最后一页不超出配额", async () => {
  const result = await readPages("导出", async (from, to) => ({
    data: Array.from({ length: Math.min(311, to - from + 1) }, (_, i) => from + i),
    error: null, count: null, status: 200,
  }), 5000);
  assert.equal(result.length, 5000);
  assert.equal(result.at(-1), 4999);
});

test("读取中途出错或提前结束不能返回残缺规则", async () => {
  for (const error of [null, { message: "模拟查询失败" }]) {
    await assert.rejects(readPages("规则", async (from) => ({
      data: from ? [] : [1], count: 2, error: from ? error : null, status: 200,
    })), /规则失败/);
  }
});
