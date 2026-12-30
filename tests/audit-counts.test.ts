import assert from "node:assert/strict";
import { test } from "node:test";
import { auditCounts, auditWindow } from "../src/lib/ai/audit-counts";

function clientWithCounts(blocked: number, detected: number | null) {
  return {
    from(table: string) {
      assert.equal(table, "waf_logs");
      let action = "";
      return {
        select(_fields: string, opts: object) {
          assert.deepEqual(opts, { count: "exact", head: true });
          return this;
        },
        eq(key: string, value: string) {
          assert.equal(key, "action");
          action = value;
          return this;
        },
        gte(key: string, value: string) {
          assert.equal(key, "created_at");
          assert.equal(value, "2026-01-01T00:00:00.000Z");
          return this;
        },
        async lt(key: string, value: string) {
          assert.equal(key, "created_at");
          assert.equal(value, "2026-01-08T00:00:00.000Z");
          return { count: action === "blocked" ? blocked : detected, error: null };
        },
      };
    },
  } as unknown as Parameters<typeof auditCounts>[0];
}

const window = auditWindow(168, Date.parse("2026-01-08T00:00:00Z"));

test("审计时间窗口和事件总数独立于模型样本上限", async () => {
  const counts = await auditCounts(clientWithCounts(2500, 125), window);
  assert.deepEqual(counts, { ...window, blocked: 2500, detected: 125, event_count: 2625 });
});

test("计数缺失不应显示为零事件", async () => {
  await assert.rejects(auditCounts(clientWithCounts(0, null), window), /缺少计数/);
  assert.equal((await auditCounts(clientWithCounts(0, 0), window)).event_count, 0);
});
