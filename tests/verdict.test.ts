import assert from "node:assert/strict";
import { test } from "node:test";
import { NextRequest } from "next/server";
import { POST } from "../src/app/api/logs/[id]/verdict/route";
import { verdictPatch, verdictVersion } from "../src/lib/waf/verdict";

test("研判接口在读取或修改日志前验证登录状态", async () => {
  const response = await POST(new NextRequest("https://console.invalid/api/logs/row/verdict", { method: "POST" }),
    { params: Promise.resolve({ id: "row" }) });
  assert.equal(response.status, 401);
});

test("人工与 AI 研判只接受明确的结果，空请求和错误类型不会清除已有标记", () => {
  for (const input of [null, [], {}, { verdict: undefined }, { verdict: "unknown" },
    { verdict: ["confirmed"] }, { verdict: "confirmed", note: {} }]) {
    assert.throws(() => verdictPatch(input, "operator"));
    assert.throws(() => verdictPatch(input, "ai"));
  }
  assert.deepEqual(verdictPatch({ verdict: null, note: "清除时忽略" }, "operator"), {
    verdict: null, verdict_note: null, verdict_at: null, verdict_by: null,
  });
  for (const verdict of ["missed", "false_positive", "confirmed"]) {
    const update = verdictPatch({ verdict, note: "  复核  ", by: "ai" }, "operator");
    assert.equal(update.verdict, verdict);
    assert.equal(update.verdict_note, "复核");
    assert.equal(update.verdict_by, "operator");
    assert.ok(update.verdict_at && Number.isFinite(Date.parse(update.verdict_at)));
    assert.equal(verdictPatch({ verdict, note: " " }, "ai").verdict_note, null);
  }
});

test("区分旧客户端、首次研判与已研判记录，保留数据库时间戳的微秒精度", () => {
  assert.equal(verdictVersion({}), undefined);
  assert.equal(verdictVersion({ expected_verdict_at: null }), null);
  for (const version of ["2026-01-01T00:00:00Z", "2026-01-01T00:00:00.123456+00:00"]) {
    assert.equal(verdictVersion({ expected_verdict_at: version }), version);
  }
  for (const version of [0, "", "2026-02-03", "2026-13-01T00:00:00Z", ["2026-01-01T00:00:00Z"]]) {
    assert.throws(() => verdictVersion({ expected_verdict_at: version }));
  }
});
