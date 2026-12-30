import assert from "node:assert/strict";
import { test } from "node:test";
import { attackRankings, createTrafficStats } from "../src/app/api/stats/aggregate";
import { parseRuleText } from "../src/lib/waf/parser";
import { evaluateRequest } from "../src/lib/waf/engine";
import { effectiveRuleMode, parseEngineMode, ruleAction } from "../src/lib/waf/mode";

test("全局仅检测覆盖应用防护，应用仅检测独立生效", () => {
  assert.equal(parseEngineMode("On"), "on");
  assert.equal(parseEngineMode("unknown"), null);
  assert.equal(parseEngineMode("detection"), "detection");
  assert.equal(effectiveRuleMode("on", "protection"), "protection");
  assert.equal(effectiveRuleMode("on", "detection"), "detection");
  for (const app of ["protection", "detection"] as const) {
    assert.equal(effectiveRuleMode("detection", app), "detection");
    assert.equal(effectiveRuleMode("off", app), "off");
  }
});

test("七天 UTC 趋势不截断大计数，滚动 24 小时独立计算", async () => {
  const now = Date.parse("2026-01-02T12:00:00Z");
  const rows = [
    ["2025-12-26T23:59:59Z", 10],
    ["2025-12-27T00:00:00Z", 6001],
    ["2026-01-01T11:59:59Z", 1],
    ["2026-01-01T12:00:00Z", 2],
    ["2026-01-02T00:00:00Z", 4],
    ["2026-01-02T12:00:00Z", 8],
  ] as const;
  const { trend, lastDay } = await createTrafficStats()(now, async (action, from, to) =>
    action === "blocked" ? rows.reduce((sum, [time, n]) =>
      sum + (Date.parse(time) >= Date.parse(from) && Date.parse(time) < Date.parse(to) ? n : 0), 0) : 0);
  assert.deepEqual(trend.map(d => d.blocked), [6001, 0, 0, 0, 0, 3, 4]);
  assert.deepEqual(lastDay, { blocked: 6, detected: 0, passed: 0 });
});

test("攻击排名在单页受限时继续读取，并共用最近五千条样本", async () => {
  const rows = Array.from({ length: 5500 }, (_, i) => ({
    category: i >= 5000 ? "older" : i % 2 ? "sample" : null,
    client_ip: i % 10 === 9 ? null : `192.0.2.${i % 10}`,
  }));
  const stats = await attackRankings(async (offset, size) =>
    rows.slice(offset, offset + Math.min(317, size)));
  assert.equal(stats.sample_size, 5000);
  assert.deepEqual(stats.categories, [{ category: "sample", count: 2500 }]);
  assert.equal(stats.top_ips.length, 8);
  assert.deepEqual(stats.top_ips[0], { ip: "192.0.2.0", count: 500 });
});

test("同一条普通 GET 规则按模式拦截或告警，未命中则放行", () => {
  const { rules, errors } = parseRuleText('SecRule REQUEST_METHOD "@streq GET" "id:1000010,phase:1,deny,log"');
  assert.deepEqual(errors, []);
  const evaluate = (method: string) => evaluateRequest({
    method, path: "/", requestUri: "/", queryString: "", args: {}, headers: {},
    cookies: {}, bodyText: "", remoteAddr: "127.0.0.1", tx: {},
  }, rules);
  const hit = evaluate("GET");
  assert.equal(hit.matches[0]?.ruleId, 1000010);
  assert.equal(ruleAction("protection", hit), "blocked");
  assert.equal(ruleAction("detection", hit), "detected");
  assert.equal(ruleAction("detection", evaluate("HEAD")), "passed");
  assert.equal(ruleAction("protection", evaluate("HEAD")), "passed");
});

test("UTC 零点当天为空，过去 24 小时恰为前一天", async () => {
  const now = Date.parse("2026-01-02T00:00:00Z");
  const { trend, lastDay } = await createTrafficStats()(now, async (_action, from, to) => {
    assert.ok(from < to);
    return 12;
  });
  assert.equal(trend[6].passed, 0);
  assert.equal(lastDay.passed, 12);
});

test("历史日计数复用两分钟，当前日和滚动窗口实时更新", async () => {
  const stats = createTrafficStats();
  const now = Date.parse("2026-01-02T12:00:00Z");
  let calls = 0;
  let value = 1;
  const count = async () => { calls++; return value; };
  await stats(now, count);
  assert.equal(calls, 24);
  value = 2;
  const fresh = await stats(now + 30_000, count);
  assert.equal(calls, 30);
  assert.deepEqual(fresh.trend.map(d => d.passed), [1, 1, 1, 1, 1, 1, 2]);
  assert.equal(fresh.lastDay.passed, 2);
  const expired = await stats(now + 120_000, count);
  assert.equal(calls, 54);
  assert.equal(expired.trend[0].passed, 2);
});

test("并发读取共用历史日查询，失败后可重试", async () => {
  const stats = createTrafficStats();
  const now = Date.parse("2026-01-02T12:00:00Z");
  await assert.rejects(stats(now, async () => { throw new Error("查询失败"); }));
  let calls = 0;
  const count = async () => ++calls;
  await Promise.all([stats(now, count), stats(now, count)]);
  assert.equal(calls, 18 + 6 * 2);
});
