import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { buildArgs, evaluateRequest } from "../src/lib/waf/engine";
import { parseRuleText } from "../src/lib/waf/parser";
import { compileRulePattern } from "../src/lib/waf/regex";
import { executeOperator } from "../src/lib/waf/operators";
import { compileRuleRows } from "../src/lib/waf/store";
import { effectiveRuleMode, ruleAction } from "../src/lib/waf/mode";
import type { WafRequestContext } from "../src/lib/waf/types";

function request(query = "q=phone"): WafRequestContext {
  return {
    method: "GET", path: "/products", requestUri: "/products?" + query, queryString: query,
    headers: { host: "shop.invalid", accept: "application/json", "user-agent": "Browser" }, cookies: {},
    args: buildArgs(query, "", ""), bodyText: "", remoteAddr: "192.0.2.7", tx: {},
  };
}

test("完整 CRS 种子的动作和显式阻断语义保持不变，复用执行顺序不影响独立请求", () => {
  type Row = Parameters<typeof compileRuleRows>[0][number];
  const rows: Row[] = JSON.parse(readFileSync("crs-data/crs-rules.json", "utf8"));
  const base = { rule_id: 900001, action: "log", sec_rule: 'SecDefaultAction "phase:2,log,pass"' };
  const { errors, plan, defaultAction, ruleChains } = compileRuleRows([base, ...rows]);
  const parsed = rows.flatMap(row => parseRuleText(row.sec_rule).rules);
  assert.ok(rows.length >= 300);
  assert.deepEqual(errors, []);
  assert.equal(defaultAction, "pass");
  assert.deepEqual(ruleChains, parsed);
  const expressions = parsed.flat().filter(r => !r.marker && !r.isSecAction && r.operator === "@rx");
  assert.equal(plan.patterns.size, expressions.length);
  assert.ok(expressions.length > 150);
  assert.ok(plan.markerIndex.size > 0);
  for (const query of ["q=phone", "page=1&tag=red&tag=blue", "q=phone"]) {
    const actual = evaluateRequest(request(query), plan, defaultAction);
    assert.deepEqual(actual, evaluateRequest(request(query), parsed, defaultAction));
    assert.equal(actual.blocked, false);
  }
});

test("PCRE 的前置修饰符、分组、十六进制转义和严格结尾按原意匹配", () => {
  assert.equal(compileRulePattern("^(?i)blue")?.test("Blue"), true);
  assert.equal(compileRulePattern("(?is)^blue.red$")?.test("BLUE\nred"), true);
  const scoped = compileRulePattern("^(?i:blue|(r)ed).*?\\?+$");
  assert.equal(scoped?.exec("Red?")?.[1], "R");
  // 运行环境若不支持局部修饰符，拒绝编译也不能扩大组外匹配范围。
  assert.ok(!compileRulePattern("(?i:red)Blue")?.test("REDblue"));
  assert.equal(compileRulePattern("^[\\x{41}-\\x{5a}]+\\z")?.test("ABC"), true);
  assert.equal(compileRulePattern("^[\\x{41}-\\x{5a}]+\\z")?.test("ABC\n"), false);
  assert.equal(compileRulePattern("^\\\\z$")?.test("\\z"), true);
  assert.equal(compileRulePattern("["), null);
});

test("within 检查变量是否存在于参数中，区分方向、大小写和空字符串", () => {
  assert.equal(executeOperator("@within", "red blue", "blue").matched, true);
  assert.equal(executeOperator("@within", "red", "red blue").matched, false);
  assert.equal(executeOperator("@within", "red", "Red").matched, false);
  assert.equal(executeOperator("@within", "red", "").matched, true);
});

test("无法编译的取反正则不能产生误拦，宏表达式随事务变化", () => {
  const invalid = compileRuleRows([{ rule_id: 1001, action: "block",
    sec_rule: 'SecRule ARGS:q "!@rx [" "id:1001,deny"' }]);
  assert.equal(invalid.errors.length, 1);
  assert.equal(invalid.ruleCount, 0);
  assert.equal(evaluateRequest(request(), invalid.plan).blocked, false);
  const dynamic = compileRuleRows([{ rule_id: 1002, action: "log",
    sec_rule: 'SecRule ARGS:q "@rx ^%{TX.item}$" "id:1002,pass"' }]);
  assert.equal(dynamic.plan.patterns.size, 0);
  for (const item of ["phone", "book"]) {
    const ctx = request();
    ctx.tx["tx.item"] = item;
    assert.equal(evaluateRequest(ctx, dynamic.plan).matches.length, item === "phone" ? 1 : 0);
  }
});

test("存储的动作仅覆盖对应规则链头，默认 block 继承评分模式，显式 deny 仍可直接阻断", () => {
  function run(text: string, action: string) {
    const row = { rule_id: 1001, action, sec_rule: [
      'SecDefaultAction "phase:2,log,pass"',
      'SecMarker "START"',
      `SecRule ARGS:q "@streq phone" "id:1001,${text},setvar:'tx.Total=+1'"`,
    ].join("\n") };
    const { errors, plan, defaultAction, ruleChains } = compileRuleRows([row]);
    assert.deepEqual(errors, []);
    assert.equal(ruleChains[0][0].log, false);
    return evaluateRequest(request(), plan, defaultAction);
  }
  assert.equal(run("block", "block").blocked, false);
  assert.equal(run("deny", "block").blocked, true);
  assert.equal(run("pass", "block").blocked, true);
  const result = run("deny,nolog", "log");
  assert.equal(result.blocked, false);
  assert.equal(result.matches[0]?.action, "log");
  assert.equal(result.tx["tx.total"], "1");
});

test("预编译阶段、跳转和链式规则按序执行，事务数据只属于当前请求", () => {
  const { plan } = compileRuleRows([
    { rule_id: 1010, action: "log", sec_rule: 'SecRule ARGS:q "@streq phone" "id:1010,phase:2,pass,skipAfter:END"' },
    { rule_id: 1011, action: "block", sec_rule: 'SecRule REQUEST_METHOD "@streq GET" "id:1011,phase:2,deny"' },
    { rule_id: 1012, action: "log", sec_rule: 'SecAction "id:1012,phase:1,nolog,setvar:\'tx.Step=1\'"' },
    { rule_id: 1013, action: "log", sec_rule: [
      'SecMarker "END"',
      'SecRule TX:Step "@eq 1" "id:1013,phase:2,pass,chain"',
      'SecRule ARGS:q "@streq phone" "setvar:\'tx.Step=+1\'"',
    ].join("\n") },
  ]);
  assert.equal(evaluateRequest(request(), plan).tx["tx.step"], "2");
  const second = evaluateRequest(request("q=book"), plan);
  assert.equal(second.blocked, true);
  assert.equal(second.tx["tx.step"], "1");
});

test("第一阶段跳转只跳过同一阶段的指定区间，不能跳过第二阶段前面的规则", () => {
  const rules = parseRuleText([
    'SecRule REQUEST_METHOD "@streq GET" "id:1001,phase:1,pass,skipAfter:END"',
    'SecAction "id:1002,phase:1,pass"',
    'SecAction "id:1003,phase:2,pass"',
    'SecMarker "END"',
    'SecAction "id:1004,phase:1,pass"',
    'SecAction "id:1005,phase:2,pass"',
  ].join("\n")).rules;
  assert.deepEqual(evaluateRequest(request(), rules).matches.map(m => m.ruleId), [1001, 1004, 1003, 1005]);
});

test("平台严苛等级和阈值经过 CRS 901 初始化及 949 评分，达到阈值时全局检测仍只告警", () => {
  type Row = Parameters<typeof compileRuleRows>[0][number];
  const rows: Row[] = JSON.parse(readFileSync("crs-data/crs-rules.json", "utf8"));
  const { plan, defaultAction } = compileRuleRows([
    { rule_id: 900001, action: "log", sec_rule: 'SecDefaultAction "phase:2,log,pass"' },
    ...rows.filter(row => row.rule_id >= 901000 && row.rule_id < 902000),
    { rule_id: 1100, action: "block",
      sec_rule: 'SecRule ARGS:q "@streq phone" "id:1100,phase:2,block,setvar:\'tx.inbound_anomaly_score_pl2=+6\'"' },
    ...rows.filter(row => row.rule_id >= 949000 && row.rule_id < 950000),
  ]);
  const run = (paranoiaLevel: number, anomalyThreshold: number) =>
    evaluateRequest(request(), plan, defaultAction, { paranoiaLevel, anomalyThreshold });
  assert.equal(run(1, 5).tx["tx.blocking_inbound_anomaly_score"], "0");
  assert.equal(run(2, 7).blocked, false);
  const result = run(2, 6);
  assert.equal(result.tx["tx.inbound_anomaly_score_threshold"], "6");
  assert.equal(result.tx["tx.detection_paranoia_level"], "2");
  assert.equal(result.tx["tx.blocking_inbound_anomaly_score"], "6");
  assert.equal(result.blocked, true);
  assert.equal(result.matches.at(-1)?.ruleId, 949110);
  assert.equal(ruleAction("protection", result), "blocked");
  assert.equal(effectiveRuleMode("detection", "protection"), "detection");
  assert.equal(ruleAction("detection", result), "detected");
});

test("参数允许与对象方法重名，表单和 JSON 的媒体类型大小写不影响解析", () => {
  const form = buildArgs("constructor=car", "Application/X-WWW-Form-Urlencoded; charset=UTF-8", "constructor=bike");
  assert.deepEqual(form["constructor"], ["car", "bike"]);
  const args = buildArgs("color=red", "Application/Problem+JSON; charset=UTF-8", '{"color":"blue","p":{"name":"book"}}');
  assert.deepEqual(args.color, ["red", "blue"]);
  assert.deepEqual(args["p.name"], ["book"]);
});
