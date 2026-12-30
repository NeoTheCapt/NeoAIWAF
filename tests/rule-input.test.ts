import assert from "node:assert/strict";
import { test } from "node:test";
import { NextRequest } from "next/server";
import { POST as testRule } from "../src/app/api/rules/test/route";
import { POST as createRule } from "../src/app/api/rules/route";
import { PATCH as editRule } from "../src/app/api/rules/[id]/route";
import { readRule, rulePatch } from "../src/lib/waf/rule-input";
import { parseRuleText } from "../src/lib/waf/parser";

const sample = 'SecRule ARGS:q "@streq blue  book" "id:1101,msg:\'Book\',deny"';

test("录入保留匹配文本中的空格，动作和名称可以显式覆盖解析结果", () => {
  const result = rulePatch({ sec_rule: sample, action: "log", enabled: false, name: "  Label  " });
  assert.equal(result.rule_id, 1101);
  assert.equal(result.name, "Label");
  assert.equal(result.pattern, "blue  book");
  assert.equal(result.action, "log");
  assert.equal(result.enabled, false);
  assert.deepEqual(rulePatch({ description: null }), { description: null });
  assert.throws(() => rulePatch({ enabled: "false" }));
  assert.throws(() => rulePatch({ action: "invalid" }));
  assert.throws(() => rulePatch({ severity: "other" }));
  assert.throws(() => rulePatch({ unknown: true }));
});

test("未完成的规则链不会降级为可单独执行的链头，拒绝错误的正则和多条规则", () => {
  const start = 'SecRule ARGS:color "@streq blue" "id:1102,deny,chain"';
  const end = 'SecRule ARGS:size "@streq small"';
  assert.equal(readRule(start + "\n" + end).rule_id, 1102);
  for (const text of [start, start + "\nSecRule BAD", start + '\nSecMarker "END"']) {
    const { rules, errors } = parseRuleText(text);
    assert.ok(errors.length);
    assert.equal(rules.filter(chain => !chain[0].marker).length, 0);
    assert.throws(() => readRule(text));
  }
  for (const text of [sample + "\n" + sample, sample + '\nSecDefaultAction "pass"', end, "", "bad",
    'SecRule ARGS "@rx [" "id:1101"', 'SecRule ARGS "@unknown text" "id:1101"']) {
    assert.throws(() => readRule(text));
  }
});

function request(body: unknown) {
  return new NextRequest("https://console.invalid/api/rules", { method: "POST", body: JSON.stringify(body) });
}

test("无效的规则写入在数据库访问前按 400 返回", async () => {
  for (const body of [null, { sec_rule: " " }, { rule_set_id: "test", sec_rule: sample, enabled: "false" }]) {
    assert.equal((await createRule(request(body))).status, 400);
    assert.equal((await editRule(request(body), { params: Promise.resolve({ id: "fixture" }) })).status, 400);
  }
});

test("规则调试按大小写无关的请求头解析正文，查询字符串保留后续问号", async () => {
  const input = { uri: "/products?tag=blue?book", headers: { "Content-Type": "Application/Json" },
    body: '{"q":"blue  book"}' };
  for (const sec_rule of [sample, 'SecRule ARGS:tag "@streq blue?book" "id:1103,deny"']) {
    const response = await testRule(request({ sec_rule, input }));
    assert.equal(response.status, 200);
    assert.equal((await response.json()).data.blocked, true);
  }
  assert.equal((await testRule(request({ sec_rule: sample, input: { headers: { tag: [] } } }))).status, 400);
  assert.equal((await testRule(request({ sec_rule: 'SecRule ARGS "@rx [" "id:1101"' }))).status, 400);
});
