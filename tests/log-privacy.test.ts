import { test } from "node:test";
import assert from "node:assert/strict";
import { logHeaders, maskMatchedData } from "../src/lib/waf/log-privacy";
import { applyLogConfig } from "../src/lib/waf/access";
import { normalizeLogConfig } from "../src/app/api/apps/access-config";
import { appColumns, appDetailColumns, appLookupColumn, logDetailColumns, logForModel, visibleSettings } from "../src/lib/ai/read-policy";

test("历史应用即使清空自定义列表，基础请求头仍需脱敏", () => {
  for (const name of ["Authorization", "COOKIE", "Set-Cookie", "proxy-authorization", "X-Session", "X-Api-Key", "X-Waf-Internal-Token"]) {
    const headers = { [name]: "", Accept: "application/json" };
    const expected = { [name.toLowerCase()]: "***", accept: "application/json" };
    assert.deepEqual(applyLogConfig({ mask_headers: [] }, headers, "").headers, expected);
    assert.deepEqual(logHeaders(headers), expected);
    assert.equal(headers[name], "");
  }
});

test("额外遮罩项保留，按指定请求头记录或关闭记录都生效", () => {
  const headers = { "X-Group": "group", "X-Other": "other" };
  const config = { headers: "list" as const, header_list: ["X-Group"], mask_headers: ["X-Group"] };
  assert.deepEqual(applyLogConfig(config, headers, "body"), { headers: { "x-group": "***" }, body: null });
  assert.deepEqual(applyLogConfig({ headers: "none" }, headers, ""), { headers: null, body: null });
  assert.deepEqual(normalizeLogConfig({ mask_headers: ["x-group", "X-GROUP", "cookie"] }), {
    headers: "all", header_list: [], mask_headers: ["x-group"], log_body: false,
  });
});

test("规则命中摘要与 AI 读取同样遮罩请求头和 Cookie，不影响普通规则", () => {
  for (const name of ["REQUEST_HEADERS:X-Session", "REQUEST_COOKIES:lang", "REQUEST_HEADERS:Cookie"]) {
    const summary = name + " => ";
    assert.equal(maskMatchedData(summary), summary + "***");
    assert.equal(logForModel({ matched_data: summary }).matched_data, summary + "***");
  }
  const text = "REQUEST_HEADERS:X-Group => group";
  assert.equal(maskMatchedData(text, { mask_headers: ["x-group"] }), "REQUEST_HEADERS:X-Group => ***");
  assert.equal(maskMatchedData(text, { headers: "none" }), "REQUEST_HEADERS:X-Group => ***");
  assert.equal(maskMatchedData(text), text);
  assert.equal(maskMatchedData("ARGS:product => chair"), "ARGS:product => chair");
});

test("AI 明确选择所需字段，应用标识按完整 UUID 判断", () => {
  for (const cols of [appColumns, appDetailColumns, logDetailColumns]) {
    assert.doesNotMatch(cols, /\*|\b(tls_key|tls_cert|basic_auth|header_ops|headers|request_body)\b/);
  }
  assert.ok(!visibleSettings.includes("ai_system_prompt"));
  assert.equal(appLookupColumn("demo-shop"), "slug");
  assert.equal(appLookupColumn("00000000-0000-4000-8000-000000000001"), "id");
});
