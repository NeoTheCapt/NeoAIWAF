import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, writeFile, symlink, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Redactor, validateInput } from "../src/mcp/security";
import { redactCsv } from "../src/mcp/streams";
import { fixture, marker, ok, textOf } from "./mcp-fixture";

test("原始凭据、污染键、过多字段和过深参数在调度前被拒绝", () => {
  const values = [
    { api_key: marker }, { password: marker }, { x: { "x-session": marker } },
    { q: "/search?api%5fkey=" + marker },
    { header_ops: { request_set: { cookies: marker } } },
    { extra_params: { password_ref: marker } }, { input: { headers: { cookies: marker } } },
    { constructor: {} }, JSON.parse('{"__proto__":{}}'),
    { fields: Array(10_000).fill("") }, { text: "a".repeat(256 * 1024) },
    Array.from({ length: 18 }).reduce<Record<string, unknown>>(prev => ({ child: prev }), {}),
  ];
  for (const value of values) assert.throws(() => validateInput(value));
  assert.doesNotThrow(() => validateInput({ max_tokens: 1024, api: "sample", session_id: "chat" }));
  assert.doesNotThrow(() => validateInput({ input: { cookies: { theme: "dark" } } }));
  assert.doesNotThrow(() => validateInput({ message: "查看 Basic Auth 和 Basic Authentication 的配置" }));
});

test("敏感字段、日志请求体、URI 和字符串内的凭据脱敏，不破坏模型用量和权限状态", () => {
  const redactor = new Redactor();
  const value = redactor.clean({
    headers: { "X-Session": marker, authorization: marker, "x-api-key": marker, accept: "text/html" },
    data: [{ password_hash: marker }, { tls_key: marker }, { generated_password: marker }],
    message: "prefix " + JSON.stringify({ refresh_token: marker }),
    uri: "/view?sort=date&api%5Fkey=" + marker,
    request_body: JSON.stringify({ password: marker, filter: "active" }),
    plain: { request_body: marker },
    has_api_key: true, has_password: true, max_tokens: 4096,
    api_key_masked: marker,
  });
  const output = JSON.stringify(value);
  assert.ok(!output.includes(marker));
  for (const retained of ["text/html", "active", "4096", "sort=date", '"has_password":true', '"has_api_key":true']) {
    assert.ok(output.includes(retained));
  }
  const csv = redactCsv('URI,备注\r\n"/view?%74oken=' + marker + '","多行\n""说明"""\r\n/ok, +1', redactor);
  assert.ok(!csv.includes(marker));
  assert.ok(csv.includes('"多行\n""说明"""'));
  assert.ok(csv.endsWith("/ok,' +1"));
});

test("引用只在批准后注入对应请求，控制台返回、错误、审核内容和审计中均不出现凭据", async t => {
  const value = marker + "-managed";
  const setup = await fixture(t, {
    write: true, approval: () => true, env: {
      NEOAIWAF_MCP_USER_PASSWORD_TEAM: value,
      NEOAIWAF_MCP_BASIC_PASSWORD_TEAM: value,
      NEOAIWAF_MCP_LLM_URL_TEAM: "https://model.invalid/v1",
      NEOAIWAF_MCP_LLM_KEY_TEAM: value,
    },
    response: url => url.pathname.endsWith("/users")
      ? ok({ generated_password: value, detail: value })
      : Response.json({ success: false, error: "未保存 " + value }, { status: 400 }),
  });
  const user = await setup.call("users_create", { email: "new@example.invalid", role: "analyst", password_ref: "TEAM" });
  const llm = await setup.call("llm_update", { id: "first", endpoint_ref: "TEAM" });
  const app = await setup.call("apps_update", {
    id: "app", basic_auth: { enabled: true, users: [{ username: "demo", password_ref: "TEAM" }] },
  });
  assert.equal(setup.requests.length, 3);
  assert.ok(!user.isError);
  assert.ok(llm.isError && app.isError);
  assert.deepEqual(setup.requests[1].body, { base_url: "https://model.invalid/v1", api_key: value });
  for (const request of setup.requests) {
    assert.ok(!request.url.href.includes(value));
    assert.ok(JSON.stringify(request.body).includes(value));
  }
  const output = JSON.stringify([setup.reviews, setup.audit, user, app, llm]);
  assert.ok(!output.includes(marker));
  assert.ok(!output.includes("-managed"));
  assert.equal((await setup.call("logs_list", { q: value })).isError, true);
  assert.equal((await setup.call("chat_send", { message: value })).isError, true);
  assert.equal(setup.reviews.length, 3);
  assert.equal((await setup.call("llm_update", { id: "first", base_url: "https://changed.invalid" })).isError, true);
  assert.equal(setup.requests.length, 3);
  assert.ok(textOf(app).includes("未保存"));
});

test("站点敏感配置在确认前检查组合和字段位置，仅将正确别名解析到指定的请求字段", async t => {
  const settings = { name: "站点", slug: "site", upstream_url: "https://site.invalid" };
  const header_ops = {
    request_set: { "X-Color": "blue" }, response_set: {}, request_remove: [], response_remove: [],
    request_refs: [{ name: "Authorization", ref: "SITE" }],
  };
  const user = { username: "demo", password_ref: "SITE" };
  const setup = await fixture(t, {
    write: true, approval: () => true, response: (_url, init) => ok(JSON.parse(String(init.body))),
    env: {
      NEOAIWAF_MCP_REQUEST_HEADER_SITE: marker + "-header", NEOAIWAF_MCP_BASIC_PASSWORD_SITE: marker + "-basic",
      NEOAIWAF_MCP_TLS_CERT_SITE: marker + "-certificate", NEOAIWAF_MCP_TLS_KEY_SITE: marker + "-private",
    },
  });
  const errors = [
    [{ tls_enabled: true }, "tls_cert_ref"],
    [{ host_mode: "custom" }, "custom_host"],
    [{ real_ip_header: "custom" }, "real_ip_custom_header"],
    [{ tls_enabled: false, tls_key_ref: "SITE" }, "tls_enabled"],
    [{ basic_auth: { enabled: true, users: [user, user] } }, "basic_auth.users[2].username"],
    [{ basic_auth: { enabled: true, users: [{ username: "demo" }] } }, "basic_auth.users[1].password_ref"],
    [{ header_ops: { ...header_ops, request_refs: [{ name: "X-Color", ref: "SITE" }] } }, "header_ops.request_refs[1].name"],
    [{ header_ops: { ...header_ops, response_set: { Authorization: marker } } }, "凭据"],
  ] as const;
  for (const [config, field] of errors) {
    const result = await setup.call("apps_create", { ...settings, ...config });
    assert.equal(result.isError, true);
    assert.ok(textOf(result).includes(field), field);
  }
  assert.equal(setup.reviews.length + setup.requests.length, 0);
  const result = await setup.call("apps_create", {
    ...settings, tls_enabled: true, tls_cert_ref: "SITE", tls_key_ref: "SITE",
    basic_auth: { enabled: true, users: [user] }, header_ops,
  });
  assert.ok(!result.isError);
  assert.equal(setup.reviews.length, 1);
  assert.ok(!JSON.stringify([setup.reviews, result, setup.audit]).includes(marker));
  const body = JSON.stringify(setup.requests[0].body);
  for (const label of ["header", "basic", "certificate", "private"]) assert.ok(body.includes(marker + "-" + label));
  assert.ok(!body.includes("_ref"));
  assert.match(textOf(result), /X-Color/);
});

test("GeoIP 只读取预配置的普通 MMDB，拒绝符号链接、任意路径及无效文件", async t => {
  const dir = await mkdtemp(join(tmpdir(), "neoaiwaf-mcp-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const good = join(dir, "input.mmdb");
  const bad = join(dir, "invalid.mmdb");
  const link = join(dir, "link.mmdb");
  await writeFile(good, Buffer.from("sample\xab\xcd\xefMaxMind.com", "latin1"));
  await writeFile(bad, "not a MaxMind database");
  await symlink(good, link);
  const setup = await fixture(t, {
    write: true, approval: () => true, env: {
      NEOAIWAF_MCP_GEOIP_FILE_DB: good, NEOAIWAF_MCP_GEOIP_FILE_BAD: bad, NEOAIWAF_MCP_GEOIP_FILE_LINK: link,
    },
  });
  for (const file_ref of [good, "LINK", "BAD", "UNKNOWN"]) {
    assert.ok((await setup.call("geoip_upload", { file_ref })).isError);
  }
  const result = await setup.call("geoip_upload", { file_ref: "DB" });
  assert.ok(!result.isError, textOf(result));
  assert.equal(setup.requests.length, 1);
  const data = setup.requests[0].body;
  assert.ok(data instanceof FormData && data.get("file") instanceof File);
  assert.ok(!JSON.stringify(setup.reviews).includes(dir));
});

test("控制台长错误先完整脱敏再截断，不暴露已登记值的前半部分", async t => {
  const value = "示例内容".repeat(98) + marker;
  const setup = await fixture(t, {
    write: true, approval: () => true,
    env: { NEOAIWAF_MCP_USER_PASSWORD_TEAM: value },
    response: () => Response.json({ success: false, error: "未保存 " + value }, { status: 400 }),
  });
  const result = await setup.call("users_create", { email: "test@example.invalid", role: "analyst", password_ref: "TEAM" });
  assert.equal(result.isError, true);
  assert.ok(textOf(result).includes("未保存"));
  assert.ok(!textOf(result).includes("示例内容"));
});

test("日志导出拒绝无法按列核对的 CSV 和超过上限的记录，保留合法的空单元格", () => {
  const redactor = new Redactor();
  for (const body of [
    "请求ID,备注\nitem,说明,多余列", "请求ID,备注\nitem", '请求ID,备注\nitem,"结束"尾部',
    '请求ID,备注\nitem,说"明"', "请求ID,备注\n" + "item,记录\n".repeat(5001),
  ]) {
    assert.throws(() => redactCsv(body, redactor, "item"), /CSV|5000/);
  }
  assert.equal(redactCsv('请求ID,备注\nitem,""\nitem,', redactor, "item"), "\ufeff请求ID,备注\r\nitem,\r\nitem,");
  const full = redactCsv("请求ID,备注\n" + "item,记录\n".repeat(5000), redactor, "item");
  assert.equal(full.split("\r\n").length, 5001);
});

test("超长输入在逐项脱敏前被拒绝，多字节按 UTF-8 长度计算", () => {
  class Measured extends Redactor {
    longest = 0;
    override text(value: string) {
      this.longest = Math.max(this.longest, value.length);
      return super.text(value);
    }
  }
  const guard = new Measured();
  assert.throws(() => validateInput({ text: "长".repeat(100_000) }, guard), /256 KiB/);
  assert.throws(() => validateInput({ ["k".repeat(300_000)]: "x" }, guard), /256 KiB/);
  assert.ok(guard.longest < 100_000);
  assert.doesNotThrow(() => validateInput({ text: "长".repeat(80_000) }, guard));
});
