import assert from "node:assert/strict";
import { test } from "node:test";
import { adminListParams, literalPattern, adminSearch } from "../src/lib/admin-list-query";

test("管理列表兼容新旧分页与搜索参数，限制页长和非法页码", () => {
  for (const kind of ["security", "system", "users"] as const) {
    const oldQuery = adminListParams(new URLSearchParams("page=3&limit=20&keyword=abc"), kind);
    assert.deepEqual(oldQuery, { page: 3, pageSize: 20, keyword: "abc" });
    assert.deepEqual(adminListParams(new URLSearchParams("page=3&page_size=20&q=abc"), kind), oldQuery);
    assert.equal(adminListParams(new URLSearchParams("page=2.1"), kind).page, 1);
    assert.equal(adminListParams(new URLSearchParams("page_size=500"), kind).pageSize, kind === "system" ? 200 : 100);
  }
});

test("日志关键字中的通配符、引号和逗号按原文搜索", () => {
  assert.equal(literalPattern("a_b%"), "%a\\_b\\%%");
  const filter = adminSearch('a,"b"', "security");
  assert.equal(filter, ["email", "detail", "ip"].map(k => k + '.ilike."%a,\\"b\\"%"').join(","));
});

test("按邮箱和姓名搜索用户，保留关键字里的特殊字符", () => {
  const pattern = JSON.stringify(literalPattern("A_B, C%"));
  assert.equal(adminSearch("A_B, C%", "users"), `email.ilike.${pattern},full_name.ilike.${pattern}`);
});
