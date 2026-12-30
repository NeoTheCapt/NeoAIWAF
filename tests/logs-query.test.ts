import assert from "node:assert/strict";
import { test } from "node:test";
import { NextRequest } from "next/server";
import { GET } from "../src/app/api/logs/route";
import { buildLogQuery, LogFilterError } from "../src/app/api/logs/query";

test("日志列表在访问数据库前拒绝无效时间和倒置的时间范围", async () => {
  for (const params of ["from=invalid", "to=invalid", "from=2026-02-01&to=2026-01-01"]) {
    const response = await GET(new NextRequest(`http://localhost/api/logs?${params}`));
    assert.equal(response.status, 400);
    assert.equal((await response.json()).success, false);
    assert.throws(() => buildLogQuery(new URLSearchParams(params), "csv"), LogFilterError);
  }
});
