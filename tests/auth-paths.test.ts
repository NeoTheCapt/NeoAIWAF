import assert from "node:assert/strict";
import { test } from "node:test";
import { profileRecovery } from "../src/lib/auth/new-profile";
import { NextRequest } from "next/server";
import { proxy } from "../src/proxy";
import { isConsoleApi, isPublicApi } from "../src/lib/auth/paths";
import { GET, POST, DELETE } from "../src/app/api/auth/session/route";

const origin = "https://console.invalid";
const isProtected = (input: RequestInfo | URL) => isConsoleApi(input, origin, origin + "/login");

test("自动会话只适用于同源管理接口，路径判断不受查询参数干扰", () => {
  assert.ok(isProtected("/api/stats"));
  assert.ok(isProtected("api/stats"));
  assert.ok(isProtected(new URL("/api/apps?from=/api/supabase-config", origin)));
  assert.ok(isProtected(new Request(origin + "/api/settings")));
  assert.ok(!isProtected("/api/supabase-config?lang=zh"));
  assert.ok(!isProtected("/login?next=/api/logs"));
  assert.ok(!isProtected("https://other.invalid/?next=" + origin + "/api/logs"));
  assert.ok(!isProtected("//other.invalid/api/stats"));
  assert.ok(!isProtected("http://console.invalid/api/stats"));
  assert.ok(!isProtected("https://console.invalid:8080/api/stats"));
  assert.ok(!isConsoleApi("/api/stats", origin, "https://other.invalid/"));
});

test("公开接口只匹配完整路径，其他同前缀的路径依然需要会话", async () => {
  for (const name of ["/api/auth/session", "/api/auth/event", "/api/supabase-config"]) {
    assert.ok(isPublicApi(name));
    assert.ok(isPublicApi(name + "/"));
    for (const suffix of ["-other", "/child"]) {
      const response = await proxy(new NextRequest(origin + name + suffix));
      assert.equal(response.status, 401);
    }
  }
});

test("恢复、创建与删除会话在缺少身份时均拒绝访问", async () => {
  for (const handler of [GET, POST, DELETE]) {
    const res = await handler(new NextRequest(origin + "/api/auth/session", { method: handler.name }));
    assert.equal(res.status, 401);
    assert.equal((await res.json()).success, false);
  }
});

test("公开的安全事件接口拒绝非登录失败事件和非法输入", async () => {
  const { POST: event } = await import("../src/app/api/auth/event/route");
  for (const body of [null, { event: "logout" }, { event: "login_failed", email: [] }]) {
    const res = await event(new NextRequest(origin + "/api/auth/event", { method: "POST", body: JSON.stringify(body) }));
    assert.equal(res.status, 400);
    assert.equal((await res.json()).success, false);
  }
});

test("新账号档案写入失败时区分超时后已提交、确认缺失和状态未知", () => {
  const expected = { email: "person@example.invalid", role: "analyst" } as const;
  const active = { ...expected, status: "active" };
  assert.equal(profileRecovery(expected, { data: active, error: null }), "saved");
  assert.equal(profileRecovery(expected, { data: null, error: null }), "remove");
  assert.equal(profileRecovery(expected, { data: null, error: new Error("查询失败") }), "review");
  assert.equal(profileRecovery(expected, { data: { ...active, status: "disabled" }, error: null }), "review");
  assert.equal(profileRecovery(expected, { data: { ...active, role: "admin" }, error: null }), "review");
});
