import assert from "node:assert/strict";
import { test } from "node:test";
import { readConfig, trustedBase } from "../src/mcp/config";
import { createNeoServer } from "../src/mcp/server";
import { base, fixture, marker, ok, profile, textOf } from "./mcp-fixture";

const authUrl = "https://identity.invalid";
const account = {
  NEOAIWAF_SESSION: undefined, NEOAIWAF_SUPABASE_URL: authUrl,
  NEOAIWAF_EMAIL: "operator@example.invalid", NEOAIWAF_PASSWORD: marker,
};

test("连接配置默认关闭写入，拒绝不可信地址、身份冲突、无凭据和错误作用域", () => {
  for (const url of [
    "http://console.invalid", "https://user@console.invalid", "https://console.invalid/console?x",
    base + "/../redirect", base + "#fragment", base + "/%2e", base + "//", "https://console.invalid:0",
    "http://localhost.invalid", "http://127.1", base + "/./", "file:///local", "",
  ]) assert.throws(() => trustedBase(url, "目标"));
  for (const url of ["http://127.0.0.1:5000", "http://[::1]:5000", "http://localhost:5000", base, base + "/v1.0"]) {
    assert.equal(trustedBase(url + "/", "目标"), url);
  }
  const env = { NEOAIWAF_URL: base, NEOAIWAF_SESSION: marker };
  assert.equal(readConfig(env).write, false);
  assert.throws(() => readConfig({ NEOAIWAF_URL: base }));
  assert.throws(() => readConfig({ ...env, ...account, NEOAIWAF_SESSION: marker }));
  assert.throws(() => readConfig({ ...env, NEOAIWAF_MCP_WRITE: "yes" }));
  assert.throws(() => createNeoServer(readConfig({ ...env, NEOAIWAF_MCP_TOOLS: "stats,wrong_tool" })));
  assert.throws(() => readConfig(env).reference("USER_PASSWORD", "../outside"));
});

test("Supabase 地址不匹配时不发送登录信息，不接受控制台的重定向", async t => {
  const calls: string[] = [];
  const setup = await fixture(t, { env: account, fetcher: async (input, init) => {
    calls.push(String(input));
    assert.equal(init?.body, undefined);
    assert.equal(init?.redirect, "error");
    return Response.json({ url: "https://wrong.invalid", anonKey: marker });
  } });
  await assert.rejects(setup.list(), /不匹配/);
  assert.deepEqual(calls, [base + "/api/supabase-config"]);
  const redirected = await fixture(t, {
    response: () => Response.redirect("https://other.invalid", 307),
  });
  assert.equal((await redirected.call("stats")).isError, true);
  assert.equal(redirected.requests.length, 1);
});

test("关闭连接会回收自主登录的会话，注入的会话留给原持有者管理", async t => {
  const external = await fixture(t);
  await external.list();
  await external.client.close();
  assert.equal(external.requests.length, 0);
  const events: string[] = [];
  const setup = await fixture(t, {
    env: account,
    fetcher: async (input, init) => {
      const url = new URL(String(input));
      events.push(init?.method + " " + url.pathname + url.search);
      if (url.pathname.endsWith("/supabase-config")) return Response.json({ url: authUrl, anonKey: marker });
      if (url.origin === authUrl) {
        if (url.pathname.endsWith("/logout")) return new Response(null, { status: 204 });
        return Response.json({
          user: { id: "operator" }, access_token: marker, refresh_token: marker, expires_in: 3600, token_type: "bearer",
        });
      }
      return ok(profile());
    },
  });
  await setup.list();
  await setup.client.close();
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(events.includes("POST /auth/v1/logout?scope=local"));
  assert.ok(events.includes("DELETE /console/api/auth/session"));
});

test("专用账号只登录一次，校验用户和业务档案，按需续期，退出后不再发业务请求", async t => {
  const events: string[] = [];
  const user = { id: "operator", email: account.NEOAIWAF_EMAIL };
  const setup = await fixture(t, {
    env: account, write: true, approval: () => true,
    fetcher: async (input, init) => {
      const url = new URL(String(input));
      const headers = new Headers(init?.headers);
      assert.equal(init?.redirect, "error");
      events.push(init?.method + " " + url.pathname + url.search);
      if (url.origin === authUrl) {
        assert.ok(!headers.has("x-session"));
        if (url.pathname === "/auth/v1/logout") return new Response(null, { status: 204 });
        assert.equal(url.pathname, "/auth/v1/token");
        const initial = url.searchParams.get("grant_type") === "password";
        if (initial) assert.equal(JSON.parse(String(init?.body)).email, user.email);
        return Response.json({
          user, access_token: initial ? marker : marker + "-updated", refresh_token: marker, expires_in: initial ? 25 : 3600,
          token_type: "bearer",
        });
      }
      assert.equal(url.origin, new URL(base).origin);
      if (url.pathname.endsWith("/supabase-config")) return Response.json({ url: authUrl, anonKey: marker });
      if (url.pathname.endsWith("/auth/session")) return ok(profile());
      assert.equal(headers.get("x-session"), marker + "-updated");
      return ok({ count: 1 });
    },
  });
  await Promise.all([setup.list(), setup.list()]);
  assert.ok(!(await setup.call("stats")).isError);
  assert.equal(events.filter(item => item.endsWith("grant_type=password")).length, 1);
  assert.equal(events.filter(item => item.endsWith("grant_type=refresh_token")).length, 1);
  assert.equal(events.filter(item => item === "POST /console/api/auth/session").length, 1);
  const result = await setup.call("auth_logout");
  assert.ok(!result.isError, textOf(result));
  assert.ok(events.includes("DELETE /console/api/auth/session"));
  assert.ok(events.includes("POST /auth/v1/logout?scope=local"));
  const before = events.length;
  assert.equal((await setup.call("stats")).isError, true);
  assert.equal(events.length, before);
  assert.ok(!JSON.stringify(setup.audit).includes(marker));
});

test("登录前的控制台暂时不可用时，仅在下一次主动调用重新取配置，仍然合并并发登录", async t => {
  let discovery = 0;
  let login = 0;
  const setup = await fixture(t, {
    env: account, fetcher: async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/supabase-config")) {
        if (++discovery === 1) return new Response(null, { status: 503 });
        return Response.json({ url: authUrl, anonKey: marker });
      }
      if (url.origin === authUrl) {
        if (url.pathname.endsWith("/logout")) return new Response(null, { status: 204 });
        assert.equal(init?.method, "POST");
        login++;
        return Response.json({
          user: { id: "operator" }, access_token: marker, refresh_token: marker, expires_in: 3600, token_type: "bearer",
        });
      }
      return ok(profile());
    },
  });
  await assert.rejects(setup.list());
  assert.equal(discovery, 1);
  assert.equal(login, 0);
  const recovered = await Promise.all([setup.list(), setup.list()]);
  assert.ok(recovered.every(names => names.includes("stats")));
  assert.equal(discovery, 2);
  assert.equal(login, 1);
});

test("凭据被明确拒绝后不反复尝试登录，也不会发起管理请求", async t => {
  let login = 0;
  let reports = 0;
  const setup = await fixture(t, {
    env: account, fetcher: async input => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/supabase-config")) return Response.json({ url: authUrl, anonKey: marker });
      if (url.pathname.endsWith("/auth/event")) {
        reports++;
        return ok({});
      }
      assert.equal(url.origin, authUrl);
      login++;
      return Response.json({ message: "登录失败" }, { status: 400 });
    },
  });
  await assert.rejects(setup.list(), /登录失败/);
  assert.equal((await setup.call("stats")).isError, true);
  assert.equal(login, 1);
  assert.equal(reports, 1);
});

test("主动退出后撤销在途查询，即使旧响应迟到也不会将其交给 Agent", async t => {
  let ready!: () => void;
  let release!: () => void;
  const started = new Promise<void>(resolve => { ready = resolve; });
  const hold = new Promise<void>(resolve => { release = resolve; });
  let operation: AbortSignal | null | undefined;
  const setup = await fixture(t, {
    write: true, approval: () => true,
    response: async (url, init) => {
      if (url.pathname.endsWith("/stats")) {
        operation = init.signal;
        ready();
        await hold;
        return ok({ name: "退出前的记录" });
      }
      return ok({});
    },
  });
  const read = setup.call("stats");
  await started;
  const logout = await setup.call("auth_logout");
  release();
  const stale = await read;
  assert.ok(!logout.isError);
  assert.equal(operation?.aborted, true);
  assert.equal(stale.isError, true);
  assert.ok(!textOf(stale).includes("退出前的记录"));
});

test("关闭 MCP 时立即取消未结束的配置读取，不再启动登录", async t => {
  let ready!: () => void;
  let release!: () => void;
  let pending: AbortSignal | null | undefined;
  const started = new Promise<void>(resolve => { ready = resolve; });
  const wait = new Promise<void>(resolve => { release = resolve; });
  let requests = 0;
  const setup = await fixture(t, {
    env: account,
    fetcher: async (input, init) => {
      requests++;
      assert.equal(String(input), base + "/api/supabase-config");
      pending = init?.signal;
      ready();
      await wait;
      return Response.json({ url: authUrl, anonKey: marker });
    },
  });
  const listing = setup.list().catch(() => undefined);
  await started;
  await setup.client.close();
  const aborted = pending?.aborted;
  release();
  await listing;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(aborted, true);
  assert.equal(requests, 1);
});
