import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { NextRequest } from "next/server";
import { GET as session } from "../src/app/api/auth/session/route";
import { GET as logs } from "../src/app/api/logs/route";
import { GET as csv } from "../src/app/api/logs/export/route";
import { POST as verdict } from "../src/app/api/logs/[id]/verdict/route";
import { GET as getChat } from "../src/app/api/chat/sessions/[id]/route";
import { appendMessage } from "../src/lib/ai/chat-store";
import { PATCH as updateSite } from "../src/app/api/apps/[id]/route";
import { GET as listRoutes, PUT as saveRoutes } from "../src/app/api/apps/[id]/routes/route";
import { invalidateAuthCache } from "../src/lib/auth/guard";
import { invalidateAppRoutesCache, loadAppRoutes, matchAppRoute } from "../src/lib/waf/access";
import { proxy } from "../src/proxy";
import { fixture, marker, textOf } from "./mcp-fixture";

function mockStorage(t: TestContext, handler: (url: URL, init?: RequestInit) => Response | Promise<Response>,
  active = () => true, reload?: () => void) {
  invalidateAuthCache();
  t.after(() => invalidateAuthCache());
  // 此测试在独立 Node 测试进程中运行。存储层只会得到本次测试的标记和模拟响应。
  const storage = "https://storage.invalid";
  process.env.COZE_SUPABASE_URL = storage;
  process.env.COZE_SUPABASE_ANON_KEY = marker;
  process.env.COZE_SUPABASE_SERVICE_ROLE_KEY = marker;
  process.env.COZE_INTEGRATION_BASE_URL = "";
  t.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    if (url.pathname === "/__waf/reload" && url.hostname === "127.0.0.1" && reload) {
      reload();
      return Response.json({ success: true });
    }
    assert.equal(url.origin, storage);
    if (url.pathname === "/auth/v1/user") return Response.json({ id: "operator", email: "test@example.invalid" });
    if (url.pathname === "/rest/v1/user_profiles") {
      return list([{ role: "admin", status: active() ? "active" : "disabled", email: "test@example.invalid" }]);
    }
    return handler(url, init);
  });
}

const list = (values: unknown[]) => Response.json(values, { headers: { "content-range": "0-0/" + values.length } });

function connect(t: TestContext) {
  return fixture(t, {
    write: true, approval: () => true,
    fetcher: async (input, init) => {
      const url = new URL(String(input));
      url.pathname = url.pathname.replace(/^\/console\//, "/");
      const req = new NextRequest(url, { headers: init?.headers, body: init?.body, method: init?.method });
      const guarded = await proxy(req);
      if (guarded.status !== 200) return guarded;
      switch (url.pathname) {
        case "/api/auth/session": return session(req);
        case "/api/logs": return logs(req);
        case "/api/logs/export": return csv(req);
        case "/api/logs/record/verdict": return verdict(req, { params: Promise.resolve({ id: "record" }) });
        case "/api/chat/sessions/thread": return getChat(req, { params: Promise.resolve({ id: "thread" }) });
        case "/api/apps/site": return updateSite(req, { params: Promise.resolve({ id: "site" }) });
        case "/api/apps/site/routes": {
          const handler = req.method === "PUT" ? saveRoutes : listRoutes;
          return handler(req, { params: Promise.resolve({ id: "site" }) });
        }
        default: return new Response(null, { status: 404 });
      }
    },
  });
}

test("MCP 通过真实控制台代理、会话和日志路由完成查询、研判、防覆盖及导出，只模拟 Supabase", async t => {
  const reads: URLSearchParams[] = [];
  const writes: URLSearchParams[] = [];
  let active = true;
  const row = {
    id: "record", request_id: "event", action: "passed", uri: "/catalog?sort=new", user_agent: " +1",
    headers: { accept: "text/html", "x-session": marker },
    request_body: JSON.stringify({ password: marker, color: "blue" }),
    verdict_at: null, verdict: null,
  };
  mockStorage(t, (url, init) => {
    const filters = url.searchParams;
    if (url.pathname !== "/rest/v1/waf_logs") return new Response(null, { status: 404 });
    if (init?.method === "PATCH") {
      writes.push(filters);
      if (row.verdict_at && filters.get("verdict_at") === "is.null") {
        return Response.json({ code: "PGRST116", details: "The result contains 0 rows" }, { status: 406 });
      }
      Object.assign(row, JSON.parse(String(init.body)));
      return Response.json(row);
    }
    reads.push(filters);
    return list(Number(filters.get("offset")) > 0 ? [] : [row]);
  }, () => active);
  const setup = await connect(t);
  const query = { request_id: "event" };
  const fetched = await setup.call("logs_list", query);
  assert.ok(!fetched.isError, textOf(fetched));
  assert.equal(reads[0].get("request_id"), "eq.event");
  assert.ok(!textOf(fetched).includes(marker));
  const detail = await setup.call("logs_get", { id: "record" });
  assert.ok(!detail.isError, textOf(detail));
  assert.equal(reads[1].get("id"), "eq.record");
  assert.equal(JSON.parse(textOf(detail)).data.request_body.color, "blue");
  assert.ok(!textOf(detail).includes(marker));
  const action = { id: "record", verdict: "confirmed", expected_verdict_at: null };
  const result = await setup.call("logs_verdict", action);
  assert.ok(!result.isError, textOf(result));
  assert.equal(writes[0].get("id"), "eq.record");
  assert.equal(writes[0].get("verdict_at"), "is.null");
  const saved = JSON.parse(textOf(result)).data;
  assert.equal(saved.verdict_by, "operator");
  assert.equal(saved.verdict, "confirmed");
  const conflict = await setup.call("logs_verdict", action);
  assert.equal(JSON.parse(textOf(conflict)).status, 409);
  const clear = await setup.call("logs_verdict", { ...action, verdict: null, expected_verdict_at: saved.verdict_at });
  assert.ok(!clear.isError, textOf(clear));
  assert.equal(writes[2].get("verdict_at"), "eq." + saved.verdict_at);
  const exported = await setup.call("logs_export", query);
  assert.ok(!exported.isError, textOf(exported));
  assert.match(JSON.parse(textOf(exported)).data.csv, /catalog\?sort=new/);
  assert.equal(reads[2].get("request_id"), "eq.event");
  assert.equal(reads[3].get("offset"), "1");
  assert.equal(reads[3].get("request_id"), "eq.event");
  const direct = new NextRequest("https://console.invalid/api/logs/export?request_id=event", { headers: { "x-session": marker } });
  assert.match(await (await csv(direct)).text(), /,' \+1,event/);
  active = false;
  invalidateAuthCache();
  const revoked = await setup.call("logs_list", query);
  assert.equal(JSON.parse(textOf(revoked)).status, 401);
  assert.equal(reads.length, 6);
});

test("两个 MCP 客户端经真实路由接口并发编辑，旧版本不能覆盖或清空已保存的路由", async t => {
  let routes: { id: string; app_id: string; path_prefix: string }[] = [];
  let inserts = 0;
  let deletes = 0;
  let reloads = 0;
  let ambiguous = false;
  mockStorage(t, (url, init) => {
    if (url.pathname === "/rest/v1/protected_apps") return list([{ id: "site" }]);
    assert.equal(url.pathname, "/rest/v1/app_routes");
    if (init?.method === "POST") {
      inserts++;
      routes.push(...JSON.parse(String(init.body)));
      if (ambiguous) return Response.json({ message: "写入回包中断" }, { status: 503 });
      return new Response(null, { status: 201 });
    }
    assert.equal(url.searchParams.get("app_id"), "eq.site");
    if (init?.method === "DELETE") {
      deletes++;
      const selection = url.searchParams.get("id") ?? "";
      const count = routes.length;
      routes = routes.filter(row => !selection.includes(row.id));
      if (ambiguous) return Response.json({ message: "删除回包中断" }, { status: 503 });
      return new Response(null, { status: 204, headers: { "content-range": "*/" + (count - routes.length) } });
    }
    return list(routes);
  }, () => true, () => { reloads++; });
  const first = await connect(t);
  const second = await connect(t);
  const app = { id: "site" };
  const route = { path_prefix: "/catalog", upstream_url: "https://upstream.invalid" };
  for (const setup of [first, second]) {
    assert.equal(JSON.parse(textOf(await setup.call("routes_list", app))).data.version, "empty");
  }
  const created = await first.call("routes_replace", { ...app, items: [route] });
  assert.ok(!created.isError, textOf(created));
  const version = JSON.parse(textOf(created)).data.version;
  assert.match(version, /^[a-f0-9]{64}$/);
  assert.equal(routes.length, 1);
  for (const items of [[], [{ ...route, path_prefix: "/other" }]]) {
    const rejected = await second.call("routes_replace", { ...app, items });
    assert.equal(JSON.parse(textOf(rejected)).status, 409);
  }
  assert.equal(routes[0].path_prefix, "/catalog");
  assert.deepEqual([inserts, deletes, reloads], [1, 0, 1]);
  assert.equal(JSON.parse(textOf(await second.call("routes_list", app))).data.version, version);
  ambiguous = true;
  const changed = await second.call("routes_replace", { ...app, items: [{ ...route, path_prefix: "/other" }] });
  assert.ok(!changed.isError, textOf(changed));
  assert.deepEqual(routes.map(row => row.path_prefix), ["/other"]);
  assert.deepEqual([inserts, deletes, reloads], [2, 1, 2]);
  ambiguous = false;
  const cleared = await second.call("routes_replace", { ...app, items: [] });
  assert.equal(JSON.parse(textOf(cleared)).data.version, "empty");
  assert.equal(routes.length, 0);
  assert.deepEqual([inserts, deletes, reloads], [2, 2, 3]);
});

test("仅清空站点的自定义字段时校验生效模式，切回默认模式后允许清除", async t => {
  const site = {
    id: "site", host_mode: "custom", custom_host: "host.invalid", real_ip_header: "custom",
    real_ip_custom_header: "x-client", tls_enabled: false, updated_at: "2026-01-01T00:00:00Z",
  };
  const updates: URLSearchParams[] = [];
  let reloads = 0;
  mockStorage(t, (url, init) => {
    assert.equal(url.pathname, "/rest/v1/protected_apps");
    if (init?.method === "PATCH") {
      updates.push(url.searchParams);
      Object.assign(site, JSON.parse(String(init.body)));
    }
    return list([site]);
  }, () => true, () => { reloads++; });
  const { call } = await connect(t);
  for (const [patch, hint] of [
    [{ custom_host: null }, /Host/],
    [{ real_ip_custom_header: null }, /IP/],
  ] as const) {
    const result = JSON.parse(textOf(await call("apps_update", { id: "site", ...patch })));
    assert.equal(result.status, 400);
    assert.match(result.error, hint);
  }
  assert.equal(updates.length, 0);
  assert.equal(reloads, 0);
  const clear = await call("apps_update", {
    id: "site", host_mode: "origin", custom_host: null, real_ip_header: "remote", real_ip_custom_header: null,
  });
  assert.ok(!clear.isError, textOf(clear));
  const version = site.updated_at;
  const valid = await call("apps_update", { id: "site", custom_host: null, real_ip_custom_header: null });
  assert.ok(!valid.isError, textOf(valid));
  assert.equal(updates[1].get("updated_at"), "eq." + version);
  assert.equal(reloads, 2);
});

test("路由替换撤销后立即刷新网关已读到的中间状态，中文前缀和重写结果与预览一致", async t => {
  invalidateAppRoutesCache();
  t.after(invalidateAppRoutesCache);
  const item = {
    path_prefix: "/商品", rewrite_prefix: "/库存", upstream_url: "https://upstream.invalid",
    priority: 0, enabled: true,
  };
  let rows = [{ ...item, app_id: "site", id: "old" }];
  let reloads = 0;
  let cachedTemporary = false;
  mockStorage(t, async (url, init) => {
    if (url.pathname === "/rest/v1/protected_apps") return list([{ id: "site" }]);
    assert.equal(url.pathname, "/rest/v1/app_routes");
    if (init?.method === "POST") {
      rows.push(...JSON.parse(String(init.body)));
      cachedTemporary = !!matchAppRoute(await loadAppRoutes("site"), "/new");
      return new Response(null, { status: 201 });
    }
    if (init?.method === "DELETE") {
      const ids = url.searchParams.get("id") ?? "";
      if (ids.includes("old")) return Response.json({ message: "暂时无法删除" }, { status: 400 });
      rows = rows.filter(row => !ids.includes(row.id));
      return new Response(null, { status: 204, headers: { "content-range": "*/1" } });
    }
    return list(rows);
  }, () => true, () => { reloads++; invalidateAppRoutesCache(); });
  const { call } = await connect(t);
  const failed = await call("routes_replace", { id: "site", items: [{ ...item, path_prefix: "/new" }] });
  assert.equal(JSON.parse(textOf(failed)).status, 500);
  assert.equal(cachedTemporary, true);
  assert.deepEqual(rows.map(r => r.id), ["old"]);
  assert.equal(reloads, 1);
  const cached = await loadAppRoutes("site");
  assert.equal(matchAppRoute(cached, "/new"), null);
  const rewritten = matchAppRoute(cached, "/%e5%95%86%e5%93%81/a%2fb");
  assert.equal(rewritten?.rewrittenPath, "/" + encodeURIComponent("库存") + "/a%2fb");
});

test("两个对话写入同时读取旧计数时，MCP 从真实历史接口得到两条消息且没有重复入库", async t => {
  const session = { id: "thread", title: "新会话", message_count: 0 };
  const messages: { role: string; content: string; session_id: string }[] = [];
  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  let reads = 0;
  mockStorage(t, async (url, init) => {
    if (url.pathname === "/rest/v1/chat_messages") {
      if (init?.method === "POST") {
        messages.push(JSON.parse(String(init.body)));
        return new Response(null, { status: 201 });
      }
      assert.equal(url.searchParams.get("session_id"), "eq.thread");
      return list(messages.slice().reverse());
    }
    assert.equal(url.pathname, "/rest/v1/chat_sessions");
    assert.equal(url.searchParams.get("id"), "eq.thread");
    if (init?.method === "PATCH") {
      const expected = url.searchParams.get("message_count");
      const matches = expected === null || expected === "eq." + session.message_count;
      if (matches) Object.assign(session, JSON.parse(String(init.body)));
      return new Response(null, { status: 204, headers: { "content-range": matches ? "*/1" : "*/0" } });
    }
    const snapshot = list([{ ...session }]);
    if (++reads === 2) release();
    await gate;
    return snapshot;
  });
  await Promise.all([appendMessage("thread", "user", "并发提问一"), appendMessage("thread", "user", "并发提问二")]);
  assert.equal(messages.length, 2);
  const { call } = await connect(t);
  const history = await call("chat_sessions_get", { id: "thread" });
  assert.ok(!history.isError, textOf(history));
  const saved = JSON.parse(textOf(history)).data;
  assert.deepEqual(saved.messages, messages);
  assert.equal(saved.message_count, 2);
  assert.equal(saved.title, "并发提问一");
});
