import assert from "node:assert/strict";
import { setImmediate as flush } from "node:timers/promises";
import { test } from "node:test";
import { ChatClient } from "../src/lib/ai/chat-client";
import type { ChatEvent } from "../src/lib/ai/chat-events";
import { zhCN } from "../src/lib/i18n/zh-CN";

function deferred() {
  let resolve!: (response: Response) => void;
  const promise = new Promise<Response>(done => { resolve = done; });
  return { promise, resolve };
}

const ok = (data: unknown) => Response.json({ success: true, data });
const detail = (content: string) => ok({ messages: [{ role: "assistant", content }] });
const gone = () => Response.json({ success: false, error: "已过期" }, { status: 404 });
const session = (id: string): ChatEvent => ({ type: "session", session_id: id });
const delta = (content: string): ChatEvent => ({ type: "delta", content });

function stream(body: BodyInit | null | undefined, signal?: AbortSignal | null) {
  let writer!: ReadableStreamDefaultController<Uint8Array>;
  const response = new Response(new ReadableStream<Uint8Array>({ start(controller) { writer = controller; } }));
  const push = (...events: ChatEvent[]) => {
    for (const event of events) writer.enqueue(new TextEncoder().encode(`data: ${JSON.stringify(event)}\n\n`));
  };
  const end = (...events: ChatEvent[]) => {
    push(...events, { type: "done" });
    writer.close();
  };
  return { response, push, end, signal, body: JSON.parse(String(body)) as Record<string, unknown> };
}

function fixture(memory = new Map<string, string>(), userId = "user-a") {
  const streams: ReturnType<typeof stream>[] = [];
  const requests: string[] = [];
  const errors: string[] = [];
  const replies = new Map<string, () => Response | Promise<Response>>();
  const notices = { error: (message: string) => errors.push(message), success: () => {} };
  const client = new ChatClient(userId, zhCN.chat, notices, async (path, init) => {
    const method = init?.method ?? "GET";
    const key = `${method} ${path}`;
    requests.push(key);
    const reply = replies.get(key);
    if (reply) return reply();
    if (key === "GET /api/chat/sessions") return ok({ items: [] });
    if (key === "POST /api/chat" || key === "POST /api/chat/confirm") {
      const next = stream(init?.body, init?.signal);
      streams.push(next);
      return next.response;
    }
    throw new Error("意外请求 " + key);
  }, () => ({
    getItem: key => memory.get(key) ?? null,
    setItem: (key, value) => memory.set(key, value),
    removeItem: key => memory.delete(key),
  }));
  return { client, state: client.getSnapshot, streams, requests, replies, errors, memory };
}

test("离开聊天页时保留未返回 ID 的请求，回来后继续显示工具、增量和草稿并沿用会话", async () => {
  const { client, state, streams, requests, memory } = fixture();
  let renders = 0;
  const leave = client.subscribe(() => { renders++; });
  client.enter();
  const sending = client.send("查询统计");
  client.setInput("继续分析");
  leave();
  const before = renders;
  streams[0].push(session("one"), { type: "tool", name: "get_stats", status: "running" }, delta("上半段"));
  await flush();
  assert.equal(renders, before);
  assert.equal(streams[0].signal?.aborted, false);
  const unsubscribe = client.subscribe(() => { renders++; });
  client.enter();
  assert.equal(state().sessionId, "one");
  assert.equal(state().input, "继续分析");
  assert.equal(state().streaming, true);
  assert.equal(state().messages.at(-1)?.content, "上半段");
  assert.equal(state().messages.at(-1)?.activities?.[0].status, "running");
  await client.send();
  assert.equal(streams.length, 1);
  streams[0].end({ type: "tool", name: "get_stats", status: "done" }, delta("下半段"));
  await sending;
  assert.equal(state().messages.at(-1)?.content, "上半段下半段");
  assert.equal(state().messages.at(-1)?.activities?.[0].status, "done");
  assert.equal(state().streaming, false);
  const follow = client.send();
  assert.deepEqual(streams[1].body, { session_id: "one", message: "继续分析" });
  unsubscribe();
  streams[1].end(session("one"), delta("完成"));
  await follow;
  client.enter();
  assert.equal(state().messages.length, 4);
  assert.equal(state().messages.at(-1)?.content, "完成");
  assert.ok(!requests.includes("GET /api/chat/sessions/one"));
  assert.deepEqual([...memory.values()], ["one"]);
});

test("新建和切换对话不取消原请求，迟到的 ID、内容和结束事件只更新对应会话", async () => {
  const { client, streams, state, memory } = fixture();
  client.enter();
  const first = client.send("任务甲");
  const provisional = state().currentKey;
  client.setInput("甲的草稿");
  client.newSession();
  const second = client.send("任务乙");
  streams[1].push(session("b"), delta("乙"));
  await flush();
  assert.ok(state().sessions.find(s => s.id === provisional)?.streaming);
  await client.selectSession(provisional);
  assert.equal(state().input, "甲的草稿");
  await client.selectSession("b");
  streams[0].end(session("a"), delta("甲完成"));
  await first;
  assert.equal(state().sessionId, "b");
  assert.equal(state().messages.at(-1)?.content, "乙");
  assert.equal(state().streaming, true);
  assert.deepEqual([...memory.values()], ["b"]);
  streams[1].end(delta("完成"));
  await second;
  await client.selectSession("a");
  assert.equal(state().input, "甲的草稿");
  assert.equal(state().messages.at(-1)?.content, "甲完成");
  await client.selectSession("b");
  assert.equal(state().messages.at(-1)?.content, "乙完成");
  assert.equal(state().input, "");
});

test("日志移交和审计模板新开独立对话，保留原会话与未发送草稿", async () => {
  const { client, state, streams, memory } = fixture();
  client.enter();
  client.setInput("原有草稿");
  const original = state().currentKey;
  client.enter({ prompt: "分析日志" });
  streams[0].push(session("logs"), delta("处理中"));
  await flush();
  client.enter({ prompt: "生成审计报告", template: "audit" });
  assert.deepEqual(streams[0].body, { message: "分析日志" });
  assert.deepEqual(streams[1].body, { message: "生成审计报告", template: "audit" });
  client.enter();
  streams[1].end(session("audit"), delta("审计结果"));
  streams[0].end(delta("，得到结论"));
  await flush();
  assert.equal(streams.length, 2);
  assert.equal(state().sessionId, "audit");
  await client.selectSession("logs");
  assert.equal(state().messages.at(-1)?.content, "处理中，得到结论");
  await client.selectSession(original);
  assert.equal(state().input, "原有草稿");
  assert.equal(memory.size, 0);
});

test("历史加载乱序和显式新建均不会覆盖当前对话，离页中的历史加载仍可完成", async () => {
  const { client, state, replies, errors } = fixture();
  client.enter();
  const slow = deferred();
  replies.set("GET /api/chat/sessions/slow", () => slow.promise);
  replies.set("GET /api/chat/sessions/fast", () => detail("新结果"));
  const a = client.selectSession("slow");
  await client.selectSession("fast");
  slow.resolve(detail("旧结果"));
  await a;
  assert.equal(state().sessionId, "fast");
  assert.equal(state().messages[0].content, "新结果");
  const loading = deferred();
  replies.set("GET /api/chat/sessions/old", () => loading.promise);
  const b = client.selectSession("old");
  client.newSession();
  loading.resolve(detail("过期结果"));
  await b;
  assert.equal(state().sessionId, null);
  assert.equal(state().selecting, false);
  const pending = deferred();
  replies.set("GET /api/chat/sessions/pending", () => pending.promise);
  const c = client.selectSession("pending");
  client.enter();
  assert.equal(state().selecting, true);
  pending.resolve(detail("详情"));
  await c;
  assert.equal(state().sessionId, "pending");
  assert.equal(state().messages[0].content, "详情");
  assert.deepEqual(errors, []);
});

const confirmation: ChatEvent = {
  type: "confirmation_required", confirmation_id: "review", tool: "update_setting",
  summary: "更新设置", args: {},
};

test("待确认、确认流和回滚均绑定原对话，反复进出或点击只执行一次", async () => {
  const { client, state, streams, requests, replies } = fixture();
  client.enter();
  const send = client.send("调整设置");
  streams[0].end(session("review-session"), confirmation);
  await send;
  client.newSession();
  assert.equal(state().sessions.find(s => s.id === "review-session")?.pending, true);
  await client.selectSession("review-session");
  assert.equal(state().messages.at(-1)?.confirmation?.id, "review");
  assert.equal(state().canSend, false);
  client.setInput("后续问题");
  const applying = client.confirm(true);
  await client.confirm(true);
  client.newSession();
  const other = client.send("其他问题");
  streams[2].end(session("other"), delta("其他回复"));
  await other;
  streams[1].end({ type: "change_applied", change_id: "change", summary: "已更新" }, delta("已完成"));
  await applying;
  assert.deepEqual(streams[1].body, { confirmation_id: "review", approved: true, session_id: "review-session" });
  assert.equal(state().messages.at(-1)?.content, "其他回复");
  assert.equal(state().messages.at(-1)?.changes, undefined);
  await client.selectSession("review-session");
  assert.equal(state().messages.at(-1)?.confirmation?.resolved, "approved");
  assert.equal(state().messages.at(-1)?.changes?.[0].changeId, "change");
  assert.equal(state().input, "后续问题");
  assert.equal(state().canSend, true);
  await client.confirm(false);
  assert.equal(requests.filter(s => s === "POST /api/chat/confirm").length, 1);
  const rolling = deferred();
  replies.set("POST /api/changes/change/rollback", () => rolling.promise);
  const rollback = client.rollback("change");
  await client.rollback("change");
  await client.selectSession("other");
  rolling.resolve(ok({}));
  await rollback;
  assert.equal(state().sessionId, "other");
  await client.selectSession("review-session");
  assert.equal(state().messages.at(-1)?.changes?.[0].rolledBack, true);
  await client.rollback("change");
  assert.equal(requests.filter(s => s === "POST /api/changes/change/rollback").length, 1);
});

test("过期确认解除发送限制，后台出错时保留已收到的回复和错误提示", async () => {
  const { client, state, streams, replies } = fixture();
  const send = client.send("调整");
  streams[0].end(session("item"), confirmation);
  await send;
  replies.set("POST /api/chat/confirm", gone);
  await client.confirm(false);
  assert.equal(state().messages.at(-1)?.confirmation?.resolved, "unavailable");
  assert.equal(state().canSend, true);
  const follow = client.send("后续");
  client.newSession();
  streams[1].push(delta("部分答案"), { type: "error", message: "生成失败" });
  await follow;
  assert.deepEqual(state().messages, []);
  await client.selectSession("item");
  assert.equal(state().messages.at(-1)?.content, "部分答案");
  assert.equal(state().messages.at(-1)?.error, "生成失败");
  assert.equal(state().streaming, false);
});

test("会话按账号和标签页恢复，只记 ID，删除和过期后不再自动打开", async () => {
  const { client, streams, memory } = fixture();
  client.enter();
  const sending = client.send("消息");
  streams[0].end(session("active"), delta("答案"));
  await sending;
  client.setInput("不存储的草稿");
  assert.deepEqual([...memory.values()], ["active"]);
  const another = fixture(memory, "user-b");
  another.client.enter();
  assert.deepEqual(another.requests, ["GET /api/chat/sessions"]);
  const restored = fixture(memory);
  restored.replies.set("GET /api/chat/sessions/active", () => detail("恢复的答案"));
  restored.client.enter();
  await flush();
  assert.equal(restored.state().messages[0].content, "恢复的答案");
  assert.equal(restored.state().input, "");
  assert.equal(restored.state().sessionId, "active");
  const expired = fixture(new Map(memory));
  expired.replies.set("GET /api/chat/sessions/active", gone);
  expired.client.enter();
  await flush();
  assert.equal(expired.memory.size, 0);
  assert.equal(expired.state().sessionId, null);
  restored.replies.set("DELETE /api/chat/sessions/active", () => ok({ deleted: true }));
  await restored.client.removeSession("active");
  assert.equal(restored.state().sessionId, null);
  assert.deepEqual(restored.state().messages, []);
  assert.equal(memory.size, 0);
});

test("正在回复时禁止删除，删除结果不重置用户后来打开的其他会话", async () => {
  const { client, state, streams, requests, replies } = fixture();
  client.enter();
  const sending = client.send("问题");
  streams[0].push(session("active"));
  await flush();
  await client.removeSession("active");
  assert.ok(!requests.includes("DELETE /api/chat/sessions/active"));
  streams[0].end(delta("回复"));
  await sending;
  const pending = deferred();
  replies.set("DELETE /api/chat/sessions/active", () => pending.promise);
  const removing = client.removeSession("active");
  assert.equal(state().canSend, false);
  client.newSession();
  const next = client.send("新会话");
  streams[1].end(session("new"), delta("新回复"));
  await next;
  pending.resolve(ok({ deleted: true }));
  await removing;
  assert.equal(state().sessionId, "new");
  assert.equal(state().messages.at(-1)?.content, "新回复");
  assert.ok(!state().sessions.some(s => s.id === "active"));
});

test("账号退出中止所有未完成的流，不允许迟到事件恢复旧消息或修改会话标记", async () => {
  const { client, state, streams, memory } = fixture();
  client.enter();
  const a = client.send("一");
  client.newSession();
  const b = client.send("二");
  await flush();
  // 消息进入传输缓冲区后立即退出。已排队的数据不能写回，未读完的流必须关闭。
  for (const reply of streams) reply.push(session("late"), delta("晚到消息"));
  client.dispose();
  await Promise.all([a, b]);
  for (const reply of streams) {
    assert.equal(reply.signal?.aborted, true);
    assert.equal(reply.response.body?.locked, false);
    assert.throws(() => reply.push(delta("继续输出")), { code: "ERR_INVALID_STATE" });
  }
  assert.deepEqual(state().messages, []);
  assert.deepEqual(state().sessions, []);
  assert.equal(memory.size, 0);
});

test("列表中看不到的会话先复查详情，服务端确认删除时清除旧内容并保留草稿", async () => {
  const { client, state, streams, memory, replies } = fixture();
  const listed = () => ok({ items: [{ id: "known", title: "测试", message_count: 2 }] });
  const unlisted = () => ok({ items: [] });
  replies.set("GET /api/chat/sessions", listed);
  replies.set("GET /api/chat/sessions/known", () => detail("原内容"));
  client.enter();
  await client.selectSession("known");
  client.setInput("还没发出去");
  replies.set("GET /api/chat/sessions", unlisted);
  client.enter();
  await flush();
  assert.equal(state().sessionId, "known");
  assert.equal(state().messages[0].content, "原内容");
  replies.set("GET /api/chat/sessions", listed);
  client.enter();
  await flush();
  replies.set("GET /api/chat/sessions", unlisted);
  replies.set("GET /api/chat/sessions/known", gone);
  client.enter();
  await flush();
  assert.equal(state().expired, true);
  assert.equal(state().sessionId, null);
  assert.equal(memory.size, 0);
  assert.equal(state().input, "还没发出去");
  assert.deepEqual(state().messages, []);
  assert.equal(streams.length, 0);
  const next = client.send();
  assert.deepEqual(streams[0].body, { message: "还没发出去" });
  streams[0].end(session("fresh"), delta("新回答"));
  await next;
  assert.equal(state().expired, false);
});

test("追问时发现会话过期只退回草稿，不自动向新会话重发", async () => {
  const { client, replies, requests, state, memory } = fixture();
  client.enter();
  replies.set("GET /api/chat/sessions/expired", () => detail("之前的回复"));
  replies.set("POST /api/chat", gone);
  await client.selectSession("expired");
  await client.send("继续刚才的工作");
  await flush();
  assert.equal(state().expired, true);
  assert.equal(state().input, "继续刚才的工作");
  assert.equal(state().sessionId, null);
  assert.equal(state().streaming, false);
  assert.equal(memory.size, 0);
  assert.equal(requests.filter(req => req === "POST /api/chat").length, 1);
});

test("历史列表先于首条流式 ID 返回时，打开同一个会话仍能接续该流", async () => {
  const { client, replies, state, streams } = fixture();
  client.enter();
  const task = client.send("先发消息");
  replies.set("GET /api/chat/sessions/linked", () => detail("刚刚写入的历史记录"));
  await client.selectSession("linked");
  client.setInput("下一句话");
  streams[0].push(session("linked"), delta("最新回复"));
  await flush();
  assert.equal(state().input, "下一句话");
  assert.equal(state().streaming, true);
  streams[0].end(delta("结束"));
  await task;
  assert.equal(state().messages.at(-1)?.content, "最新回复结束");
  assert.equal(state().sessions.filter(row => row.id === "linked").length, 1);
});

test("浏览器拒绝存储时仍可在页面间保留会话，失败的会话列表请求不覆盖消息", async () => {
  const errors: string[] = [];
  const reply = stream("{}", null);
  const chat = new ChatClient("user-a", zhCN.chat,
    { error: message => errors.push(message), success: () => {} },
    async (path) => {
      if (path === "/api/chat") return reply.response;
      throw new Error("会话列表暂不可用");
    },
    () => { throw new Error("本地存储被禁用"); },
  );
  chat.enter();
  const send = chat.send("保留消息");
  reply.end(session("local"), delta("已完成"));
  await send;
  chat.setInput("我的草稿");
  chat.enter();
  await flush();
  assert.equal(chat.getSnapshot().sessionId, "local");
  assert.equal(chat.getSnapshot().input, "我的草稿");
  assert.equal(chat.getSnapshot().messages.at(-1)?.content, "已完成");
  assert.deepEqual(errors, []);
});

test("旧账号已保存的会话标记在退出时清理，旧的列表和详情回包不能写回", async () => {
  const { client, state, replies, memory } = fixture();
  const list = deferred();
  const lookup = deferred();
  replies.set("GET /api/chat/sessions", () => list.promise);
  replies.set("GET /api/chat/sessions/active", () => detail("已有会话"));
  replies.set("GET /api/chat/sessions/loading", () => lookup.promise);
  client.enter();
  await client.selectSession("active");
  assert.equal(memory.size, 1);
  const pending = client.selectSession("loading");
  client.dispose();
  list.resolve(ok({ items: [{ id: "late", title: "迟到的列表", message_count: 1 }] }));
  lookup.resolve(detail("迟到的内容"));
  await pending;
  await flush();
  assert.equal(memory.size, 0);
  assert.equal(state().sessionId, null);
  assert.deepEqual(state().sessions, []);
  assert.deepEqual(state().messages, []);
});

test("损坏的操作确认不能留下无法处理的卡片，也不应阻断后续追问", async () => {
  const { client, state, streams } = fixture();
  client.enter();
  const first = client.send("变更请求");
  streams[0].end(session("chat"), {
    type: "confirmation_required", confirmation_id: " ", tool: "update_setting", summary: "无效", args: {},
  });
  await first;
  assert.equal(state().canSend, true);
  assert.equal(state().messages.at(-1)?.error, zhCN.chat.interrupted);
  assert.equal(state().messages.at(-1)?.confirmation, undefined);
  const follow = client.send("继续讨论");
  assert.equal(streams[1].body.session_id, "chat");
  streams[1].end(delta("收到"));
  await follow;
});

test("浏览大量历史会话时保留前台草稿、后台回复和未处理的确认", async () => {
  const { client, state, streams, replies, requests } = fixture();
  client.enter();
  const pending = client.send("等待用户确认");
  streams[0].end(session("confirm"), confirmation);
  await pending;
  client.newSession();
  const ongoing = client.send("长回复");
  streams[1].push(session("running"), delta("第一段"));
  await flush();
  client.newSession();
  client.setInput("我的草稿");
  const draft = state().currentKey;
  for (let i = 0; i < 20; i++) {
    replies.set("GET /api/chat/sessions/past-" + i, () => detail("历史记录 " + i));
    await client.selectSession("past-" + i);
  }
  await client.selectSession("confirm");
  assert.equal(state().messages.at(-1)?.confirmation?.id, "review");
  await client.selectSession(draft);
  assert.equal(state().input, "我的草稿");
  await client.selectSession("running");
  assert.equal(state().messages.at(-1)?.content, "第一段");
  assert.equal(state().streaming, true);
  streams[1].end(delta("第二段"));
  await ongoing;
  assert.equal(state().messages.at(-1)?.content, "第一段第二段");
  assert.ok(!requests.includes("GET /api/chat/sessions/running"));
  assert.ok(!requests.includes("GET /api/chat/sessions/confirm"));
});

test("首条请求尚未发回 ID 时重新打开同一条用户消息，不允许重复发送或删除正在生成的会话", async () => {
  const { client, streams, replies, requests, state } = fixture();
  const task = client.send("首条问题");
  replies.set("GET /api/chat/sessions/new-id", () => ok({ messages: [{ role: "user", content: "首条问题" }] }));
  await client.selectSession("new-id");
  assert.equal(state().canSend, false);
  assert.equal(state().sessions.find(row => row.id === "new-id")?.busy, true);
  client.setInput("第二个问题");
  await client.removeSession("new-id");
  assert.ok(!requests.includes("DELETE /api/chat/sessions/new-id"));
  streams[0].end(session("new-id"), delta("第一条答案"));
  await task;
  assert.equal(state().input, "第二个问题");
  assert.equal(state().messages.at(-1)?.content, "第一条答案");
  assert.equal(state().canSend, true);
});

test("会话 ID 错位时不把其他会话的回复附在当前消息后面", async () => {
  const { client, streams, replies, state } = fixture();
  replies.set("GET /api/chat/sessions/first", () => detail("第一段"));
  await client.selectSession("first");
  const sending = client.send("继续");
  streams[0].end(session("another"), delta("其他对话的回复"));
  await sending;
  assert.equal(state().sessionId, "first");
  assert.equal(state().messages.at(-1)?.error, zhCN.chat.interrupted);
  assert.equal(state().messages.at(-1)?.content, "");
});

test("确认数据流在结束事件前中断，不留下会阻止后续追问的未完成卡片", async () => {
  const { client, replies, state } = fixture();
  replies.set("POST /api/chat", () => new Response([session("thread"), confirmation]
    .map(item => "data: " + JSON.stringify(item) + "\n\n").join("")));
  await client.send("改配置");
  assert.equal(state().messages.at(-1)?.error, zhCN.chat.interrupted);
  assert.equal(state().awaitingDecision, false);
  assert.equal(state().canSend, true);
});

test("请求返回过期时用户已经开始下一份草稿，保留两段输入且不合并发送", async () => {
  const { client, replies, requests, state } = fixture();
  const waiting = deferred();
  replies.set("GET /api/chat/sessions/old", () => detail("之前的回复"));
  replies.set("POST /api/chat", () => waiting.promise);
  await client.selectSession("old");
  const task = client.send("基于上下文的追问");
  client.setInput("未发出的新草稿");
  waiting.resolve(gone());
  await task;
  assert.equal(state().input, "未发出的新草稿");
  const other = state().sessions.find(row => row.draft && row.title === "基于上下文的追问");
  assert.ok(other);
  await client.selectSession(other.id);
  assert.equal(state().input, "基于上下文的追问");
  assert.equal(state().expired, true);
  assert.equal(requests.filter(r => r === "POST /api/chat").length, 1);
});

test("历史条目和在途请求合并时保留两边的不同草稿，当前输入不被后台覆盖", async () => {
  const { client, streams, replies, state } = fixture();
  const sending = client.send("第一条提问");
  client.setInput("之前的草稿");
  replies.set("GET /api/chat/sessions/saved", () => ok({ messages: [{ role: "user", content: "第一条提问" }] }));
  await client.selectSession("saved");
  client.setInput("当前输入");
  streams[0].end(session("saved"), delta("答案"));
  await sending;
  assert.equal(state().input, "当前输入");
  assert.equal(state().sessionId, "saved");
  const other = state().sessions.find(row => row.draft && row.title === "之前的草稿");
  assert.ok(other);
  await client.selectSession(other.id);
  assert.equal(state().input, "之前的草稿");
  assert.equal(state().sessionId, null);
});

test("历史列表结构损坏或条目重复时继续保留当前对话和原列表", async () => {
  const { client, state, replies } = fixture();
  const good = { id: "record", message_count: 2, title: "已有对话" };
  const items: unknown[] = [[good], null, [null], [good, good], [{ ...good, title: {} }]];
  replies.set("GET /api/chat/sessions", () => ok({ items: items.shift() }));
  while (items.length) {
    client.enter();
    await flush();
    client.setInput("编辑中");
    assert.equal(state().input, "编辑中");
    assert.deepEqual(state().sessions.map(r => r.id), ["record"]);
  }
});

test("打开错误会话或历史消息格式异常时不替换页面，不清除原草稿", async () => {
  const { client, replies, state, errors } = fixture();
  const row = { role: "assistant", content: "历史正文" };
  const details = [
    { id: "another", messages: [row] },
    { id: "chosen", messages: [{ ...row, session_id: "another" }] },
    { id: "chosen", messages: [{ ...row, content: { text: "错误内容" } }] },
    { id: "chosen", messages: [{ ...row, role: "other" }] },
  ];
  client.setInput("原来的草稿");
  for (const item of details) {
    replies.set("GET /api/chat/sessions/chosen", () => ok(item));
    await client.selectSession("chosen");
    assert.equal(state().sessionId, null);
    assert.equal(state().input, "原来的草稿");
    assert.equal(state().selecting, false);
    assert.deepEqual(state().messages, []);
  }
  assert.equal(errors.length, details.length);
});
