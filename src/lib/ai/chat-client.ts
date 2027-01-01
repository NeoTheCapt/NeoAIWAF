import type { Messages } from "../i18n/zh-CN";
import { consumeChat, validChatId } from "./chat-events";
import { applyChatEvent, isChatHistory, type ChangeRecord, type ChatMessage } from "./chat-message";

export interface SessionItem {
  id: string;
  title: string;
  message_count: number;
  updated_at?: string;
}

function validSessionList(items: unknown): items is SessionItem[] {
  if (!Array.isArray(items)) return false;
  const seen = new Set<string>();
  for (const item of items as unknown[]) {
    if (!item || typeof item !== "object" || !("id" in item) || !validChatId(item.id) || seen.has(item.id)
        || !("title" in item) || typeof item.title !== "string"
        || !("message_count" in item) || typeof item.message_count !== "number" || !Number.isSafeInteger(item.message_count)
        || item.message_count < 0 || ("updated_at" in item && typeof item.updated_at !== "string")) return false;
    seen.add(item.id);
  }
  return true;
}

interface Thread {
  // 首条请求收到 session 事件前，侧栏也可以切回这条对话。
  key: string;
  sessionId: string | null;
  messages: ChatMessage[];
  input: string;
  streaming: boolean;
  expired?: boolean;
}

interface Notices {
  error(message: string): void;
  success(message: string): void;
}

type RequestChat = (url: string, init?: RequestInit) => Promise<Response>;
type SelectionStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;
type Result<T> = { success: boolean; data?: T; error?: string };

const RECENT_THREADS = 12;
const sessionPath = (id: string) => `/api/chat/sessions/${encodeURIComponent(id)}`;

function pending(thread: Thread) {
  const confirmation = thread.messages.at(-1)?.confirmation;
  return confirmation && !confirmation.resolved ? confirmation : undefined;
}

function busy(thread: Thread) {
  return thread.streaming || thread.messages.some(m => m.changes?.some(c => c.rolling));
}

/** 仅由当前登录用户的布局持有。路由页面订阅快照，网络请求始终写回发起它的对话。 */
export class ChatClient {
  private readonly listeners = new Set<() => void>();
  private readonly threads = new Map<string, Thread>();
  private sequence = 0;
  private current = this.createThread();
  private history: SessionItem[] = [];
  private scope = new AbortController();
  private list?: AbortController;
  private selection?: AbortController;
  private deleting: string | null = null;
  private initialized = false;
  private snapshot = this.view();

  constructor(
    private readonly userId: string,
    private labels: Messages["chat"],
    private readonly notices: Notices,
    private readonly request: RequestChat = (url, init) => fetch(url, init),
    private readonly storage: () => SelectionStorage = () => window.sessionStorage,
  ) {}

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  getSnapshot = () => this.snapshot;

  setLabels(labels: Messages["chat"]) {
    this.labels = labels;
  }

  private view() {
    const current = this.current;
    const items = [...this.history];
    const listed = new Set(items.map(item => item.id));
    for (const thread of this.threads.values()) {
      if (!thread.messages.length && (!thread.input || thread === current)) continue;
      if (listed.has(thread.key)) continue;
      items.unshift({
        id: thread.key,
        title: (thread.messages[0]?.content || thread.input).slice(0, 40),
        message_count: thread.messages.length - Number(thread.streaming),
      });
    }
    const sessions = items.map(item => {
      const thread = this.threads.get(item.id);
      const streaming = thread && (thread.streaming || this.awaitingId(thread));
      return {
        ...item,
        streaming,
        pending: thread && !thread.streaming && !!pending(thread),
        draft: !!thread?.input,
        busy: thread && (streaming || busy(thread)),
      };
    });
    return {
      sessions, messages: current.messages, input: current.input, streaming: current.streaming || this.awaitingId(current),
      currentKey: current.key, sessionId: current.sessionId,
      selecting: !!this.selection, deleting: this.deleting,
      expired: current.expired, awaitingDecision: !!pending(current),
      canSend: !this.blocked() && !pending(current),
    };
  }

  private publish(messagesOnly = false) {
    this.snapshot = messagesOnly ? { ...this.snapshot, messages: this.current.messages } : this.view();
    for (const listener of this.listeners) listener();
  }

  private createThread(sessionId: string | null = null, messages: ChatMessage[] = []) {
    const key = sessionId ?? `draft:${++this.sequence}`;
    const thread: Thread = { key, sessionId, messages, input: "", streaming: false };
    this.threads.set(key, thread);
    return thread;
  }

  // 列表可能比新会话的首个 SSE 事件先返回。只对可能重叠的首条提问暂缓写入，
  // 等服务端返回 ID 才合并对话，不能仅凭相同内容将两条会话关联。
  private awaitingId(thread: Thread) {
    if (!thread.sessionId || thread.messages.length !== 1 || thread.messages[0].role !== "user") return false;
    for (const candidate of this.threads.values()) {
      if (!candidate.sessionId && candidate.streaming && candidate.messages[0]?.content === thread.messages[0].content) return true;
    }
    return false;
  }

  private blocked() {
    return this.current.streaming || this.awaitingId(this.current) || !!this.selection || this.deleting === this.current.key;
  }

  // 只保存本标签页、当前账号的会话 ID。正文、草稿和确认参数不写入浏览器存储。
  private remember(id: string | null) {
    try {
      const key = `neoaiwaf-chat:${this.userId}`;
      if (id) this.storage().setItem(key, id);
      else this.storage().removeItem(key);
    } catch { /* 禁用浏览器存储不影响站内切换 */ }
  }

  enter(preset?: { prompt: string; template?: string }) {
    const restore = !this.initialized && !preset;
    this.initialized = true;
    void this.loadSessions();
    if (preset) {
      this.newSession();
      void this.send(preset.prompt, preset.template);
    } else if (restore) {
      let id: string | null = null;
      try { id = this.storage().getItem(`neoaiwaf-chat:${this.userId}`); } catch { /* 仅使用内存 */ }
      if (validChatId(id)) void this.selectSession(id);
    }
  }

  /** 退出登录、切换账号或权限时，停止旧身份的请求。 */
  dispose() {
    this.scope.abort();
    this.list?.abort();
    this.selection?.abort();
    if (this.initialized) this.remember(null);
    this.scope = new AbortController();
    this.list = this.selection = undefined;
    this.initialized = false;
    this.deleting = null;
    this.history = [];
    this.threads.clear();
    this.current = this.createThread();
    this.snapshot = this.view();
  }

  private async loadSessions() {
    this.list?.abort();
    const controller = new AbortController();
    this.list = controller;
    try {
      const res = await this.request("/api/chat/sessions", { signal: controller.signal, cache: "no-store" });
      const json: Result<{ items: SessionItem[] }> = await res.json();
      if (controller.signal.aborted || !res.ok || !json.success || !validSessionList(json.data?.items)) return;
      const thread = this.current;
      const id = thread.sessionId;
      const wasListed = id && this.history.some(row => row.id === id);
      this.history = json.data.items;
      this.publish();
      // 列表只含最近 100 条。原会话不再出现时，先查详情，不能仅凭列表认定它已删除。
      if (id && wasListed && !this.history.some(row => row.id === id) && !busy(thread) && id !== this.deleting) {
        const detail = await this.request(sessionPath(id), { signal: controller.signal, cache: "no-store" });
        if (!controller.signal.aborted && detail.status === 404 && this.threads.get(id) === thread
          && !busy(thread) && id !== this.deleting) {
          this.expire(thread);
          this.publish();
        }
      }
    } catch { /* 会话列表暂不可用时保留本地对话 */ }
  }

  // 已经在输入下一条时，两份不同的草稿独立保留，避免静默丢失或拼在一起误发。
  private keepDraft(thread: Thread, extra: string, expired = false) {
    if (!extra || thread.input === extra) return;
    if (!thread.input) {
      thread.input = extra;
      return;
    }
    const draft = this.createThread();
    draft.input = extra;
    draft.expired = expired;
  }

  private expire(thread: Thread, unsent = "") {
    this.threads.delete(thread.key);
    this.history = this.history.filter(row => row.id !== thread.key);
    thread.key = `draft:${++this.sequence}`;
    thread.sessionId = null;
    thread.messages = [];
    this.keepDraft(thread, unsent, true);
    thread.expired = true;
    if (this.current === thread) this.remember(null);
    if (this.current === thread || thread.input) this.threads.set(thread.key, thread);
  }

  private activate(thread: Thread) {
    this.selection?.abort();
    this.selection = undefined;
    const prev = this.current;
    if (!prev.sessionId && !prev.input && !prev.messages.length) this.threads.delete(prev.key);
    this.current = thread;
    this.threads.delete(thread.key);
    this.threads.set(thread.key, thread);
    // 限制可重新从历史加载的缓存，保留草稿、待确认和进行中的操作。
    for (const [key, item] of this.threads) {
      if (this.threads.size <= RECENT_THREADS) break;
      if (item !== thread && !item.input && !pending(item) && !busy(item)) this.threads.delete(key);
    }
    this.remember(thread.sessionId);
    this.publish();
  }

  newSession() {
    this.activate(this.createThread());
  }

  async selectSession(id: string) {
    if (id === this.deleting) return;
    const existing = this.threads.get(id);
    if (existing) {
      this.activate(existing);
      return;
    }
    this.selection?.abort();
    const controller = new AbortController();
    this.selection = controller;
    this.publish();
    try {
      const res = await this.request(sessionPath(id), {
        signal: controller.signal, cache: "no-store",
      });
      const json: Result<unknown> = await res.json();
      if (controller.signal.aborted) return;
      if (!res.ok || !json.success || !json.data) {
        if (res.status === 404) {
          if (!this.current.sessionId) this.remember(null);
          this.history = this.history.filter(row => row.id !== id);
        }
        throw new Error(json.error || this.labels.sessionLoadFailed);
      }
      if (!isChatHistory(json.data, id)) throw new Error(this.labels.sessionLoadFailed);
      const messages = json.data.messages.map(({ role, content }) => ({ role, content }));
      this.activate(this.threads.get(id) ?? this.createThread(id, messages));
    } catch (err) {
      if (!controller.signal.aborted) this.notices.error(err instanceof Error ? err.message : this.labels.sessionLoadFailed);
    } finally {
      if (this.selection === controller) {
        this.selection = undefined;
        this.publish();
      }
    }
  }

  setInput(value: string) {
    this.current.input = value;
    this.publish();
  }

  async send(text = this.current.input, template?: string) {
    const content = text.trim();
    const thread = this.current;
    if (!content || this.blocked() || pending(thread)) return;
    thread.expired = false;
    thread.input = "";
    thread.messages = [...thread.messages, { role: "user", content }, { role: "assistant", content: "" }];
    await this.stream(thread, { message: content, template });
  }

  async confirm(approved: boolean) {
    const confirmation = pending(this.current);
    if (this.blocked() || !confirmation) return;
    await this.stream(this.current, { confirmation_id: confirmation.id, approved });
  }

  private async stream(
    thread: Thread,
    payload: { message: string; template?: string } | { confirmation_id: string; approved: boolean },
  ) {
    const { signal } = this.scope;
    const isConfirmation = "confirmation_id" in payload;
    const patch = (update: (message: ChatMessage) => ChatMessage) => {
      const last = thread.messages.at(-1);
      if (signal.aborted || last?.role !== "assistant") return;
      thread.messages = [...thread.messages.slice(0, -1), update(last)];
      // 流式增量只改变正文。后台会话不触发当前页面的 Markdown 重绘。
      if (thread === this.current) this.publish(true);
    };

    thread.streaming = true;
    this.publish();
    try {
      const response = await this.request(isConfirmation ? "/api/chat/confirm" : "/api/chat", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ...payload, session_id: thread.sessionId ?? undefined }),
        signal,
      });
      if (signal.aborted) return;
      if (!isConfirmation && thread.sessionId && response.status === 404) {
        // 不把原本依赖历史上下文的追问自动发到一个新会话。
        this.expire(thread, payload.message);
        return;
      }
      if (isConfirmation && (response.ok || response.status === 404 || response.status === 409)) {
        patch(m => m.confirmation ? {
          ...m, error: undefined,
          confirmation: {
            ...m.confirmation,
            resolved: !response.ok ? "unavailable" : payload.approved ? "submitted" : "rejected",
          },
        } : m);
      }
      await consumeChat(response, event => {
        if (event.type === "session") {
          if (thread.sessionId) return;
          // 有时用户先从历史列表打开了刚创建的会话，流里的 ID 稍后才到。
          const opened = this.threads.get(event.session_id);
          if (opened) {
            if (opened === this.current) {
              const previous = thread.input;
              thread.input = opened.input;
              this.keepDraft(thread, previous);
              this.current = thread;
            } else {
              this.keepDraft(thread, opened.input);
            }
          }
          this.threads.delete(thread.key);
          thread.sessionId = event.session_id;
          thread.key = event.session_id;
          this.threads.set(thread.key, thread);
          if (this.current === thread) this.remember(thread.sessionId);
          this.publish();
        } else {
          patch(m => applyChatEvent(m, event, this.labels.confirmFallback));
        }
      }, this.labels.interrupted, signal, thread.sessionId);
    } catch (err) {
      if (signal.aborted) return;
      patch(m => ({
        ...m,
        error: err instanceof Error ? err.message : this.labels.answerFailed,
        activities: m.activities?.map(a => a.status === "running" ? { ...a, status: "error" } : a),
      }));
    } finally {
      if (!signal.aborted) {
        thread.streaming = false;
        this.publish();
        void this.loadSessions();
      }
    }
  }

  async removeSession(id: string) {
    const thread = this.threads.get(id);
    if (this.deleting || this.selection || (thread && (busy(thread) || this.awaitingId(thread)))) return;
    const { signal } = this.scope;
    this.deleting = id;
    this.publish();
    try {
      if (!thread || thread.sessionId) {
        const res = await this.request(sessionPath(id), { method: "DELETE", signal });
        const json: Result<unknown> = await res.json();
        if (res.status !== 404 && (!res.ok || !json.success)) throw new Error(json.error || this.labels.opFailed);
      }
      if (signal.aborted) return;
      this.threads.delete(id);
      this.history = this.history.filter(row => row.id !== id);
      if (this.current.key === id) this.newSession();
      this.notices.success(this.labels.sessionDeleted);
      void this.loadSessions();
    } catch (err) {
      if (!signal.aborted) this.notices.error(err instanceof Error ? err.message : this.labels.opFailed);
    } finally {
      if (!signal.aborted) {
        this.deleting = null;
        this.publish();
      }
    }
  }

  async rollback(changeId: string) {
    const thread = this.current;
    const change = thread.messages.flatMap(m => m.changes ?? []).find(c => c.changeId === changeId);
    if (!change?.canRollback || change.rolledBack || change.rolling || thread.key === this.deleting) return;
    const { signal } = this.scope;
    const update = (patch: Partial<ChangeRecord>) => {
      thread.messages = thread.messages.map(m => !m.changes ? m : {
        ...m, changes: m.changes.map(c => c.changeId === changeId ? { ...c, ...patch } : c),
      });
      this.publish();
    };
    update({ rolling: true });
    try {
      const res = await this.request(`/api/changes/${encodeURIComponent(changeId)}/rollback`, { method: "POST", signal });
      const json: Result<unknown> = await res.json();
      if (signal.aborted) return;
      if (!res.ok || !json.success) throw new Error(json.error || this.labels.rollbackFailed);
      update({ rolling: false, rolledBack: true });
      this.notices.success(this.labels.rolledBackToast);
    } catch (err) {
      if (signal.aborted) return;
      this.notices.error(err instanceof Error ? err.message : this.labels.rollbackFailed);
      update({ rolling: false });
    }
  }
}
