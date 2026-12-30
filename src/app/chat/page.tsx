"use client";

import { Suspense, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  Send,
  Bot,
  User,
  RotateCcw,
  Wrench,
  ShieldAlert,
  Check,
  X,
  Undo2,
  Loader2,
  History,
  Trash2,
  MessageSquarePlus,
} from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/waf/page-header";
import { Markdown } from "@/components/waf/markdown";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { consumeChat, type ChatEvent } from "@/lib/ai/chat-events";
import { cn } from "@/lib/utils";
import { useAuth } from "@/lib/auth/client";
import { useAiGeneration } from "@/app/use-ai-generation";
import { useI18n } from "@/lib/i18n";

interface ToolActivity {
  name: string;
  status: "running" | "done" | "error";
}

interface ConfirmationRequest {
  id: string;
  tool: string;
  summary: string;
  args: Record<string, unknown>;
  resolved?: "submitted" | "approved" | "rejected";
}

interface ChangeRecord {
  changeId: string;
  canRollback: boolean;
  summary: string;
  rolledBack?: boolean;
  rolling?: boolean;
}

interface Message {
  role: "user" | "assistant";
  content: string;
  activities?: ToolActivity[];
  confirmation?: ConfirmationRequest;
  changes?: ChangeRecord[];
}

interface SessionItem {
  id: string;
  title: string;
  message_count: number;
  updated_at: string;
}

/** prompt 快捷模板（含 AI 安全审计）；prompt 为发给 LLM 的指令，固定中文 */
const PROMPT_TEMPLATES = [
  {
    key: "audit",
    prompt:
      "请生成最近 24 小时的安全审计报告：先用工具获取统计与日志样本，分析攻击总量与趋势、攻击类型分布、TOP 来源 IP 与目标 URI、高危事件样本与对应规则命中情况，评估引擎检测有效性，最后给出按优先级排序的加固建议。用 markdown 结构化输出完整报告。",
  },
  {
    key: "fp",
    prompt:
      "请分析最近的拦截日志，找出疑似误报的记录（如正常业务参数被规则命中），说明命中规则与原因，并给出压制误报的规则修改建议。",
  },
  {
    key: "situation",
    prompt: "当前平台的攻击态势如何？请查询统计数据与近期日志，总结主要攻击类型、来源与趋势，并给出防护建议。",
  },
  {
    key: "secrule",
    prompt: "帮我编写一条 SecRule：拦截请求参数中包含 ../ 路径穿越序列的攻击，要求对 URL 编码做解码转换后再匹配，命中记 5 分异常分。",
  },
] as const;

function ChatPageInner() {
  const { t, fmt } = useI18n();
  const { profile } = useAuth();
  const isAdmin = !!profile && profile.role === "admin";
  const generation = useAiGeneration();
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [streaming, setStreaming] = useState(false);
  const [sessions, setSessions] = useState<SessionItem[]>([]);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [sessionSheetOpen, setSessionSheetOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<SessionItem | null>(null);
  const [deleting, setDeleting] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  const abortRef = useRef<AbortController | null>(null);
  const listRef = useRef<AbortController | null>(null);
  const [selecting, setSelecting] = useState(false);
  const searchParams = useSearchParams();
  const autoSentRef = useRef(false);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  async function loadSessions() {
    listRef.current?.abort();
    const controller = new AbortController();
    listRef.current = controller;
    try {
      const res = await fetch("/api/chat/sessions", { signal: controller.signal });
      const json = (await res.json()) as { success?: boolean; data?: { items: SessionItem[] } };
      if (!controller.signal.aborted && json.success && json.data) setSessions(json.data.items);
    } catch {
      // 会话列表加载失败不阻断主流程
    }
  }

  useEffect(() => {
    void loadSessions();
    return () => {
      listRef.current?.abort();
      abortRef.current?.abort();
    };
  }, []);

  /** 支持外部跳转携带 ?prompt=（如日志研判交接、审计页入口）自动发送一次 */
  useEffect(() => {
    const preset = searchParams.get("prompt");
    if (!preset || autoSentRef.current) return;
    const timer = setTimeout(() => {
      autoSentRef.current = true;
      void send(preset, searchParams.get("template") ?? undefined);
    }, 0);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams]);

  async function selectSession(id: string) {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setStreaming(false);
    setSelecting(true);
    setSessionSheetOpen(false);
    try {
      const res = await fetch(`/api/chat/sessions/${id}`, { signal: controller.signal });
      const json = (await res.json()) as {
        success?: boolean;
        data?: { messages: { role: "user" | "assistant"; content: string }[] };
        error?: string;
      };
      if (!res.ok || !json.success || !json.data) throw new Error(json.error ?? `HTTP ${res.status}`);
      if (controller.signal.aborted) return;
      setSessionId(id);
      setMessages(json.data.messages.map((m) => ({ role: m.role, content: m.content })));
    } catch (err) {
      if (!controller.signal.aborted) toast.error(err instanceof Error ? err.message : t.chat.sessionLoadFailed);
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setSelecting(false);
      }
    }
  }

  function newSession() {
    abortRef.current?.abort();
    abortRef.current = null;
    setSelecting(false);
    setSessionId(null);
    setMessages([]);
    setInput("");
    setStreaming(false);
    setSessionSheetOpen(false);
  }

  async function removeSession() {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      const res = await fetch(`/api/chat/sessions/${deleteTarget.id}`, { method: "DELETE" });
      const json = (await res.json()) as { success?: boolean; error?: string };
      if (!res.ok || !json.success) throw new Error(json.error ?? `HTTP ${res.status}`);
      toast.success(t.chat.sessionDeleted);
      if (sessionId === deleteTarget.id) newSession();
      listRef.current?.abort();
      setSessions((prev) => prev.filter((s) => s.id !== deleteTarget.id));
      void loadSessions();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t.chat.opFailed);
    } finally {
      setDeleting(false);
      setDeleteTarget(null);
    }
  }

  function patchLastAssistant(patch: (m: Message) => Message) {
    setMessages((prev) => {
      const copy = [...prev];
      const last = copy[copy.length - 1];
      if (last && last.role === "assistant") copy[copy.length - 1] = patch(last);
      return copy;
    });
  }

  function handleEvent(event: ChatEvent): void {
    if (event.type === "session" && event.session_id) {
      // 后端自动创建的会话：记录 id 并刷新列表（标题由首条消息生成）
      setSessionId(event.session_id);
      if (!sessionId) void loadSessions();
    } else if (event.type === "delta" && event.content) {
      const delta = event.content;
      patchLastAssistant((m) => ({ ...m, content: m.content + delta }));
    } else if (event.type === "tool" && event.name) {
      const { name, status = "running" } = event;
      patchLastAssistant((m) => {
        const activities = [...(m.activities ?? [])];
        const idx = activities.findIndex((a) => a.name === name && a.status === "running");
        if (status === "running" || idx === -1) {
          activities.push({ name, status });
        } else {
          activities[idx] = { name, status };
        }
        return { ...m, activities };
      });
    } else if (event.type === "confirmation_required" && event.confirmation_id && event.tool) {
      patchLastAssistant((m) => ({
        ...m,
        confirmation: {
          id: event.confirmation_id,
          tool: event.tool,
          summary: event.summary ?? t.chat.confirmFallback,
          args: event.args,
        },
      }));
    } else if (event.type === "change_applied" && event.change_id) {
      patchLastAssistant((m) => ({
        ...m,
        confirmation: m.confirmation ? { ...m.confirmation, resolved: "approved" } : undefined,
        changes: [...(m.changes ?? []), { changeId: event.change_id, canRollback: event.can_rollback !== false, summary: event.summary ?? "" }],
      }));
    }
  }

  async function requestChat(path: string, payload: object, onAccepted?: () => void) {
    const controller = new AbortController();
    abortRef.current = controller;
    setStreaming(true);
    try {
      const res = await fetch(path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ...payload, session_id: sessionId ?? undefined }),
        signal: controller.signal,
      });
      if (res.ok && !controller.signal.aborted) onAccepted?.();
      await consumeChat(res, handleEvent, t.chat.interrupted, controller.signal);
    } catch (err) {
      if (controller.signal.aborted) return;
      toast.error(err instanceof Error ? err.message : t.chat.chatFailed);
      patchLastAssistant((m) => ({
        ...m,
        content: m.content || (m.confirmation || m.changes?.length ? "" : t.chat.answerFailed),
        activities: m.activities?.map((a) => a.status === "running" ? { ...a, status: "error" } : a),
      }));
    } finally {
      if (abortRef.current === controller && !controller.signal.aborted) {
        abortRef.current = null;
        setStreaming(false);
        void loadSessions();
      }
    }
  }

  function send(text?: string, template?: string) {
    const content = (text ?? input).trim();
    if (!content || abortRef.current) return;
    setInput("");
    setMessages((prev) => [...prev, { role: "user", content }, { role: "assistant", content: "" }]);
    void requestChat("/api/chat", { message: content, template });
  }

  function resolveConfirmation(approved: boolean) {
    const confirmation = messages.at(-1)?.confirmation;
    if (!confirmation || confirmation.resolved || abortRef.current) return;
    void requestChat("/api/chat/confirm", { confirmation_id: confirmation.id, approved }, () => {
      patchLastAssistant((m) => m.confirmation
        ? { ...m, confirmation: { ...m.confirmation, resolved: approved ? "submitted" : "rejected" } }
        : m);
    });
  }

  async function rollbackChange(changeId: string) {
    function updateChange(patch: Partial<ChangeRecord>) {
      setMessages((prev) => prev.map((m) => {
        if (!m.changes?.some((c) => c.changeId === changeId)) return m;
        return { ...m, changes: m.changes.map((c) => c.changeId === changeId ? { ...c, ...patch } : c) };
      }));
    }
    updateChange({ rolling: true });
    try {
      const res = await fetch(`/api/changes/${changeId}/rollback`, { method: "POST" });
      const json = (await res.json()) as { success?: boolean; error?: string };
      if (!res.ok || !json.success) throw new Error(json.error ?? `HTTP ${res.status}`);
      toast.success(t.chat.rolledBackToast);
      updateChange({ rolling: false, rolledBack: true });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t.chat.rollbackFailed);
      updateChange({ rolling: false });
    }
  }

  /** 会话列表内容（桌面侧边栏与移动端抽屉共用） */
  function sessionList() {
    return (
      <div className="flex h-full flex-col">
        <div className="flex items-center justify-between border-b border-border px-3 py-2.5">
          <span className="font-mono text-[10.5px] uppercase tracking-widest text-muted-foreground">
            {t.chat.sessions}
          </span>
          <Button
            variant="outline"
            size="sm"
            onClick={newSession}
            className="h-6 border-border bg-transparent px-2 text-[11px] text-muted-foreground hover:text-foreground"
          >
            <MessageSquarePlus className="mr-1 h-3 w-3" />
            {t.chat.newChat}
          </Button>
        </div>
        <div className="flex-1 overflow-y-auto p-1.5">
          {sessions.length === 0 ? (
            <div className="px-2 py-6 text-center text-[12px] text-muted-foreground">
              {t.chat.emptySessions}
            </div>
          ) : (
            sessions.map((s) => (
              <div
                key={s.id}
                className={cn(
                  "group mb-0.5 flex w-full items-center gap-1 rounded-md border border-transparent px-2 py-1.5 text-left transition-colors",
                  sessionId === s.id
                    ? "border-phosphor/30 bg-phosphor/10"
                    : "hover:bg-raised/60"
                )}
              >
                <button onClick={() => selectSession(s.id)} className="min-w-0 flex-1 text-left">
                  <div className="truncate text-[12.5px] text-foreground">{s.title || t.chat.untitled}</div>
                  <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                    {fmt(t.chat.messageCount, { n: s.message_count })}
                    {" · "}
                    {new Date(s.updated_at).toLocaleDateString()}
                  </div>
                </button>
                <button
                  disabled={selecting}
                  onClick={() => setDeleteTarget(s)}
                  className="shrink-0 rounded p-1 text-muted-foreground opacity-0 transition-opacity hover:text-danger group-hover:opacity-100"
                  aria-label={t.common.delete}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="flex h-[calc(100vh-88px)] flex-col lg:h-[calc(100vh-40px)]">
      <PageHeader
        title={t.chat.title}
        description={t.chat.description}
      >
        <Button
          variant="outline"
          size="sm"
          onClick={() => setSessionSheetOpen(true)}
          className="border-border bg-transparent text-muted-foreground hover:text-foreground lg:hidden"
        >
          <History className="mr-1 h-3.5 w-3.5" />
          {t.chat.sessions}
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={newSession}
          className="border-border bg-transparent text-muted-foreground hover:text-foreground"
        >
          <RotateCcw className="mr-1 h-3.5 w-3.5" />
          {t.chat.reset}
        </Button>
      </PageHeader>

      <div className="flex min-h-0 flex-1 gap-3">
        {/* 会话侧栏（桌面） */}
        <aside className="hidden w-52 shrink-0 rounded-md border border-border bg-card lg:block">
          {sessionList()}
        </aside>

        {/* 会话抽屉（移动端） */}
        <Sheet open={sessionSheetOpen} onOpenChange={setSessionSheetOpen}>
          <SheetContent side="left" className="w-72 border-border bg-card p-0">
            <SheetTitle className="sr-only">{t.chat.sessions}</SheetTitle>
            {sessionList()}
          </SheetContent>
        </Sheet>

        {/* 右列：消息区 + 输入区 */}
        <div className="flex min-w-0 flex-1 flex-col">
          {/* 消息区 */}
          <div className="flex-1 overflow-y-auto rounded-md border border-border bg-card p-4">
        {messages.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-5">
            <div className="flex h-12 w-12 items-center justify-center rounded-md border border-phosphor/30 bg-phosphor/10">
              <Bot className="h-6 w-6 text-phosphor" />
            </div>
            <div className="text-center">
              <div className="text-[14px] font-medium text-foreground">{t.chat.emptyTitle}</div>
              <div className="mt-1 text-[12.5px] text-muted-foreground">
                {t.chat.emptyDesc}
              </div>
            </div>
            <div className="grid max-w-2xl grid-cols-1 gap-2 md:grid-cols-2">
              {PROMPT_TEMPLATES.filter(tpl => generation !== false || (tpl.key !== "audit" && tpl.key !== "secrule")).map((tpl) => (
                <button
                  key={tpl.key}
                  onClick={() => send(tpl.prompt, tpl.key)}
                  className="rounded-md border border-border bg-raised/50 px-3 py-2.5 text-left transition-colors hover:border-phosphor/30"
                >
                  <div className="font-mono text-[10.5px] uppercase tracking-widest text-phosphor">
                    {tpl.key === "audit" ? t.chat.templateAudit : tpl.key === "fp" ? t.chat.templateFp : tpl.key === "situation" ? t.chat.templateSituation : t.chat.templateSecRule}
                  </div>
                  <div className="mt-1 line-clamp-2 text-[12.5px] text-muted-foreground">{tpl.prompt}</div>
                </button>
              ))}
            </div>
          </div>
        ) : (
          <div className="mx-auto max-w-3xl space-y-5">
            {messages.map((m, i) => (
              <div key={i} className="flex gap-3">
                <div
                  className={cn(
                    "mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border",
                    m.role === "assistant" ? "border-phosphor/30 bg-phosphor/10" : "border-border bg-raised"
                  )}
                >
                  {m.role === "assistant" ? (
                    <Bot className="h-4 w-4 text-phosphor" />
                  ) : (
                    <User className="h-4 w-4 text-muted-foreground" />
                  )}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="mb-1 font-mono text-[10.5px] uppercase tracking-widest text-muted-foreground">
                    {m.role === "assistant" ? "NeoAI" : "You"}
                  </div>

                  {/* 工具活动 */}
                  {m.activities && m.activities.length > 0 && (
                    <div className="mb-2 flex flex-wrap gap-1.5">
                      {m.activities.map((a, j) => (
                        <span
                          key={j}
                          className={cn(
                            "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10.5px]",
                            a.status === "error"
                              ? "border-danger/30 bg-danger/10 text-danger"
                              : "border-phosphor/25 bg-phosphor/10 text-phosphor"
                          )}
                        >
                          <Wrench className="h-3 w-3" />
                          {a.name}
                          {a.status === "running" && <Loader2 className="h-3 w-3 animate-spin" />}
                        </span>
                      ))}
                    </div>
                  )}

                  {/* 写操作确认卡片 */}
                  {m.confirmation && (
                    <div className="mb-2 rounded-md border border-warning/30 bg-warning/5 p-3">
                      <div className="flex items-start gap-2">
                        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-warning" />
                        <div className="min-w-0 flex-1">
                          <div className="text-[12.5px] font-medium text-foreground">
                            {m.confirmation.resolved ? t.chat.writeAction : t.chat.pendingWrite}
                            <span className="ml-2 font-mono text-[10.5px] text-warning">{m.confirmation.tool}</span>
                          </div>
                          <div className="mt-1 whitespace-pre-wrap text-[12px] leading-relaxed text-muted-foreground">
                            {m.confirmation.summary}
                          </div>
                          <details className="mt-2 text-xs">
                            <summary className="cursor-pointer text-muted-foreground">{t.chat.writeDetails}</summary>
                            <pre className="mt-2 max-h-60 overflow-auto whitespace-pre-wrap break-all rounded bg-background p-2">
                              {JSON.stringify(m.confirmation.args, null, 2)}
                            </pre>
                          </details>
                          {m.confirmation.resolved === "submitted" && (
                            <div className="mt-2 text-xs text-warning">{t.chat.submitted}</div>
                          )}
                          {m.confirmation.resolved === "approved" && (
                            <div className="mt-2 font-mono text-[10.5px] uppercase tracking-widest text-phosphor">{t.chat.approved}</div>
                          )}
                          {m.confirmation.resolved === "rejected" && (
                            <div className="mt-2 font-mono text-[10.5px] uppercase tracking-widest text-muted-foreground">{t.chat.rejected}</div>
                          )}
                          {isAdmin && !m.confirmation.resolved && i === messages.length - 1 && (
                            <div className="mt-2.5 flex gap-2">
                              <Button
                                size="sm"
                                disabled={streaming || selecting}
                                onClick={() => resolveConfirmation(true)}
                                className="h-7 bg-phosphor text-[12px] text-black hover:bg-phosphor/90"
                              >
                                <Check className="mr-1 h-3.5 w-3.5" />
                                {t.chat.approve}
                              </Button>
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={streaming || selecting}
                                onClick={() => resolveConfirmation(false)}
                                className="h-7 border-danger/40 bg-transparent text-[12px] text-danger hover:bg-danger/10"
                              >
                                <X className="mr-1 h-3.5 w-3.5" />
                                {t.chat.reject}
                              </Button>
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  )}

                  {/* 变更记录卡片（可回滚） */}
                  {m.changes && m.changes.length > 0 && (
                    <div className="mb-2 space-y-1.5">
                      {m.changes.map((c) => (
                        <div
                          key={c.changeId}
                          className="flex items-center gap-2 rounded-md border border-phosphor/25 bg-phosphor/5 px-2.5 py-1.5"
                        >
                          <Check className="h-3.5 w-3.5 shrink-0 text-phosphor" />
                          <span className="min-w-0 flex-1 truncate text-[12px] text-muted-foreground">
                            {c.rolledBack ? t.chat.rolledBackPrefix : t.chat.appliedPrefix}{c.summary}
                          </span>
                          {c.rolledBack ? (
                            <span className="font-mono text-[10px] uppercase tracking-widest text-muted-foreground">{t.chat.rolledBackTag}</span>
                          ) : isAdmin && c.canRollback && (
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={c.rolling}
                              onClick={() => rollbackChange(c.changeId)}
                              className="h-6 border-border bg-transparent px-2 text-[11px] text-muted-foreground hover:text-foreground"
                            >
                              {c.rolling ? <Loader2 className="mr-1 h-3 w-3 animate-spin" /> : <Undo2 className="mr-1 h-3 w-3" />}
                              {t.chat.rollback}
                            </Button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}

                  {m.role === "assistant" ? (
                    <div className={cn(streaming && i === messages.length - 1 && "stream-caret")}>
                      {m.content ? (
                        <Markdown content={m.content} />
                      ) : m.activities?.some((a) => a.status === "running") || m.confirmation ? null : (
                        <span className="text-[13px] text-muted-foreground">{t.chat.thinking}</span>
                      )}
                    </div>
                  ) : (
                    <div className="whitespace-pre-wrap text-[13.5px] leading-relaxed text-foreground">{m.content}</div>
                  )}
                </div>
              </div>
            ))}
            <div ref={bottomRef} />
          </div>
        )}
          </div>

          {/* 输入区 */}
          <div className="mt-3 rounded-md border border-border bg-card p-3">
            <div className="mx-auto flex max-w-3xl items-end gap-2">
              <Textarea
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                    e.preventDefault();
                    send();
                  }
                }}
                placeholder={t.chat.placeholder}
                className="min-h-[44px] flex-1 resize-none border-border bg-raised text-[13.5px] focus-visible:ring-phosphor/40"
                rows={2}
              />
              <Button
                onClick={() => send()}
                disabled={streaming || selecting || !input.trim()}
                className="h-10 bg-phosphor px-4 text-black hover:bg-phosphor/90"
              >
                {streaming ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}
              </Button>
            </div>
          </div>
        </div>
      </div>

      {/* 删除会话确认 */}
      <AlertDialog open={!!deleteTarget} onOpenChange={(open) => !open && !deleting && setDeleteTarget(null)}>
        <AlertDialogContent className="border-border bg-card">
          <AlertDialogHeader>
            <AlertDialogTitle className="text-[15px]">{t.chat.deleteSessionTitle}</AlertDialogTitle>
            <AlertDialogDescription className="text-[12.5px]">
              {t.chat.deleteSessionDesc}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting} className="border-border bg-transparent">{t.common.cancel}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(event) => { event.preventDefault(); void removeSession(); }}
              disabled={deleting}
              className="bg-danger text-white hover:bg-danger/90"
            >
              {deleting ? <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" /> : null}
              {t.common.delete}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default function ChatPage() {
  return (
    <Suspense fallback={<div className="flex h-full items-center justify-center text-muted-foreground">…</div>}>
      <ChatPageInner />
    </Suspense>
  );
}
