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
import type { SessionItem } from "@/lib/ai/chat-client";
import { PROMPT_TEMPLATES } from "@/lib/ai/chat-prompts";
import { useChat } from "./chat-provider";
import { cn } from "@/lib/utils";
import { useAuth } from "@/lib/auth/client";
import { useAiGeneration } from "@/app/use-ai-generation";
import { useI18n } from "@/lib/i18n";

function ChatPageInner() {
  const { t, fmt } = useI18n();
  const { profile } = useAuth();
  const isAdmin = !!profile && profile.role === "admin";
  const generation = useAiGeneration();
  const { client, state } = useChat();
  const { messages, input, streaming, sessions, currentKey, selecting, deleting, canSend } = state;
  const [sessionSheetOpen, setSessionSheetOpen] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<SessionItem | null>(null);
  const bottomRef = useRef<HTMLDivElement>(null);
  const entered = useRef(false);
  const searchParams = useSearchParams();

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  useEffect(() => {
    // 消费日志移交、审计入口的提示词后原地清理参数，后退或刷新不会重复提交。
    const timer = window.setTimeout(() => {
      const url = new URL(window.location.href);
      const prompt = url.searchParams.get("prompt")?.trim();
      const template = url.searchParams.get("template") ?? undefined;
      if (!prompt && entered.current) return;
      entered.current = true;
      if (prompt) {
        url.searchParams.delete("prompt");
        url.searchParams.delete("template");
        window.history.replaceState(null, "", url.pathname + url.search + url.hash);
      }
      client.enter(prompt ? { prompt, template } : undefined);
    }, 0);
    return () => window.clearTimeout(timer);
  }, [client, searchParams]);

  function newSession() {
    client.newSession();
    setSessionSheetOpen(false);
  }

  function selectSession(id: string) {
    setSessionSheetOpen(false);
    void client.selectSession(id);
  }

  async function removeSession() {
    if (!deleteTarget) return;
    await client.removeSession(deleteTarget.id);
    setDeleteTarget(null);
  }

  /** 会话列表内容（桌面侧边栏与移动端抽屉共用） */
  function sessionList() {
    return (
      <div className="flex h-full flex-col">
        <div className="flex items-center justify-between border-b border-border py-2.5 pl-3 pr-12 lg:pr-3">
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
                  currentKey === s.id
                    ? "border-phosphor/30 bg-phosphor/10"
                    : "hover:bg-raised/60"
                )}
              >
                <button
                  onClick={() => selectSession(s.id)}
                  aria-current={currentKey === s.id ? "true" : undefined}
                  disabled={deleting === s.id}
                  className="min-w-0 flex-1 text-left"
                >
                  <div className="truncate text-[12.5px] text-foreground">{s.title || t.chat.untitled}</div>
                  <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                    {s.streaming ? (
                      <span className="inline-flex items-center gap-1 text-phosphor">
                        <Loader2 className="h-3 w-3 animate-spin" />{t.chat.generating}
                      </span>
                    ) : s.pending ? (
                      <span className="text-warning">{t.chat.pendingWrite}</span>
                    ) : (
                      <>
                        {s.draft ? t.chat.draft : fmt(t.chat.messageCount, { n: s.message_count })}
                        {s.updated_at && <>{" · "}{new Date(s.updated_at).toLocaleDateString()}</>}
                      </>
                    )}
                  </div>
                </button>
                <button
                  disabled={selecting || !!deleting || s.busy}
                  onClick={() => setDeleteTarget(s)}
                  className="shrink-0 rounded p-2 text-muted-foreground transition-opacity hover:text-danger pointer-fine:p-1 pointer-fine:opacity-0 group-hover:opacity-100 group-focus-within:opacity-100"
                  aria-label={fmt(t.chat.deleteSession, { title: s.title || t.chat.untitled })}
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
          <SheetContent side="left" aria-describedby={undefined} className="w-72 border-border bg-card p-0">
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
                  disabled={!canSend}
                  onClick={() => void client.send(tpl.prompt, tpl.key)}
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
                    {m.role === "assistant" ? t.chat.assistant : t.chat.you}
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
                                disabled={streaming || selecting || deleting === currentKey}
                                onClick={() => void client.confirm(true)}
                                className="h-7 bg-phosphor text-[12px] text-black hover:bg-phosphor/90"
                              >
                                <Check className="mr-1 h-3.5 w-3.5" />
                                {t.chat.approve}
                              </Button>
                              <Button
                                size="sm"
                                variant="outline"
                                disabled={streaming || selecting || deleting === currentKey}
                                onClick={() => void client.confirm(false)}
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
                              disabled={c.rolling || deleting === currentKey}
                              onClick={() => void client.rollback(c.changeId)}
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
                      ) : streaming && i === messages.length - 1 && !m.activities?.some(a => a.status === "running") && !m.confirmation ? (
                        <span className="text-[13px] text-muted-foreground">{t.chat.thinking}</span>
                      ) : null}
                      {m.error && <p role="alert" className="mt-2 text-[13px] text-danger">{m.error}</p>}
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
            {(state.expired || (state.awaitingDecision && !streaming)) && (
              <p role="status" className="mx-auto mb-2 max-w-3xl text-xs text-warning">
                {state.expired ? t.chat.sessionExpired : t.chat.resolveFirst}
              </p>
            )}
            <div className="mx-auto flex max-w-3xl items-end gap-2">
              <Textarea
                value={input}
                disabled={selecting || deleting === currentKey}
                onChange={(e) => client.setInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                    e.preventDefault();
                    void client.send();
                  }
                }}
                placeholder={selecting ? t.chat.loading : t.chat.placeholder}
                className="min-h-[44px] flex-1 resize-none border-border bg-raised text-[13.5px] focus-visible:ring-phosphor/40"
                rows={2}
              />
              <Button
                aria-label={t.chat.send}
                onClick={() => void client.send()}
                disabled={!canSend || !input.trim()}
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
            <AlertDialogTitle className="break-words text-[15px]">
              {fmt(t.chat.deleteSessionTitle, { title: deleteTarget?.title || t.chat.untitled })}
            </AlertDialogTitle>
            <AlertDialogDescription className="text-[12.5px]">
              {t.chat.deleteSessionDesc}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={!!deleting} className="border-border bg-transparent">{t.common.cancel}</AlertDialogCancel>
            <AlertDialogAction
              onClick={(event) => { event.preventDefault(); void removeSession(); }}
              disabled={!!deleting}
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
