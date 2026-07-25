"use client";

import { useEffect, useRef, useState } from "react";
import { Send, Bot, User, RotateCcw } from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/waf/page-header";
import { Markdown } from "@/components/waf/markdown";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

interface Message {
  role: "user" | "assistant";
  content: string;
}

const SUGGESTIONS = [
  "如何编写一条拦截 Log4Shell (JNDI) 攻击的 SecRule？",
  "我的规则误报率很高，应该如何调优？",
  "解释一下 ModSecurity 的 anomaly scoring 与 self-contained 模式区别",
  "当前平台的攻击态势如何？有什么加固建议？",
];

export default function ChatPage() {
  const [messages, setMessages] = useState<Message[]>([]);
  const [input, setInput] = useState("");
  const [streaming, setStreaming] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  async function send(text?: string) {
    const content = (text ?? input).trim();
    if (!content || streaming) return;
    setInput("");
    const nextMessages: Message[] = [...messages, { role: "user", content }];
    setMessages([...nextMessages, { role: "assistant", content: "" }]);
    setStreaming(true);

    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const res = await fetch("/api/chat", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ messages: nextMessages }),
        signal: controller.signal,
      });
      if (!res.ok || !res.body) {
        const json = (await res.json().catch(() => null)) as {
          success?: boolean;
          error?: string;
        } | null;
        throw new Error(json?.error ?? `请求失败 HTTP ${res.status}`);
      }
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const events = buffer.split("\n\n");
        buffer = events.pop() ?? "";
        for (const evt of events) {
          const lines = evt.split("\n");
          const eventLine = lines.find((l) => l.startsWith("event:"));
          const dataLine = lines.find((l) => l.startsWith("data:"));
          if (!eventLine || !dataLine) continue;
          const event = eventLine.slice(6).trim();
          try {
            const data = JSON.parse(dataLine.slice(5).trim()) as {
              text?: string;
              message?: string;
            };
            if (event === "delta" && data.text) {
              const delta = data.text;
              setMessages((prev) => {
                const copy = [...prev];
                const last = copy[copy.length - 1];
                if (last && last.role === "assistant") {
                  copy[copy.length - 1] = { role: "assistant", content: last.content + delta };
                }
                return copy;
              });
            } else if (event === "error") {
              throw new Error(data.message ?? "生成失败");
            }
          } catch (e) {
            if (e instanceof SyntaxError) continue;
            throw e;
          }
        }
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        // 用户主动停止
      } else {
        toast.error(err instanceof Error ? err.message : "对话失败");
        setMessages((prev) => {
          const copy = [...prev];
          const last = copy[copy.length - 1];
          if (last && last.role === "assistant" && !last.content) {
            copy[copy.length - 1] = {
              role: "assistant",
              content: "抱歉，本次回答生成失败，请重试。",
            };
          }
          return copy;
        });
      }
    } finally {
      setStreaming(false);
      abortRef.current = null;
    }
  }

  function reset() {
    abortRef.current?.abort();
    setMessages([]);
    setInput("");
    setStreaming(false);
  }

  return (
    <div className="flex h-[calc(100vh-40px)] flex-col">
      <PageHeader
        title="AI 安全助手"
        description="安全咨询、SecRule 编写调试指导、平台使用答疑 · 流式输出"
      >
        <Button
          variant="outline"
          size="sm"
          onClick={reset}
          className="border-border bg-transparent text-muted-foreground hover:text-foreground"
        >
          <RotateCcw className="mr-1 h-3.5 w-3.5" />
          清空对话
        </Button>
      </PageHeader>

      {/* 消息区 */}
      <div className="flex-1 overflow-y-auto rounded-md border border-border bg-card p-4">
        {messages.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center gap-5">
            <div className="flex h-12 w-12 items-center justify-center rounded-md border border-phosphor/30 bg-phosphor/10">
              <Bot className="h-6 w-6 text-phosphor" />
            </div>
            <div className="text-center">
              <div className="text-[14px] font-medium text-foreground">WAF 安全顾问已就绪</div>
              <div className="mt-1 text-[12.5px] text-muted-foreground">
                可咨询攻击防护、规则编写、日志分析与平台配置问题
              </div>
            </div>
            <div className="grid max-w-2xl grid-cols-1 gap-2 md:grid-cols-2">
              {SUGGESTIONS.map((s) => (
                <button
                  key={s}
                  onClick={() => send(s)}
                  className="rounded-md border border-border bg-raised/50 px-3 py-2.5 text-left text-[12.5px] text-muted-foreground transition-colors hover:border-phosphor/30 hover:text-foreground"
                >
                  {s}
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
                    m.role === "assistant"
                      ? "border-phosphor/30 bg-phosphor/10"
                      : "border-border bg-raised"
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
                    {m.role === "assistant" ? "Aegis AI" : "You"}
                  </div>
                  {m.role === "assistant" ? (
                    <div
                      className={cn(
                        streaming && i === messages.length - 1 && "stream-caret"
                      )}
                    >
                      {m.content ? (
                        <Markdown content={m.content} />
                      ) : (
                        <span className="text-[13px] text-muted-foreground">思考中…</span>
                      )}
                    </div>
                  ) : (
                    <div className="whitespace-pre-wrap text-[13.5px] leading-relaxed text-foreground">
                      {m.content}
                    </div>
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
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                send();
              }
            }}
            placeholder="输入问题，Enter 发送，Shift+Enter 换行…"
            rows={2}
            className="resize-none border-input bg-raised text-[13px]"
          />
          <Button
            onClick={() => send()}
            disabled={streaming || !input.trim()}
            className="h-9 bg-phosphor px-4 text-[#04211d] hover:bg-phosphor/85"
          >
            <Send className="h-4 w-4" />
          </Button>
        </div>
      </div>
    </div>
  );
}
