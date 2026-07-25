"use client";

import { useEffect, useState, useCallback, useRef } from "react";
import { Sparkles, FileSearch, Trash2, ChevronRight } from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/waf/page-header";
import { Markdown } from "@/components/waf/markdown";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { formatTime } from "@/lib/format";
import { cn } from "@/lib/utils";

interface ReportMeta {
  id: string;
  title: string;
  range_hours: number;
  summary: string | null;
  created_at: string;
  stats: {
    event_count?: number;
    blocked?: number;
    detected?: number;
    top_categories?: Array<{ category: string; count: number }>;
  } | null;
}

function rangeLabel(hours: number): string {
  if (hours <= 24) return "近 24 小时";
  if (hours <= 168) return "近 7 天";
  return "近 30 天";
}

interface ReportDetail extends ReportMeta {
  report: string;
}

interface ApiJson<T> {
  success: boolean;
  data?: T;
  error?: string;
}

export default function AuditPage() {
  const [reports, setReports] = useState<ReportMeta[] | null>(null);
  const [range, setRange] = useState("7d");
  const [generating, setGenerating] = useState(false);
  const [streamText, setStreamText] = useState("");
  const [detail, setDetail] = useState<ReportDetail | null>(null);
  const streamRef = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    const res = await fetch("/api/audit", { cache: "no-store" });
    const json = (await res.json()) as ApiJson<{ items: ReportMeta[] }>;
    if (json.success && json.data) setReports(json.data.items);
    else toast.error(json.error ?? "加载报告失败");
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function generate() {
    setGenerating(true);
    setStreamText("");
    setDetail(null);
    try {
      const res = await fetch("/api/ai/audit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ range }),
      });
      if (!res.ok || !res.body) {
        const json = (await res.json().catch(() => null)) as ApiJson<never> | null;
        throw new Error(json?.error ?? `请求失败 HTTP ${res.status}`);
      }
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let savedId: string | null = null;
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
              report_id?: string;
              message?: string;
            };
            if (event === "delta" && data.text) {
              setStreamText((prev) => prev + data.text);
            } else if (event === "done" && data.report_id) {
              savedId = data.report_id;
            } else if (event === "error") {
              throw new Error(data.message ?? "生成失败");
            }
          } catch (e) {
            if (e instanceof SyntaxError) continue;
            throw e;
          }
        }
      }
      if (savedId) {
        toast.success("审计报告已生成并归档");
        await openReport(savedId);
        load();
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "生成失败");
    } finally {
      setGenerating(false);
    }
  }

  async function openReport(id: string) {
    const res = await fetch(`/api/audit?id=${id}`, { cache: "no-store" });
    const json = (await res.json()) as ApiJson<ReportDetail>;
    if (json.success && json.data) {
      setDetail(json.data);
      setStreamText("");
    } else {
      toast.error(json.error ?? "加载报告失败");
    }
  }

  async function removeReport(id: string) {
    const res = await fetch(`/api/audit?id=${id}`, { method: "DELETE" });
    const json = (await res.json()) as ApiJson<unknown>;
    if (json.success) {
      toast.success("报告已删除");
      if (detail?.id === id) setDetail(null);
      load();
    } else {
      toast.error(json.error ?? "删除失败");
    }
  }

  const viewingText = detail ? detail.report : streamText;

  return (
    <div>
      <PageHeader
        title="AI 审计"
        description="AI 对安全事件进行聚合分析、异常行为识别并生成审计报告"
      >
        <Select value={range} onValueChange={setRange} disabled={generating}>
          <SelectTrigger className="h-8 w-36 border-input bg-raised text-[12.5px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent className="border-border bg-popover">
            <SelectItem value="24h">近 24 小时</SelectItem>
            <SelectItem value="7d">近 7 天</SelectItem>
            <SelectItem value="30d">近 30 天</SelectItem>
          </SelectContent>
        </Select>
        <Button
          onClick={generate}
          disabled={generating}
          size="sm"
          className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
        >
          <Sparkles className="mr-1 h-3.5 w-3.5" />
          {generating ? "AI 分析中…" : "生成审计报告"}
        </Button>
      </PageHeader>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        {/* 报告列表 */}
        <Card className="h-fit border-border bg-card xl:col-span-1">
          <CardHeader className="pb-2">
            <CardTitle className="text-[12px] font-medium uppercase tracking-widest text-muted-foreground">
              历史报告
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 px-3 pb-3">
            {!reports ? (
              <Skeleton className="h-48 w-full bg-muted/40" />
            ) : reports.length === 0 ? (
              <div className="flex h-32 flex-col items-center justify-center gap-2 text-[12.5px] text-muted-foreground">
                <FileSearch className="h-5 w-5" />
                暂无报告，选择时间范围后生成
              </div>
            ) : (
              reports.map((r) => (
                <div
                  key={r.id}
                  className={cn(
                    "group cursor-pointer rounded-md border px-3 py-2.5 transition-colors duration-150",
                    detail?.id === r.id
                      ? "border-phosphor/40 bg-phosphor/5"
                      : "border-border hover:bg-raised"
                  )}
                  onClick={() => openReport(r.id)}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[12.5px] font-medium text-foreground">
                      {r.title}
                    </span>
                    <div className="flex items-center gap-1">
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-6 w-6 opacity-0 transition-opacity group-hover:opacity-100"
                        onClick={(e) => {
                          e.stopPropagation();
                          removeReport(r.id);
                        }}
                      >
                        <Trash2 className="h-3 w-3 text-muted-foreground" />
                      </Button>
                      <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                    </div>
                  </div>
                  <div className="mt-1 flex items-center gap-3 font-mono text-[10.5px] text-muted-foreground">
                    <span>{formatTime(r.created_at)}</span>
                    <span>{rangeLabel(r.range_hours)}</span>
                    <span>{r.stats?.event_count ?? 0} 事件</span>
                    {r.stats?.blocked !== undefined && (
                      <span className="text-[#fb4d6d]">拦截 {r.stats.blocked}</span>
                    )}
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>

        {/* 报告正文 */}
        <Card className="border-border bg-card xl:col-span-2">
          <CardHeader className="pb-2">
            <CardTitle className="text-[12px] font-medium uppercase tracking-widest text-muted-foreground">
              {generating
                ? "AI 正在分析安全事件…"
                : detail
                  ? detail.title
                  : "报告预览"}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {generating && !streamText && (
              <div className="space-y-2">
                <Skeleton className="h-4 w-3/4 bg-muted/40" />
                <Skeleton className="h-4 w-full bg-muted/40" />
                <Skeleton className="h-4 w-5/6 bg-muted/40" />
              </div>
            )}
            {!generating && !viewingText && (
              <div className="flex h-64 flex-col items-center justify-center gap-3 text-[13px] text-muted-foreground">
                <Sparkles className="h-6 w-6 text-phosphor/50" />
                点击「生成审计报告」，AI 将分析所选时间范围内的安全事件
              </div>
            )}
            {viewingText && (
              <div
                ref={streamRef}
                className={cn(generating && "stream-caret", "max-w-none")}
              >
                <Markdown content={viewingText} />
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
