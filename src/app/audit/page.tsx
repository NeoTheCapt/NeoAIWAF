"use client";

import { useEffect, useState, useRef } from "react";
import { useRouter } from "next/navigation";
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
import { useI18n } from "@/lib/i18n";
import { useAuth } from "@/lib/auth/client";
import { useAiGeneration } from "@/app/use-ai-generation";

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

function rangeLabel(hours: number, t: { range24h: string; range7d: string; range30d: string }): string {
  if (hours <= 24) return t.range24h;
  if (hours <= 168) return t.range7d;
  return t.range30d;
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
  const router = useRouter();
  const { t, fmt } = useI18n();
  const { profile } = useAuth();
  const isAdmin = !!profile && profile.role === "admin";
  const generation = useAiGeneration();
  const [reports, setReports] = useState<ReportMeta[] | null>(null);
  const [range, setRange] = useState("7d");
  const [detail, setDetail] = useState<ReportDetail | null>(null);
  const pending = useRef<{ id: string; controller: AbortController } | null>(null);
  const [failed, setFailed] = useState(false);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    async function load() {
      setFailed(false);
      try {
        const res = await fetch("/api/audit", { cache: "no-store", signal });
        const json = (await res.json()) as ApiJson<{ items: ReportMeta[] }>;
        if (signal.aborted) return;
        if (res.ok && json.success && json.data) setReports(json.data.items);
        else setFailed(true);
      } catch {
        if (!signal.aborted) setFailed(true);
      }
    }
    void load();
    return () => controller.abort();
  }, [revision]);

  useEffect(() => () => pending.current?.controller.abort(), []);

  /** 审计报告生成已并入 AI 助手：携带审计 prompt 模板跳转 */
  function generate() {
    const hours = range === "24h" ? 24 : range === "7d" ? 24 * 7 : 24 * 30;
    const prompt = [
      `请生成最近 ${hours} 小时的安全审计报告，按以下步骤执行：`,
      `1. 调用 get_stats（hours=${hours}）获取统计概览，调用 query_logs（action=blocked，hours=${hours}）分析攻击趋势`,
      `2. 分析 TOP 攻击类型、来源 IP、目标路径，识别异常行为（扫描、撞库、单一 IP 高频）`,
      `3. 检查误报线索（同一 IP 反复命中同一规则的疑似正常业务流量）`,
      `4. 用 list_rulesets / get_settings 评估当前防护配置（规则集覆盖、引擎模式）`,
      `5. 输出结构化审计报告（概览/攻击态势/异常行为/风险研判/处置建议）`,
      isAdmin ? `6. 报告完成后调用 save_audit_report（range_hours=${hours}）保存归档（保存前我会确认）` : "只在当前会话展示报告。",
    ].join("\n");
    router.push(`/chat?template=audit&prompt=${encodeURIComponent(prompt)}`);
  }

  async function openReport(id: string) {
    pending.current?.controller.abort();
    const controller = new AbortController();
    pending.current = { id, controller };
    const { signal } = controller;
    try {
      const res = await fetch(`/api/audit?id=${id}`, { cache: "no-store", signal });
      const json = (await res.json()) as ApiJson<ReportDetail>;
      if (signal.aborted) return;
      if (res.ok && json.success && json.data) setDetail(json.data);
      else toast.error(json.error ?? t.audit.loadFailed);
    } catch {
      if (!signal.aborted) toast.error(t.audit.loadFailed);
    } finally {
      if (pending.current?.controller === controller) pending.current = null;
    }
  }

  async function removeReport(report: ReportMeta) {
    if (!window.confirm(fmt(t.audit.confirmDelete, { title: report.title }))) return;
    const { id } = report;
    try {
      const res = await fetch(`/api/audit?id=${id}`, { method: "DELETE" });
      const json = (await res.json()) as ApiJson<unknown>;
      if (!res.ok || !json.success) throw new Error(json.error ?? t.audit.deleteFailed);
      if (pending.current?.id === id) pending.current.controller.abort();
      setDetail(prev => prev?.id === id ? null : prev);
      setReports(prev => prev?.filter(r => r.id !== id) ?? null);
      setRevision(n => n + 1);
      toast.success(t.audit.deleted);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t.audit.deleteFailed);
    }
  }

  const viewingText = detail?.report ?? "";

  return (
    <div>
      <PageHeader title={t.audit.title} description={t.audit.description}>
        <Select value={range} onValueChange={setRange}>
          <SelectTrigger className="h-8 w-36 border-input bg-raised text-[12.5px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent className="border-border bg-popover">
            <SelectItem value="24h">{t.audit.range24h}</SelectItem>
            <SelectItem value="7d">{t.audit.range7d}</SelectItem>
            <SelectItem value="30d">{t.audit.range30d}</SelectItem>
          </SelectContent>
        </Select>
        <Button
          onClick={generate}
          disabled={generation === false}
          size="sm"
          className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
        >
          <Sparkles className="mr-1 h-3.5 w-3.5" />
          {generation === false ? t.common.aiDisabled : t.audit.generate}
        </Button>
      </PageHeader>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        {/* 报告列表 */}
        <Card className="h-fit border-border bg-card xl:col-span-1">
          <CardHeader className="pb-2">
            <CardTitle className="text-[12px] font-medium uppercase tracking-widest text-muted-foreground">
              {t.audit.historyTitle}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 px-3 pb-3">
            {failed ? (
              <div role="alert" className="flex items-center gap-2">
                {t.audit.loadFailed}
                <Button variant="outline" onClick={() => setRevision(n => n + 1)}>{t.common.retry}</Button>
              </div>
            ) : !reports ? (
              <Skeleton className="h-48 w-full bg-muted/40" />
            ) : reports.length === 0 ? (
              <div className="flex h-32 flex-col items-center justify-center gap-2 text-[12.5px] text-muted-foreground">
                <FileSearch className="h-5 w-5" />
                {t.audit.emptyHistory}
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
                      {isAdmin && <Button
                        variant="ghost"
                        size="icon"
                        aria-label={t.common.delete}
                        className="h-6 w-6 transition-opacity sm:opacity-0 sm:group-hover:opacity-100 focus:opacity-100"
                        onClick={(e) => {
                          e.stopPropagation();
                          void removeReport(r);
                        }}
                      >
                        <Trash2 className="h-3 w-3 text-muted-foreground" />
                      </Button>}
                      <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                    </div>
                  </div>
                  <div className="mt-1 flex items-center gap-3 font-mono text-[10.5px] text-muted-foreground">
                    <span>{formatTime(r.created_at)}</span>
                    <span>{rangeLabel(r.range_hours, t.audit)}</span>
                    {r.stats?.event_count != null && <span>{fmt(t.audit.summaryEvents, { count: r.stats.event_count })}</span>}
                    {r.stats?.blocked !== undefined && (
                      <span className="text-[#fb4d6d]">{fmt(t.audit.summaryBlocked, { count: r.stats.blocked })}</span>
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
              {detail ? detail.title : t.audit.previewTitle}
            </CardTitle>
          </CardHeader>
          <CardContent>
            {!viewingText && (
              <div className="flex h-64 flex-col items-center justify-center gap-3 text-[13px] text-muted-foreground">
                <Sparkles className="h-6 w-6 text-phosphor/50" />
                {t.audit.emptyPreview}
              </div>
            )}
            {viewingText && (
              <div className="max-w-none">
                <Markdown content={viewingText} />
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
