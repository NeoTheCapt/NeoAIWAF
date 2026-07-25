"use client";

import { useEffect, useState, useCallback, useRef } from "react";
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
  const [reports, setReports] = useState<ReportMeta[] | null>(null);
  const [range, setRange] = useState("7d");
  const [detail, setDetail] = useState<ReportDetail | null>(null);
  const streamRef = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    const res = await fetch("/api/audit", { cache: "no-store" });
    const json = (await res.json()) as ApiJson<{ items: ReportMeta[] }>;
    if (json.success && json.data) setReports(json.data.items);
    else toast.error(json.error ?? t.audit.loadFailed);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  /** 审计报告生成已并入 AI 助手：携带审计 prompt 模板跳转 */
  function generate() {
    const hours = range === "24h" ? 24 : range === "7d" ? 24 * 7 : 24 * 30;
    const prompt = [
      `请生成最近 ${hours} 小时的安全审计报告，按以下步骤执行：`,
      `1. 调用 get_stats 获取统计概览，调用 query_logs（action=blocked，hours=${hours}）分析攻击趋势`,
      `2. 分析 TOP 攻击类型、来源 IP、目标路径，识别异常行为（扫描、撞库、单一 IP 高频）`,
      `3. 检查误报线索（同一 IP 反复命中同一规则的疑似正常业务流量）`,
      `4. 用 list_rulesets / get_settings 评估当前防护配置（规则集覆盖、引擎模式）`,
      `5. 输出结构化审计报告（概览/攻击态势/异常行为/风险研判/处置建议）`,
      `6. 报告完成后调用 save_audit_report 保存归档（保存前我会确认）`,
    ].join("\n");
    router.push(`/chat?prompt=${encodeURIComponent(prompt)}`);
  }

  async function openReport(id: string) {
    const res = await fetch(`/api/audit?id=${id}`, { cache: "no-store" });
    const json = (await res.json()) as ApiJson<ReportDetail>;
    if (json.success && json.data) {
      setDetail(json.data);
    } else {
      toast.error(json.error ?? t.audit.loadFailed);
    }
  }

  async function removeReport(id: string) {
    const res = await fetch(`/api/audit?id=${id}`, { method: "DELETE" });
    const json = (await res.json()) as ApiJson<unknown>;
    if (json.success) {
      toast.success(t.audit.deleted);
      if (detail?.id === id) setDetail(null);
      load();
    } else {
      toast.error(json.error ?? t.audit.deleteFailed);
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
          size="sm"
          className="bg-phosphor text-[#04211d] hover:bg-phosphor/85"
        >
          <Sparkles className="mr-1 h-3.5 w-3.5" />
          {t.audit.generate}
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
            {!reports ? (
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
                    <span>{rangeLabel(r.range_hours, t.audit)}</span>
                    <span>{fmt(t.audit.summaryEvents, { count: r.stats?.event_count ?? 0 })}</span>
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
              <div ref={streamRef} className="max-w-none">
                <Markdown content={viewingText} />
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
