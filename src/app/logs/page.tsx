"use client";

import { useEffect, useState, useCallback, Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { Download, Search, ChevronLeft, ChevronRight } from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/waf/page-header";
import { SeverityBadge, ActionBadge, categoryLabel } from "@/components/waf/badges";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { formatTime } from "@/lib/format";
import { downloadFile } from "@/lib/download";

interface LogItem {
  id: string;
  app_id: string | null;
  request_id: string;
  client_ip: string | null;
  method: string;
  uri: string;
  user_agent: string | null;
  action: string;
  matched_rule_id: number | null;
  matched_rule_name: string | null;
  category: string | null;
  severity: string | null;
  matched_data: string | null;
  status_code: number | null;
  latency_ms: number | null;
  created_at: string;
}

interface AppOption {
  id: string;
  name: string;
  slug: string;
}

interface ApiJson<T> {
  success: boolean;
  data?: T;
  error?: string;
}

const CATEGORIES = ["sqli", "xss", "lfi", "rce", "rfi", "scanner", "protocol", "encoding", "custom"];

function LogsPageInner() {
  const searchParams = useSearchParams();
  const [items, setItems] = useState<LogItem[] | null>(null);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [apps, setApps] = useState<AppOption[]>([]);
  const [detail, setDetail] = useState<LogItem | null>(null);
  const [filters, setFilters] = useState({
    action: searchParams.get("action") ?? "",
    category: "",
    severity: "",
    app_id: "",
    ip: "",
    q: "",
  });
  const pageSize = 20;

  const load = useCallback(async () => {
    setItems(null);
    const sp = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
    for (const [k, v] of Object.entries(filters)) {
      if (v) sp.set(k, v);
    }
    const res = await fetch(`/api/logs?${sp.toString()}`, { cache: "no-store" });
    const json = (await res.json()) as ApiJson<{ items: LogItem[]; total: number }>;
    if (json.success && json.data) {
      setItems(json.data.items);
      setTotal(json.data.total);
    } else {
      toast.error(json.error ?? "加载日志失败");
    }
  }, [page, filters]);

  useEffect(() => {
    load();
  }, [load]);

  useEffect(() => {
    fetch("/api/apps", { cache: "no-store" })
      .then((r) => r.json())
      .then((json: ApiJson<{ items: AppOption[] }>) => {
        if (json.success && json.data) setApps(json.data.items);
      })
      .catch(() => undefined);
  }, []);

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  function exportCsv() {
    const sp = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) {
      if (v) sp.set(k, v);
    }
    const url = `/api/logs/export?${sp.toString()}`;
    downloadFile(url, `waf-logs-${new Date().toISOString().slice(0, 10)}.csv`).catch(() =>
      toast.error("导出失败")
    );
  }

  return (
    <div>
      <PageHeader
        title="日志中心"
        description="拦截事件、检测告警与全量访问日志，支持多维过滤与 CSV 导出"
      >
        <Button
          variant="outline"
          size="sm"
          onClick={exportCsv}
          className="border-border bg-transparent text-muted-foreground hover:text-foreground"
        >
          <Download className="mr-1 h-3.5 w-3.5" />
          导出 CSV
        </Button>
      </PageHeader>

      {/* 过滤栏 */}
      <Card className="mb-4 border-border bg-card">
        <CardContent className="flex flex-wrap items-center gap-2 px-4 py-3">
          <div className="relative">
            <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={filters.q}
              onChange={(e) => {
                setPage(1);
                setFilters({ ...filters, q: e.target.value });
              }}
              placeholder="搜索 URI"
              className="h-8 w-52 border-input bg-raised pl-8 text-[12.5px]"
            />
          </div>
          <Select
            value={filters.action || "__all__"}
            onValueChange={(v) => {
              setPage(1);
              setFilters({ ...filters, action: v === "__all__" ? "" : v });
            }}
          >
            <SelectTrigger className="h-8 w-32 border-input bg-raised text-[12.5px]">
              <SelectValue placeholder="全部动作" />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="__all__">全部动作</SelectItem>
              <SelectItem value="blocked">已拦截</SelectItem>
              <SelectItem value="detected">仅检测</SelectItem>
              <SelectItem value="passed">已放行</SelectItem>
            </SelectContent>
          </Select>
          <Select
            value={filters.category || "__all__"}
            onValueChange={(v) => {
              setPage(1);
              setFilters({ ...filters, category: v === "__all__" ? "" : v });
            }}
          >
            <SelectTrigger className="h-8 w-36 border-input bg-raised text-[12.5px]">
              <SelectValue placeholder="全部分类" />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="__all__">全部分类</SelectItem>
              {CATEGORIES.map((c) => (
                <SelectItem key={c} value={c}>
                  {categoryLabel(c)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select
            value={filters.severity || "__all__"}
            onValueChange={(v) => {
              setPage(1);
              setFilters({ ...filters, severity: v === "__all__" ? "" : v });
            }}
          >
            <SelectTrigger className="h-8 w-32 border-input bg-raised text-[12.5px]">
              <SelectValue placeholder="全部级别" />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="__all__">全部级别</SelectItem>
              <SelectItem value="critical">Critical</SelectItem>
              <SelectItem value="high">High</SelectItem>
              <SelectItem value="medium">Medium</SelectItem>
              <SelectItem value="low">Low</SelectItem>
            </SelectContent>
          </Select>
          <Select
            value={filters.app_id || "__all__"}
            onValueChange={(v) => {
              setPage(1);
              setFilters({ ...filters, app_id: v === "__all__" ? "" : v });
            }}
          >
            <SelectTrigger className="h-8 w-36 border-input bg-raised text-[12.5px]">
              <SelectValue placeholder="全部应用" />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="__all__">全部应用</SelectItem>
              {apps.map((a) => (
                <SelectItem key={a.id} value={a.id}>
                  {a.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Input
            value={filters.ip}
            onChange={(e) => {
              setPage(1);
              setFilters({ ...filters, ip: e.target.value });
            }}
            placeholder="来源 IP"
            className="h-8 w-36 border-input bg-raised font-mono text-[12.5px]"
          />
        </CardContent>
      </Card>

      {/* 日志表格 */}
      <Card className="border-border bg-card">
        <CardContent className="px-0 py-0">
          {!items ? (
            <div className="p-6">
              <Skeleton className="h-96 w-full bg-muted/40" />
            </div>
          ) : items.length === 0 ? (
            <div className="flex h-40 items-center justify-center text-[13px] text-muted-foreground">
              暂无日志记录
            </div>
          ) : (
            <>
              <table className="w-full text-left">
                <thead>
                  <tr className="border-b border-border text-[10.5px] uppercase tracking-wider text-muted-foreground">
                    <th className="px-5 py-2.5 font-medium">时间</th>
                    <th className="py-2.5 font-medium">动作</th>
                    <th className="py-2.5 font-medium">级别</th>
                    <th className="py-2.5 font-medium">来源 IP</th>
                    <th className="py-2.5 font-medium">请求</th>
                    <th className="py-2.5 font-medium">命中规则</th>
                    <th className="py-2.5 font-medium">状态码</th>
                    <th className="py-2.5 pr-5 font-medium">耗时</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((log) => (
                    <tr
                      key={log.id}
                      onClick={() => setDetail(log)}
                      className="row-glow cursor-pointer border-b border-border/60 text-[12.5px]"
                    >
                      <td className="px-5 py-2.5 font-mono text-[11.5px] text-muted-foreground">
                        {formatTime(log.created_at)}
                      </td>
                      <td className="py-2.5">
                        <ActionBadge value={log.action} />
                      </td>
                      <td className="py-2.5">
                        {log.severity ? (
                          <SeverityBadge value={log.severity} />
                        ) : (
                          <span className="text-muted-foreground">-</span>
                        )}
                      </td>
                      <td className="py-2.5 font-mono text-[12px]">{log.client_ip ?? "-"}</td>
                      <td className="max-w-[260px] truncate py-2.5 font-mono text-[12px]">
                        <span className="text-foreground">{log.method}</span>{" "}
                        <span className="text-muted-foreground">{log.uri}</span>
                      </td>
                      <td className="max-w-[180px] truncate py-2.5 text-[12px]">
                        {log.matched_rule_name ? (
                          <>
                            <span className="font-mono text-[10.5px] text-muted-foreground">
                              #{log.matched_rule_id}
                            </span>{" "}
                            {log.matched_rule_name}
                          </>
                        ) : (
                          <span className="text-muted-foreground">-</span>
                        )}
                      </td>
                      <td className="py-2.5 font-mono text-[12px] text-muted-foreground">
                        {log.status_code ?? "-"}
                      </td>
                      <td className="py-2.5 pr-5 font-mono text-[11.5px] text-muted-foreground">
                        {log.latency_ms !== null ? `${log.latency_ms}ms` : "-"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div className="flex items-center justify-between px-5 py-3">
                <span className="font-mono text-[11.5px] text-muted-foreground">
                  共 {total} 条 · 第 {page}/{totalPages} 页
                </span>
                <div className="flex items-center gap-1.5">
                  <Button
                    variant="outline"
                    size="icon"
                    className="h-7 w-7 border-border bg-transparent"
                    disabled={page <= 1}
                    onClick={() => setPage(page - 1)}
                  >
                    <ChevronLeft className="h-3.5 w-3.5" />
                  </Button>
                  <Button
                    variant="outline"
                    size="icon"
                    className="h-7 w-7 border-border bg-transparent"
                    disabled={page >= totalPages}
                    onClick={() => setPage(page + 1)}
                  >
                    <ChevronRight className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      {/* 详情抽屉 */}
      <Sheet open={!!detail} onOpenChange={(v) => !v && setDetail(null)}>
        <SheetContent className="w-[520px] overflow-y-auto border-l border-border bg-card sm:max-w-[520px]">
          <SheetHeader>
            <SheetTitle className="text-[15px]">请求详情</SheetTitle>
          </SheetHeader>
          {detail && (
            <div className="space-y-4 px-4 pb-6">
              <div className="flex items-center gap-2">
                <ActionBadge value={detail.action} />
                {detail.severity && <SeverityBadge value={detail.severity} />}
                {detail.category && (
                  <span className="text-[12px] text-muted-foreground">
                    {categoryLabel(detail.category)}
                  </span>
                )}
              </div>
              <DetailRow label="请求 ID" value={detail.request_id} mono />
              <DetailRow label="时间" value={formatTime(detail.created_at)} mono />
              <DetailRow label="来源 IP" value={detail.client_ip ?? "-"} mono />
              <DetailRow label="请求" value={`${detail.method} ${detail.uri}`} mono />
              <DetailRow label="User-Agent" value={detail.user_agent ?? "-"} mono />
              <DetailRow
                label="上游响应"
                value={detail.status_code !== null ? `${detail.status_code} · ${detail.latency_ms}ms` : "-"}
                mono
              />
              {detail.matched_rule_name && (
                <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3">
                  <div className="mb-1 text-[11px] uppercase tracking-widest text-muted-foreground">
                    命中规则
                  </div>
                  <div className="text-[13px] font-medium text-foreground">
                    #{detail.matched_rule_id} {detail.matched_rule_name}
                  </div>
                  {detail.matched_data && (
                    <pre className="mt-2 overflow-x-auto rounded border border-border bg-[#090e15] p-2 font-mono text-[11.5px] leading-relaxed text-[#fbbf24]">
                      {detail.matched_data}
                    </pre>
                  )}
                </div>
              )}
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}

function DetailRow({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <div className="mb-0.5 text-[11px] uppercase tracking-widest text-muted-foreground">
        {label}
      </div>
      <div className={mono ? "break-all font-mono text-[12.5px] text-foreground" : "text-[13px]"}>
        {value}
      </div>
    </div>
  );
}

export default function LogsPage() {
  return (
    <Suspense
      fallback={
        <div className="p-6">
          <Skeleton className="h-96 w-full bg-muted/40" />
        </div>
      }
    >
      <LogsPageInner />
    </Suspense>
  );
}
