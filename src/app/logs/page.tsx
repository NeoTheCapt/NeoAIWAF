"use client";

import { useEffect, useState, useCallback, Suspense } from "react";
import { useSearchParams, useRouter } from "next/navigation";
import { Download, Search, ChevronLeft, ChevronRight, Bot, ShieldAlert, ShieldX, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/waf/page-header";
import { SeverityBadge, ActionBadge, categoryLabel } from "@/components/waf/badges";
import { Badge } from "@/components/ui/badge";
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
  verdict: string | null;
  verdict_note: string | null;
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

const VERDICT_META: Record<string, { label: string; cls: string }> = {
  false_positive: { label: "误报", cls: "border-warning/40 bg-warning/10 text-warning" },
  missed: { label: "漏报", cls: "border-info/40 bg-info/10 text-info" },
  confirmed: { label: "确认攻击", cls: "border-danger/40 bg-danger/10 text-danger" },
};

function LogsPageInner() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const [items, setItems] = useState<LogItem[] | null>(null);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [apps, setApps] = useState<AppOption[]>([]);
  const [detail, setDetail] = useState<LogItem | null>(null);
  const [marking, setMarking] = useState(false);
  const [filters, setFilters] = useState({
    action: searchParams.get("action") ?? "",
    category: "",
    severity: "",
    app_id: "",
    ip: "",
    q: "",
    verdict: "",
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

  async function markVerdict(verdict: "false_positive" | "missed" | "confirmed") {
    if (!detail || marking) return;
    setMarking(true);
    try {
      const next = detail.verdict === verdict ? null : verdict;
      const res = await fetch(`/api/logs/${detail.id}/verdict`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ verdict: next }),
      });
      const json = (await res.json()) as ApiJson<{ verdict: string | null }>;
      if (!res.ok || !json.success) throw new Error(json.error ?? `HTTP ${res.status}`);
      const updated = { ...detail, verdict: json.data?.verdict ?? null };
      setDetail(updated);
      setItems((prev) => prev?.map((l) => (l.id === detail.id ? updated : l)) ?? prev);
      toast.success(next ? `已标记为${VERDICT_META[next].label}` : "已清除标记");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "标记失败");
    } finally {
      setMarking(false);
    }
  }

  /** 交给 AI 处理：按研判结果生成处置 prompt 跳转 AI 助手 */
  function handoffToAI() {
    if (!detail) return;
    const base = `日志记录 ID=${detail.id}：${detail.method} ${detail.uri}（来源 ${detail.client_ip ?? "未知"}，动作 ${detail.action}${detail.matched_rule_id ? `，命中规则 #${detail.matched_rule_id} ${detail.matched_rule_name ?? ""}` : ""}）。`;
    let prompt: string;
    if (detail.verdict === "false_positive") {
      prompt = `这条拦截已被标记为【误报】。${base}请用工具查询该日志与命中规则的完整内容，分析误报原因，然后给出压制误报的规则修改方案（例如收窄匹配范围或增加例外条件），征求我确认后执行修改。`;
    } else if (detail.verdict === "missed") {
      prompt = `这条请求已被标记为【漏报】（攻击被放行）。${base}请用工具查询该日志详情，分析攻击特征，然后编写一条能覆盖该攻击样本的新 SecRule（遵循平台 SecRule 子集或 CRS 异常评分风格），征求我确认后加入规则集。`;
    } else {
      prompt = `请用工具分析这条日志记录：${base}判断它是真实攻击还是误报，并给出处置建议。`;
    }
    router.push(`/chat?prompt=${encodeURIComponent(prompt)}`);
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
          <div className="relative w-full sm:w-auto">
            <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={filters.q}
              onChange={(e) => {
                setPage(1);
                setFilters({ ...filters, q: e.target.value });
              }}
              placeholder="搜索 URI"
              className="h-8 w-full border-input bg-raised pl-8 text-[12.5px] sm:w-52"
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
          <Select
            value={filters.verdict || "__all__"}
            onValueChange={(v) => {
              setPage(1);
              setFilters({ ...filters, verdict: v === "__all__" ? "" : v });
            }}
          >
            <SelectTrigger className="h-8 w-32 border-input bg-raised text-[12.5px]">
              <SelectValue placeholder="全部研判" />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="__all__">全部研判</SelectItem>
              <SelectItem value="unmarked">未研判</SelectItem>
              <SelectItem value="false_positive">误报</SelectItem>
              <SelectItem value="missed">漏报</SelectItem>
              <SelectItem value="confirmed">确认攻击</SelectItem>
            </SelectContent>
          </Select>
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
              <div className="overflow-x-auto">
              <table className="w-full min-w-[860px] text-left">
                <thead>
                  <tr className="border-b border-border text-[10.5px] uppercase tracking-wider text-muted-foreground">
                    <th className="px-5 py-2.5 font-medium">时间</th>
                    <th className="py-2.5 font-medium">动作</th>
                    <th className="py-2.5 font-medium">级别</th>
                    <th className="py-2.5 font-medium">来源 IP</th>
                    <th className="py-2.5 font-medium">请求</th>
                    <th className="py-2.5 font-medium">命中规则</th>
                    <th className="py-2.5 font-medium">研判</th>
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
                      <td className="py-2.5">
                        {log.verdict && VERDICT_META[log.verdict] ? (
                          <Badge
                            variant="outline"
                            className={`rounded border px-1.5 py-0 font-mono text-[10px] uppercase ${VERDICT_META[log.verdict].cls}`}
                          >
                            {VERDICT_META[log.verdict].label}
                          </Badge>
                        ) : (
                          <span className="text-[12px] text-muted-foreground">-</span>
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
              </div>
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
        <SheetContent className="w-full overflow-y-auto border-l border-border bg-card sm:w-[520px] sm:max-w-[520px]">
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

              {/* 研判处置 */}
              <section className="rounded-md border border-border bg-raised p-4">
                <div className="mb-3 flex items-center justify-between">
                  <h4 className="text-[11px] font-medium tracking-wider text-muted-foreground uppercase">
                    研判处置
                  </h4>
                  {detail.verdict && VERDICT_META[detail.verdict] ? (
                    <Badge
                      variant="outline"
                      className={`rounded border px-1.5 py-0 font-mono text-[10px] uppercase ${VERDICT_META[detail.verdict].cls}`}
                    >
                      {VERDICT_META[detail.verdict].label}
                    </Badge>
                  ) : (
                    <span className="text-[12px] text-muted-foreground">未研判</span>
                  )}
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={marking}
                    onClick={() => void markVerdict("false_positive")}
                    className="h-7 border-warning/40 bg-transparent text-[12px] text-warning hover:bg-warning/10"
                  >
                    <ShieldX className="mr-1 h-3.5 w-3.5" />
                    {detail.verdict === "false_positive" ? "取消误报" : "标记误报"}
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={marking}
                    onClick={() => void markVerdict("missed")}
                    className="h-7 border-info/40 bg-transparent text-[12px] text-info hover:bg-info/10"
                  >
                    <ShieldAlert className="mr-1 h-3.5 w-3.5" />
                    {detail.verdict === "missed" ? "取消漏报" : "标记漏报"}
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={marking}
                    onClick={() => void markVerdict("confirmed")}
                    className="h-7 border-danger/40 bg-transparent text-[12px] text-danger hover:bg-danger/10"
                  >
                    <ShieldCheck className="mr-1 h-3.5 w-3.5" />
                    {detail.verdict === "confirmed" ? "取消确认" : "确认攻击"}
                  </Button>
                </div>
                {(detail.verdict === "false_positive" || detail.verdict === "missed") && (
                  <Button
                    size="sm"
                    onClick={handoffToAI}
                    className="mt-3 h-7 bg-accent text-[12px] text-accent-foreground hover:bg-accent/90"
                  >
                    <Bot className="mr-1 h-3.5 w-3.5" />
                    交给 AI {detail.verdict === "false_positive" ? "压制误报" : "覆盖漏报"}
                  </Button>
                )}
              </section>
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
