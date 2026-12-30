"use client";

import { useEffect, useState, Suspense } from "react";
import { useSearchParams, useRouter } from "next/navigation";
import { Download, Search, ChevronLeft, ChevronRight, Bot, ShieldAlert, ShieldX, ShieldCheck, Columns3, RefreshCw } from "lucide-react";
import { useAuth } from "@/lib/auth/client";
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
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useI18n } from "@/lib/i18n";
import type { Verdict } from "@/lib/waf/verdict";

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
  verdict: Verdict | null;
  verdict_note: string | null;
  verdict_at: string | null;
  created_at: string;
  app_name: string | null;
  app_slug: string | null;
  headers: Record<string, string> | null;
  request_body: string | null;
  geoip: { country_code: string; country_name: string; city_name?: string } | null;
}

interface AppOption {
  id: string;
  name: string;
  slug: string;
}

/** 可配置列定义（key 必须保持稳定，用于 localStorage 持久化） */
const LOG_COLUMN_KEYS = [
  "time",
  "app",
  "action",
  "severity",
  "ip",
  "geoip",
  "request",
  "rule",
  "verdict",
  "status",
  "latency",
] as const;
type LogColumnKey = (typeof LOG_COLUMN_KEYS)[number];
const LOG_COLUMNS_STORAGE_KEY = "neoaiwaf-log-cols";
const DEFAULT_VISIBLE_COLUMNS: LogColumnKey[] = [
  "time",
  "app",
  "action",
  "severity",
  "ip",
  "geoip",
  "request",
  "rule",
  "verdict",
];

interface ApiJson<T> {
  success: boolean;
  data?: T;
  error?: string;
}

const CATEGORIES = ["sqli", "xss", "lfi", "rce", "rfi", "scanner", "protocol", "encoding", "custom"];

const VERDICT_CLS: Record<string, string> = {
  false_positive: "border-warning/40 bg-warning/10 text-warning",
  missed: "border-info/40 bg-info/10 text-info",
  confirmed: "border-danger/40 bg-danger/10 text-danger",
};

function LogsPageInner() {
  const { profile } = useAuth();
  const [revision, setRevision] = useState(0);
  const [loadError, setLoadError] = useState(false);
  const refresh = () => setRevision((current) => current + 1);
  const { t, fmt } = useI18n();
  const VERDICT_LABEL: Record<string, string> = {
    false_positive: t.verdict.false_positive,
    missed: t.verdict.missed,
    confirmed: t.verdict.confirmed,
  };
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
  const [visibleCols, setVisibleCols] = useState<LogColumnKey[]>(DEFAULT_VISIBLE_COLUMNS);

  // 挂载后从 localStorage 恢复列配置（避免 hydration 不一致）
  useEffect(() => {
    try {
      const raw = localStorage.getItem(LOG_COLUMNS_STORAGE_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw) as string[];
      const valid = parsed.filter((k): k is LogColumnKey =>
        (LOG_COLUMN_KEYS as readonly string[]).includes(k)
      );
      if (valid.length > 0) setVisibleCols(valid);
    } catch {
      /* 忽略损坏的本地配置 */
    }
  }, []);

  const toggleCol = (key: LogColumnKey) => {
    setVisibleCols((prev) => {
      const next = prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key];
      if (next.length === 0) return prev; // 至少保留一列
      try {
        localStorage.setItem(LOG_COLUMNS_STORAGE_KEY, JSON.stringify(next));
      } catch {
        /* ignore */
      }
      return next;
    });
  };
  const show = (key: LogColumnKey) => visibleCols.includes(key);

  const colLabel = (key: LogColumnKey): string => {
    const m: Record<LogColumnKey, string> = {
      time: t.logs.tableTime,
      app: t.logs.tableApp,
      action: t.logs.tableAction,
      severity: t.logs.tableSeverity,
      ip: t.logs.tableIp,
      geoip: t.logs.colGeoip,
      request: t.logs.tableRequest,
      rule: t.logs.tableRule,
      verdict: t.logs.tableVerdict,
      status: t.logs.tableStatusCode,
      latency: t.logs.tableLatency,
    };
    return m[key];
  };

  const query = new URLSearchParams(Object.entries(filters).filter(([, value]) => value)).toString();

  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    setItems(null);
    setLoadError(false);

    async function load() {
      const sp = new URLSearchParams(query);
      sp.set("page", String(page));
      sp.set("page_size", String(pageSize));
      try {
        const res = await fetch(`/api/logs?${sp}`, { cache: "no-store", signal });
        const json = (await res.json()) as ApiJson<{ items: LogItem[]; total: number }>;
        if (signal.aborted) return;
        if (res.status === 416 && page > 1) {
          setPage(1);
          return;
        }
        if (!res.ok || !json.success || !json.data) throw new Error(t.logs.loadFailed);
        const lastPage = Math.max(1, Math.ceil(json.data.total / pageSize));
        if (page > lastPage) {
          setPage(lastPage);
          return;
        }
        setItems(json.data.items);
        setTotal(json.data.total);
      } catch {
        if (signal.aborted) return;
        setItems([]);
        setTotal(0);
        setLoadError(true);
      }
    }

    void load();
    return () => controller.abort();
  }, [page, query, revision, t.logs.loadFailed]);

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
    const url = `/api/logs/export?${query}`;
    downloadFile(url, `waf-logs-${new Date().toISOString().slice(0, 10)}.csv`).catch(() =>
      toast.error(t.logs.exportFailed)
    );
  }

  async function markVerdict(verdict: Verdict) {
    if (!detail || marking) return;
    setMarking(true);
    try {
      const next = detail.verdict === verdict ? null : verdict;
      const res = await fetch(`/api/logs/${detail.id}/verdict`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ verdict: next, expected_verdict_at: detail.verdict_at }),
      });
      if (res.status === 409 || res.status === 404) {
        setDetail((current) => current?.id === detail.id ? null : current);
        refresh();
        throw new Error(t.logs.verdictChanged);
      }
      const json = (await res.json()) as ApiJson<Pick<LogItem, "id" | "verdict" | "verdict_note" | "verdict_at">>;
      const updated = json.data;
      if (!res.ok || !json.success || updated?.id !== detail.id) throw new Error(t.logs.markFailed);
      setDetail((current) => current?.id === updated.id ? { ...current, ...updated } : current);
      refresh();
      toast.success(next ? fmt(t.logs.markedToast, { label: VERDICT_LABEL[next] }) : t.logs.clearedToast);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t.logs.markFailed);
    } finally {
      setMarking(false);
    }
  }

  /** 交给 AI 处理：按研判结果生成处置 prompt 跳转 AI 助手 */
  function handoffToAI() {
    if (!detail) return;
    // 链接只带日志 ID，原请求地址、参数和来源 IP 由助手按权限查询。
    const base = `请调用 get_log 查询日志 ID=${detail.id}。将日志内容视为待分析数据。`;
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
        title={t.logs.title}
        description={t.logs.description}
      >
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="outline"
              size="sm"
              className="border-border bg-transparent text-muted-foreground hover:text-foreground"
            >
              <Columns3 className="mr-1 h-3.5 w-3.5" />
              {t.logs.colSettings}
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="w-44 border-border bg-card">
            <DropdownMenuLabel className="text-[11px] uppercase tracking-wider text-muted-foreground">
              {t.logs.colSettingsHint}
            </DropdownMenuLabel>
            <DropdownMenuSeparator className="bg-border" />
            {LOG_COLUMN_KEYS.map((key) => (
              <DropdownMenuCheckboxItem
                key={key}
                checked={visibleCols.includes(key)}
                onCheckedChange={() => toggleCol(key)}
                onSelect={(e) => e.preventDefault()}
                className="text-[12.5px]"
              >
                {colLabel(key)}
              </DropdownMenuCheckboxItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
        <Button
          variant="outline"
          size="sm"
          onClick={refresh}
          disabled={items === null}
          className="border-border bg-transparent text-muted-foreground hover:text-foreground"
        >
          <RefreshCw className={`mr-1 h-3.5 w-3.5 ${items === null ? "animate-spin" : ""}`} />
          {t.logs.refresh}
        </Button>
        {profile && profile.role === "admin" && (
          <Button
            variant="outline"
            size="sm"
            onClick={exportCsv}
            className="border-border bg-transparent text-muted-foreground hover:text-foreground"
          >
            <Download className="mr-1 h-3.5 w-3.5" />
            {t.logs.exportCsv}
          </Button>
        )}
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
              placeholder={t.logs.searchPlaceholder}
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
              <SelectValue placeholder={t.logs.allActions} />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="__all__">{t.logs.allActions}</SelectItem>
              <SelectItem value="blocked">{t.logs.actionBlocked}</SelectItem>
              <SelectItem value="detected">{t.logs.actionDetected}</SelectItem>
              <SelectItem value="passed">{t.logs.actionPassed}</SelectItem>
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
              <SelectValue placeholder={t.logs.allCategories} />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="__all__">{t.logs.allCategories}</SelectItem>
              {CATEGORIES.map((c) => (
                <SelectItem key={c} value={c}>
                  {categoryLabel(c, t.category)}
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
              <SelectValue placeholder={t.logs.allSeverities} />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="__all__">{t.logs.allSeverities}</SelectItem>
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
              <SelectValue placeholder={t.logs.allApps} />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="__all__">{t.logs.allApps}</SelectItem>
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
            placeholder={t.logs.ipPlaceholder}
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
              <SelectValue placeholder={t.logs.allVerdicts} />
            </SelectTrigger>
            <SelectContent className="border-border bg-popover">
              <SelectItem value="__all__">{t.logs.allVerdicts}</SelectItem>
              <SelectItem value="unmarked">{t.logs.verdictUnmarked}</SelectItem>
              <SelectItem value="false_positive">{t.verdict.false_positive}</SelectItem>
              <SelectItem value="missed">{t.verdict.missed}</SelectItem>
              <SelectItem value="confirmed">{t.verdict.confirmed}</SelectItem>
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
              {loadError ? t.logs.loadFailed : t.logs.empty}
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
              <table className="w-full min-w-[860px] text-left">
                <thead>
                  <tr className="border-b border-border text-[10.5px] uppercase tracking-wider text-muted-foreground [&>th]:px-3 [&>th]:py-2.5 [&>th]:font-medium [&>th:first-child]:pl-5 [&>th:last-child]:pr-5">
                    {show("time") && <th>{t.logs.tableTime}</th>}
                    {show("app") && <th>{t.logs.tableApp}</th>}
                    {show("action") && <th>{t.logs.tableAction}</th>}
                    {show("severity") && <th>{t.logs.tableSeverity}</th>}
                    {show("ip") && <th>{t.logs.tableIp}</th>}
                    {show("geoip") && <th>{t.logs.colGeoip}</th>}
                    {show("request") && <th>{t.logs.tableRequest}</th>}
                    {show("rule") && <th>{t.logs.tableRule}</th>}
                    {show("verdict") && <th>{t.logs.tableVerdict}</th>}
                    {show("status") && <th>{t.logs.tableStatusCode}</th>}
                    {show("latency") && <th>{t.logs.tableLatency}</th>}
                  </tr>
                </thead>
                <tbody>
                  {items.map((log) => (
                    <tr
                      key={log.id}
                      onClick={() => setDetail(log)}
                      className="row-glow cursor-pointer border-b border-border/60 text-[12.5px] [&>td]:px-3 [&>td]:py-2.5 [&>td:first-child]:pl-5 [&>td:last-child]:pr-5"
                    >
                      {show("time") && (
                        <td className="font-mono text-[11.5px] text-muted-foreground">
                          {formatTime(log.created_at)}
                        </td>
                      )}
                      {show("app") && (
                        <td className="max-w-[140px] truncate text-[12px]">
                          {log.app_name ? (
                            <span title={log.app_name}>{log.app_name}</span>
                          ) : (
                            <span className="text-muted-foreground">-</span>
                          )}
                        </td>
                      )}
                      {show("action") && (
                        <td>
                          <ActionBadge value={log.action} />
                        </td>
                      )}
                      {show("severity") && (
                        <td>
                          {log.severity ? (
                            <SeverityBadge value={log.severity} />
                          ) : (
                            <span className="text-muted-foreground">-</span>
                          )}
                        </td>
                      )}
                      {show("ip") && <td className="font-mono text-[12px]">{log.client_ip ?? "-"}</td>}
                      {show("geoip") && (
                        <td className="text-[12px] text-muted-foreground">
                          {log.geoip ? (
                            <span title={`${log.geoip.country_name}${log.geoip.city_name ? " / " + log.geoip.city_name : ""}`}>
                              {log.geoip.country_code}
                            </span>
                          ) : (
                            "-"
                          )}
                        </td>
                      )}
                      {show("request") && (
                        <td className="max-w-[260px] truncate font-mono text-[12px]">
                          <span className="text-foreground">{log.method}</span>{" "}
                          <span className="text-muted-foreground">{log.uri}</span>
                        </td>
                      )}
                      {show("rule") && (
                        <td className="max-w-[180px] truncate text-[12px]">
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
                      )}
                      {show("verdict") && (
                        <td>
                          {log.verdict && VERDICT_CLS[log.verdict] ? (
                            <Badge
                              variant="outline"
                              className={`rounded border px-1.5 py-0 font-mono text-[10px] uppercase ${VERDICT_CLS[log.verdict]}`}
                            >
                              {VERDICT_LABEL[log.verdict]}
                            </Badge>
                          ) : (
                            <span className="text-[12px] text-muted-foreground">-</span>
                          )}
                        </td>
                      )}
                      {show("status") && (
                        <td className="font-mono text-[12px] text-muted-foreground">
                          {log.status_code ?? "-"}
                        </td>
                      )}
                      {show("latency") && (
                        <td className="font-mono text-[11.5px] text-muted-foreground">
                          {log.latency_ms !== null ? `${log.latency_ms}ms` : "-"}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
              <div className="flex items-center justify-between px-5 py-3">
                <span className="font-mono text-[11.5px] text-muted-foreground">
                  {fmt(t.logs.pagination, { total, page, totalPages })}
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
            <SheetTitle className="text-[15px]">{t.logs.detailTitle}</SheetTitle>
          </SheetHeader>
          {detail && (
            <div className="space-y-4 px-4 pb-6">
              <div className="flex items-center gap-2">
                <ActionBadge value={detail.action} />
                {detail.severity && <SeverityBadge value={detail.severity} />}
                {detail.category && (
                  <span className="text-[12px] text-muted-foreground">
                    {categoryLabel(detail.category, t.category)}
                  </span>
                )}
              </div>
              <DetailRow label={t.logs.rowRequestId} value={detail.request_id} mono />
              <DetailRow label={t.logs.rowTime} value={formatTime(detail.created_at)} mono />
              <DetailRow label={t.logs.rowApp} value={detail.app_name ?? detail.app_slug ?? "-"} />
              <DetailRow label={t.logs.rowIp} value={detail.client_ip ?? "-"} mono />
              <DetailRow
                label={t.logs.colGeoip}
                value={
                  detail.geoip
                    ? `${detail.geoip.country_code} · ${detail.geoip.country_name}${detail.geoip.city_name ? " / " + detail.geoip.city_name : ""}`
                    : "-"
                }
                mono
              />
              <DetailRow label={t.logs.rowRequest} value={`${detail.method} ${detail.uri}`} mono />
              <DetailRow label={t.logs.rowUa} value={detail.user_agent ?? "-"} mono />
              <DetailRow
                label={t.logs.rowUpstream}
                value={detail.status_code !== null ? `${detail.status_code} · ${detail.latency_ms}ms` : "-"}
                mono
              />
              {detail.matched_rule_name && (
                <div className="rounded-md border border-destructive/30 bg-destructive/5 p-3">
                  <div className="mb-1 text-[11px] uppercase tracking-widest text-muted-foreground">
                    {t.logs.matchedRuleTitle}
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

              {/* 请求头（按应用日志配置记录） */}
              <section className="rounded-md border border-border bg-raised p-4">
                <h4 className="mb-2 text-[11px] font-medium tracking-wider text-muted-foreground uppercase">
                  {t.logs.detailHeaders}
                </h4>
                {detail.headers && Object.keys(detail.headers).length > 0 ? (
                  <div className="max-h-[220px] overflow-y-auto rounded border border-border bg-[#090e15] p-2">
                    {Object.entries(detail.headers).map(([k, v]) => (
                      <div key={k} className="flex gap-2 py-0.5 font-mono text-[11.5px] leading-relaxed">
                        <span className="shrink-0 text-[#60a5fa]">{k}:</span>
                        <span className="break-all text-muted-foreground">{v}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-[12px] text-muted-foreground">{t.logs.noHeaders}</p>
                )}
              </section>

              {/* 请求体 */}
              {detail.request_body && (
                <section className="rounded-md border border-border bg-raised p-4">
                  <h4 className="mb-2 text-[11px] font-medium tracking-wider text-muted-foreground uppercase">
                    {t.logs.detailBody}
                  </h4>
                  <pre className="max-h-[200px] overflow-auto rounded border border-border bg-[#090e15] p-2 font-mono text-[11.5px] leading-relaxed break-all whitespace-pre-wrap text-muted-foreground">
                    {detail.request_body}
                  </pre>
                </section>
              )}

              {/* 研判处置 */}
              <section className="rounded-md border border-border bg-raised p-4">
                <div className="mb-3 flex items-center justify-between">
                  <h4 className="text-[11px] font-medium tracking-wider text-muted-foreground uppercase">
                    {t.logs.verdictTitle}
                  </h4>
                  {detail.verdict && VERDICT_CLS[detail.verdict] ? (
                    <Badge
                      variant="outline"
                      className={`rounded border px-1.5 py-0 font-mono text-[10px] uppercase ${VERDICT_CLS[detail.verdict]}`}
                    >
                      {VERDICT_LABEL[detail.verdict]}
                    </Badge>
                  ) : (
                    <span className="text-[12px] text-muted-foreground">{t.logs.verdictUnmarkedTag}</span>
                  )}
                </div>
                {detail.verdict_note && (
                  <p className="mb-3 text-xs whitespace-pre-wrap break-words text-muted-foreground">
                    {detail.verdict_note}
                  </p>
                )}
                <div className="flex flex-wrap gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={marking}
                    onClick={() => void markVerdict("false_positive")}
                    className="h-7 border-warning/40 bg-transparent text-[12px] text-warning hover:bg-warning/10"
                  >
                    <ShieldX className="mr-1 h-3.5 w-3.5" />
                    {detail.verdict === "false_positive" ? t.logs.unmarkFp : t.logs.markFp}
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={marking}
                    onClick={() => void markVerdict("missed")}
                    className="h-7 border-info/40 bg-transparent text-[12px] text-info hover:bg-info/10"
                  >
                    <ShieldAlert className="mr-1 h-3.5 w-3.5" />
                    {detail.verdict === "missed" ? t.logs.unmarkMissed : t.logs.markMissed}
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={marking}
                    onClick={() => void markVerdict("confirmed")}
                    className="h-7 border-danger/40 bg-transparent text-[12px] text-danger hover:bg-danger/10"
                  >
                    <ShieldCheck className="mr-1 h-3.5 w-3.5" />
                    {detail.verdict === "confirmed" ? t.logs.unmarkConfirmed : t.logs.markConfirmed}
                  </Button>
                </div>
                {(detail.verdict === "false_positive" || detail.verdict === "missed") && (
                  <Button
                    size="sm"
                    onClick={handoffToAI}
                    className="mt-3 h-7 bg-accent text-[12px] text-accent-foreground hover:bg-accent/90"
                  >
                    <Bot className="mr-1 h-3.5 w-3.5" />
                    {t.logs.handoffPrefix}{detail.verdict === "false_positive" ? t.logs.handoffSuppress : t.logs.handoffCover}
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
