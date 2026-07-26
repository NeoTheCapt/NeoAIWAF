"use client";

import { useCallback, useEffect, useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  Search,
  RefreshCw,
} from "lucide-react";
import { toast } from "sonner";
import { PageHeader } from "@/components/waf/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

interface SystemLogItem {
  id: string;
  level: string;
  category: string;
  message: string;
  metadata: Record<string, unknown> | null;
  created_at: string;
}

const LEVEL_COLOR: Record<string, string> = {
  debug: "border-slate-400/40 bg-slate-400/10 text-slate-400",
  info: "border-sky-400/40 bg-sky-400/10 text-sky-400",
  warn: "border-amber-400/40 bg-amber-400/10 text-amber-400",
  error: "border-red-400/40 bg-red-400/10 text-red-400",
};

const CATEGORY_COLOR: Record<string, string> = {
  system: "border-violet-400/40 bg-violet-400/10 text-violet-400",
  ai: "border-teal-400/40 bg-teal-400/10 text-teal-400",
  auth: "border-blue-400/40 bg-blue-400/10 text-blue-400",
  gateway: "border-emerald-400/40 bg-emerald-400/10 text-emerald-400",
  waf: "border-orange-400/40 bg-orange-400/10 text-orange-400",
  audit: "border-cyan-400/40 bg-cyan-400/10 text-cyan-400",
};

function formatTime(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleString("zh-CN", { hour12: false, month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function formatMeta(meta: Record<string, unknown> | null): string {
  if (!meta) return "-";
  try {
    return JSON.stringify(meta);
  } catch {
    return "-";
  }
}

export default function SystemLogsPage() {
  const { t } = useI18n();
  const [items, setItems] = useState<SystemLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [levelFilter, setLevelFilter] = useState("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [q, setQ] = useState("");
  const [loading, setLoading] = useState(true);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const limit = 20;

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({ page: String(page), limit: String(limit) });
      if (levelFilter !== "all") params.set("level", levelFilter);
      if (categoryFilter !== "all") params.set("category", categoryFilter);
      if (q.trim()) params.set("q", q.trim());
      const res = await fetch(`/api/admin/system-logs?${params}`);
      const json = await res.json();
      if (json.success) {
        setItems(json.data.items);
        setTotal(json.data.total);
      } else {
        toast.error(t.systemLogs.loadFailed);
      }
    } catch {
      toast.error(t.systemLogs.loadFailed);
    } finally {
      setLoading(false);
    }
  }, [page, levelFilter, categoryFilter, q, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const totalPages = Math.max(1, Math.ceil(total / limit));

  return (
    <div>
      <PageHeader
        title={t.systemLogs.title}
        description={t.systemLogs.description}
      >
        <Button variant="outline" size="sm" className="h-8 gap-1.5" onClick={() => void load()} disabled={loading}>
          <RefreshCw className={cn("h-3.5 w-3.5", loading && "animate-spin")} />
          {t.systemLogs.refresh}
        </Button>
      </PageHeader>

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Select
          value={levelFilter}
          onValueChange={(v) => { setLevelFilter(v); setPage(1); }}
        >
          <SelectTrigger size="sm" className="h-8 w-[130px] font-mono text-[11.5px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t.systemLogs.allLevels}</SelectItem>
            <SelectItem value="debug">DEBUG</SelectItem>
            <SelectItem value="info">INFO</SelectItem>
            <SelectItem value="warn">WARN</SelectItem>
            <SelectItem value="error">ERROR</SelectItem>
          </SelectContent>
        </Select>
        <Select
          value={categoryFilter}
          onValueChange={(v) => { setCategoryFilter(v); setPage(1); }}
        >
          <SelectTrigger size="sm" className="h-8 w-[140px] font-mono text-[11.5px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t.systemLogs.allCategories}</SelectItem>
            <SelectItem value="system">SYSTEM</SelectItem>
            <SelectItem value="ai">AI</SelectItem>
            <SelectItem value="auth">AUTH</SelectItem>
            <SelectItem value="gateway">GATEWAY</SelectItem>
            <SelectItem value="waf">WAF</SelectItem>
            <SelectItem value="audit">AUDIT</SelectItem>
          </SelectContent>
        </Select>
        <div className="relative">
          <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={q}
            onChange={(e) => { setQ(e.target.value); setPage(1); }}
            placeholder={t.systemLogs.search}
            className="h-8 w-[240px] pl-8 font-mono text-[11.5px]"
          />
        </div>
      </div>

      <div className="overflow-x-auto rounded-md border border-sidebar-border">
        <table className="w-full min-w-[960px] text-[12.5px]">
          <thead>
            <tr className="border-b border-sidebar-border bg-card/60 text-left">
              <th className="w-[140px] px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.systemLogs.time}</th>
              <th className="w-[80px] px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.systemLogs.level}</th>
              <th className="w-[90px] px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.systemLogs.category}</th>
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.systemLogs.message}</th>
              <th className="w-[80px] px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.systemLogs.detail}</th>
            </tr>
          </thead>
          <tbody>
            {loading && items.length === 0 && (
              <tr><td colSpan={5} className="px-3 py-10 text-center text-muted-foreground">…</td></tr>
            )}
            {!loading && items.length === 0 && (
              <tr><td colSpan={5} className="px-3 py-10 text-center text-muted-foreground">{t.systemLogs.empty}</td></tr>
            )}
            {items.map((log) => (
              <tr key={log.id} className="group border-b border-sidebar-border/60 last:border-0 hover:bg-sidebar-accent/40">
                <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-muted-foreground">
                  {formatTime(log.created_at)}
                </td>
                <td className="px-3 py-2.5">
                  <Badge
                    variant="outline"
                    className={cn("font-mono text-[10px] uppercase", LEVEL_COLOR[log.level] ?? LEVEL_COLOR.info)}
                  >
                    {log.level}
                  </Badge>
                </td>
                <td className="px-3 py-2.5">
                  <Badge
                    variant="outline"
                    className={cn("font-mono text-[10px] uppercase", CATEGORY_COLOR[log.category] ?? CATEGORY_COLOR.system)}
                  >
                    {log.category}
                  </Badge>
                </td>
                <td className="max-w-[480px] px-3 py-2.5">
                  <div className="truncate text-foreground" title={log.message}>{log.message}</div>
                  {expandedId === log.id && log.metadata && (
                    <pre className="mt-1.5 max-h-[200px] overflow-auto rounded bg-sidebar-accent/60 p-2 font-mono text-[11px] text-muted-foreground">
                      {JSON.stringify(log.metadata, null, 2)}
                    </pre>
                  )}
                </td>
                <td className="px-3 py-2.5">
                  {log.metadata && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-6 px-2 font-mono text-[10px] text-muted-foreground"
                      onClick={() => setExpandedId(expandedId === log.id ? null : log.id)}
                    >
                      {expandedId === log.id ? "−" : "+"}
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-3 flex items-center justify-between">
        <span className="font-mono text-[11px] text-muted-foreground">
          {total} · {page}/{totalPages}
        </span>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            className="h-7"
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
          >
            <ChevronLeft className="h-3.5 w-3.5" />
          </Button>
          <Button
            variant="outline"
            size="sm"
            className="h-7"
            disabled={page >= totalPages}
            onClick={() => setPage((p) => p + 1)}
          >
            <ChevronRight className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>
    </div>
  );
}
