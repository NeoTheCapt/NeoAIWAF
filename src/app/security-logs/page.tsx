"use client";

import { useCallback, useEffect, useState } from "react";
import { PageHeader } from "@/components/waf/page-header";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ChevronLeft, ChevronRight, Search } from "lucide-react";
import { toast } from "sonner";

interface SecurityLogItem {
  id: string;
  user_id: string | null;
  email: string | null;
  event: string;
  detail: string | null;
  ip: string | null;
  user_agent: string | null;
  created_at: string;
}

const EVENT_KEYS = [
  "login_success",
  "login_failed",
  "logout",
  "register",
  "user_role_change",
  "user_status_change",
] as const;

const EVENT_COLOR: Record<string, string> = {
  login_success: "border-emerald-400/40 bg-emerald-400/10 text-emerald-400",
  login_failed: "border-rose-400/40 bg-rose-400/10 text-rose-400",
  logout: "border-slate-400/40 bg-slate-400/10 text-slate-400",
  register: "border-sky-400/40 bg-sky-400/10 text-sky-400",
  user_role_change: "border-amber-400/40 bg-amber-400/10 text-amber-400",
  user_status_change: "border-amber-400/40 bg-amber-400/10 text-amber-400",
};

function formatTime(iso: string): string {
  const d = new Date(iso);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export default function SecurityLogsPage() {
  const { t } = useI18n();
  const [items, setItems] = useState<SecurityLogItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [eventFilter, setEventFilter] = useState("all");
  const [q, setQ] = useState("");
  const [loading, setLoading] = useState(true);
  const limit = 20;

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({ page: String(page), limit: String(limit) });
      if (eventFilter !== "all") params.set("event", eventFilter);
      if (q.trim()) params.set("q", q.trim());
      const res = await fetch(`/api/admin/security-logs?${params}`);
      const json = await res.json();
      if (json.success) {
        setItems(json.data.items);
        setTotal(json.data.total);
      } else {
        toast.error(t.secLogs.loadFailed);
      }
    } catch {
      toast.error(t.secLogs.loadFailed);
    } finally {
      setLoading(false);
    }
  }, [page, eventFilter, q, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const totalPages = Math.max(1, Math.ceil(total / limit));

  const eventLabel = (key: string): string => {
    const map = t.secLogs.events as Record<string, string>;
    return map[key] ?? key;
  };

  return (
    <div>
      <PageHeader title={t.secLogs.title} description={t.secLogs.subtitle} />

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Select
          value={eventFilter}
          onValueChange={(v) => {
            setEventFilter(v);
            setPage(1);
          }}
        >
          <SelectTrigger size="sm" className="h-8 w-[180px] font-mono text-[11.5px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t.secLogs.allEvents}</SelectItem>
            {EVENT_KEYS.map((k) => (
              <SelectItem key={k} value={k}>{eventLabel(k)}</SelectItem>
            ))}
          </SelectContent>
        </Select>
        <div className="relative">
          <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setPage(1);
            }}
            placeholder={t.secLogs.searchPlaceholder}
            className="h-8 w-[240px] pl-8 font-mono text-[11.5px]"
          />
        </div>
      </div>

      <div className="overflow-x-auto rounded-md border border-sidebar-border">
        <table className="w-full min-w-[880px] text-[12.5px]">
          <thead>
            <tr className="border-b border-sidebar-border bg-card/60 text-left">
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.secLogs.colTime}</th>
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.secLogs.colEvent}</th>
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.secLogs.colUser}</th>
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.secLogs.colIp}</th>
              <th className="px-3 py-2.5 font-mono text-[10.5px] uppercase tracking-wider text-muted-foreground">{t.secLogs.colDetail}</th>
            </tr>
          </thead>
          <tbody>
            {loading && items.length === 0 && (
              <tr><td colSpan={5} className="px-3 py-10 text-center text-muted-foreground">…</td></tr>
            )}
            {!loading && items.length === 0 && (
              <tr><td colSpan={5} className="px-3 py-10 text-center text-muted-foreground">{t.secLogs.empty}</td></tr>
            )}
            {items.map((log) => (
              <tr key={log.id} className="border-b border-sidebar-border/60 last:border-0 hover:bg-sidebar-accent/40">
                <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-muted-foreground">
                  {formatTime(log.created_at)}
                </td>
                <td className="px-3 py-2.5">
                  <Badge
                    variant="outline"
                    className={cn(
                      "font-mono text-[10px] uppercase",
                      EVENT_COLOR[log.event] ?? "border-slate-400/40 bg-slate-400/10 text-slate-400"
                    )}
                  >
                    {eventLabel(log.event)}
                  </Badge>
                </td>
                <td className="px-3 py-2.5 font-mono text-[11.5px] text-foreground">{log.email || "-"}</td>
                <td className="px-3 py-2.5 font-mono text-[11px] text-muted-foreground">{log.ip || "-"}</td>
                <td className="max-w-[360px] truncate px-3 py-2.5 text-muted-foreground" title={log.detail ?? undefined}>
                  {log.detail || "-"}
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
