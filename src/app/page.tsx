"use client";

import { useEffect, useState, useCallback } from "react";
import Link from "next/link";
import {
  ShieldCheck,
  ShieldAlert,
  Globe,
  ListFilter,
  ArrowRight,
  Radar,
} from "lucide-react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Legend,
} from "recharts";
import { PageHeader } from "@/components/waf/page-header";
import {
  SeverityBadge,
  ActionBadge,
  CategoryLabel,
  StatusDot,
} from "@/components/waf/badges";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { formatTime, formatNumber } from "@/lib/format";
import { categoryLabel } from "@/components/waf/badges";

interface StatsData {
  totals: {
    apps: number;
    enabled_apps: number;
    rules: number;
    enabled_rules: number;
    blocked_24h: number;
    detected_24h: number;
    passed_24h: number;
  };
  trend: Array<{ date: string; blocked: number; detected: number; passed: number }>;
  categories: Array<{ category: string; count: number }>;
  top_ips: Array<{ ip: string; count: number }>;
  recent_events: Array<{
    id: string;
    client_ip: string | null;
    method: string;
    uri: string;
    action: string;
    matched_rule_name: string | null;
    category: string | null;
    severity: string | null;
    created_at: string;
  }>;
}

const PIE_COLORS = ["#fb4d6d", "#fb923c", "#fbbf24", "#60a5fa", "#a78bfa", "#2dd4bf", "#f472b6", "#34d399"];

const CHART_TOOLTIP_STYLE = {
  backgroundColor: "#0c131b",
  border: "1px solid rgba(148,163,184,0.15)",
  borderRadius: 6,
  fontSize: 12,
  color: "#e6edf3",
};

export default function DashboardPage() {
  const [data, setData] = useState<StatsData | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/stats", { cache: "no-store" });
      const json = (await res.json()) as { success: boolean; data?: StatsData; error?: string };
      if (!json.success || !json.data) throw new Error(json.error ?? "加载失败");
      setData(json.data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "加载失败");
    }
  }, []);

  useEffect(() => {
    load();
    const timer = setInterval(load, 30000);
    return () => clearInterval(timer);
  }, [load]);

  const pieData = (data?.categories ?? []).map((c) => ({
    name: categoryLabel(c.category),
    value: c.count,
  }));

  return (
    <div>
      <PageHeader
        title="态势总览"
        description="引擎运行状态、攻击趋势与最新安全事件 · 每 30 秒自动刷新"
      >
        <div className="flex items-center gap-2 rounded-md border border-border bg-card px-3 py-1.5">
          <StatusDot on label="拦截引擎运行中" />
        </div>
      </PageHeader>

      {error && (
        <div className="mb-4 rounded-md border border-destructive/40 bg-destructive/10 px-4 py-2.5 text-[13px] text-destructive">
          {error}
        </div>
      )}

      {/* 指标卡 */}
      <div className="mb-5 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <MetricCard
          icon={<ShieldAlert className="h-4 w-4 text-[#fb4d6d]" />}
          label="24H 拦截"
          value={data ? formatNumber(data.totals.blocked_24h) : null}
          sub={`检测告警 ${data ? formatNumber(data.totals.detected_24h) : "-"}`}
          accent="#fb4d6d"
        />
        <MetricCard
          icon={<ShieldCheck className="h-4 w-4 text-phosphor" />}
          label="24H 放行请求"
          value={data ? formatNumber(data.totals.passed_24h) : null}
          sub="经引擎检测通过"
          accent="#2dd4bf"
        />
        <MetricCard
          icon={<Globe className="h-4 w-4 text-[#60a5fa]" />}
          label="接入应用"
          value={data ? `${data.totals.enabled_apps} / ${data.totals.apps}` : null}
          sub="启用 / 总数"
          accent="#60a5fa"
        />
        <MetricCard
          icon={<ListFilter className="h-4 w-4 text-[#fbbf24]" />}
          label="启用规则"
          value={data ? `${data.totals.enabled_rules} / ${data.totals.rules}` : null}
          sub="启用 / 总数"
          accent="#fbbf24"
        />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        {/* 攻击趋势 */}
        <Card className="border-border bg-card xl:col-span-2">
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-[12px] font-medium uppercase tracking-widest text-muted-foreground">
              <Radar className="h-3.5 w-3.5 text-phosphor" />
              7 日流量与拦截趋势
            </CardTitle>
          </CardHeader>
          <CardContent className="h-64">
            {!data ? (
              <Skeleton className="h-full w-full bg-muted/40" />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.trend} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                  <defs>
                    <linearGradient id="gBlocked" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#fb4d6d" stopOpacity={0.35} />
                      <stop offset="100%" stopColor="#fb4d6d" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="gPassed" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stopColor="#2dd4bf" stopOpacity={0.3} />
                      <stop offset="100%" stopColor="#2dd4bf" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="rgba(148,163,184,0.08)" vertical={false} />
                  <XAxis
                    dataKey="date"
                    tick={{ fill: "#5c6b7e", fontSize: 11 }}
                    tickLine={false}
                    axisLine={{ stroke: "rgba(148,163,184,0.15)" }}
                    tickFormatter={(v: string) => v.slice(5)}
                  />
                  <YAxis
                    tick={{ fill: "#5c6b7e", fontSize: 11 }}
                    tickLine={false}
                    axisLine={false}
                    allowDecimals={false}
                  />
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                  <Area
                    type="monotone"
                    dataKey="passed"
                    name="放行"
                    stroke="#2dd4bf"
                    strokeWidth={1.5}
                    fill="url(#gPassed)"
                  />
                  <Area
                    type="monotone"
                    dataKey="blocked"
                    name="拦截"
                    stroke="#fb4d6d"
                    strokeWidth={1.5}
                    fill="url(#gBlocked)"
                  />
                  <Area
                    type="monotone"
                    dataKey="detected"
                    name="检测"
                    stroke="#fbbf24"
                    strokeWidth={1.2}
                    fill="transparent"
                    strokeDasharray="4 3"
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        {/* 攻击类型分布 */}
        <Card className="border-border bg-card">
          <CardHeader className="pb-0">
            <CardTitle className="text-[12px] font-medium uppercase tracking-widest text-muted-foreground">
              攻击类型分布
            </CardTitle>
          </CardHeader>
          <CardContent className="h-64">
            {!data ? (
              <Skeleton className="h-full w-full bg-muted/40" />
            ) : pieData.length === 0 ? (
              <EmptyHint text="暂无攻击事件" />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={pieData}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={52}
                    outerRadius={78}
                    paddingAngle={2}
                    strokeWidth={0}
                  >
                    {pieData.map((_, i) => (
                      <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                  <Legend
                    iconSize={8}
                    iconType="circle"
                    formatter={(v: string) => (
                      <span style={{ color: "#8b98a9", fontSize: 11.5 }}>{v}</span>
                    )}
                  />
                </PieChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>

        {/* Top 攻击来源 */}
        <Card className="border-border bg-card">
          <CardHeader className="pb-2">
            <CardTitle className="text-[12px] font-medium uppercase tracking-widest text-muted-foreground">
              TOP 攻击来源 IP
            </CardTitle>
          </CardHeader>
          <CardContent>
            {!data ? (
              <Skeleton className="h-40 w-full bg-muted/40" />
            ) : data.top_ips.length === 0 ? (
              <EmptyHint text="暂无攻击来源" />
            ) : (
              <div className="space-y-2">
                {data.top_ips.map((item, i) => {
                  const max = data.top_ips[0]?.count ?? 1;
                  return (
                    <div key={item.ip} className="flex items-center gap-2.5">
                      <span className="w-4 font-mono text-[11px] text-muted-foreground">
                        {String(i + 1).padStart(2, "0")}
                      </span>
                      <span className="w-28 truncate font-mono text-[12px] text-foreground">
                        {item.ip}
                      </span>
                      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted/50">
                        <div
                          className="h-full rounded-full bg-[#fb4d6d]/70"
                          style={{ width: `${Math.max(6, (item.count / max) * 100)}%` }}
                        />
                      </div>
                      <span className="w-10 text-right font-mono text-[11.5px] text-muted-foreground">
                        {item.count}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>

        {/* 最新安全事件 */}
        <Card className="border-border bg-card xl:col-span-2">
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between">
              <CardTitle className="text-[12px] font-medium uppercase tracking-widest text-muted-foreground">
                最新安全事件
              </CardTitle>
              <Link
                href="/logs"
                className="flex items-center gap-1 text-[12px] text-phosphor hover:underline"
              >
                查看全部 <ArrowRight className="h-3 w-3" />
              </Link>
            </div>
          </CardHeader>
          <CardContent className="px-0 pb-0">
            {!data ? (
              <div className="px-6 pb-4">
                <Skeleton className="h-40 w-full bg-muted/40" />
              </div>
            ) : data.recent_events.length === 0 ? (
              <EmptyHint text="暂无安全事件，可通过「应用接入」页的 WAF 网关地址发起测试请求验证拦截" />
            ) : (
              <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-left">
                <thead>
                  <tr className="border-y border-border text-[10.5px] uppercase tracking-wider text-muted-foreground">
                    <th className="px-6 py-2 font-medium">时间</th>
                    <th className="py-2 font-medium">动作</th>
                    <th className="py-2 font-medium">来源 IP</th>
                    <th className="py-2 font-medium">请求</th>
                    <th className="py-2 font-medium">命中规则</th>
                    <th className="py-2 font-medium">级别</th>
                  </tr>
                </thead>
                <tbody>
                  {data.recent_events.map((e) => (
                    <tr key={e.id} className="row-glow border-b border-border/60 text-[12.5px]">
                      <td className="px-6 py-2.5 font-mono text-[11.5px] text-muted-foreground">
                        {formatTime(e.created_at)}
                      </td>
                      <td className="py-2.5">
                        <ActionBadge value={e.action} />
                      </td>
                      <td className="py-2.5 font-mono text-[12px]">{e.client_ip ?? "-"}</td>
                      <td className="max-w-[220px] truncate py-2.5 font-mono text-[12px] text-muted-foreground">
                        <span className="text-foreground">{e.method}</span> {e.uri}
                      </td>
                      <td className="max-w-[200px] truncate py-2.5 text-[12px]">
                        {e.matched_rule_name ?? "-"}
                        <span className="ml-2 text-muted-foreground">
                          <CategoryLabel value={e.category} />
                        </span>
                      </td>
                      <td className="py-2.5">
                        <SeverityBadge value={e.severity} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function MetricCard({
  icon,
  label,
  value,
  sub,
  accent,
}: {
  icon: React.ReactNode;
  label: string;
  value: string | null;
  sub: string;
  accent: string;
}) {
  return (
    <Card className="relative overflow-hidden border-border bg-card">
      <div
        className="absolute inset-y-0 left-0 w-[2px]"
        style={{ background: accent, opacity: 0.7 }}
      />
      <CardContent className="px-4 py-3.5">
        <div className="flex items-center gap-2 text-[11px] uppercase tracking-widest text-muted-foreground">
          {icon}
          {label}
        </div>
        <div className="mt-2 font-mono text-[24px] font-semibold leading-none text-foreground">
          {value ?? <Skeleton className="h-6 w-16 bg-muted/40" />}
        </div>
        <div className="mt-1.5 text-[11.5px] text-muted-foreground">{sub}</div>
      </CardContent>
    </Card>
  );
}

function EmptyHint({ text }: { text: string }) {
  return (
    <div className="flex h-32 items-center justify-center text-[12.5px] text-muted-foreground">
      {text}
    </div>
  );
}
