"use client";

import { cn } from "@/lib/utils";

const SEVERITY_STYLE: Record<string, string> = {
  critical: "text-[#fb4d6d] border-[#fb4d6d]/40 bg-[#fb4d6d]/10",
  high: "text-[#fb923c] border-[#fb923c]/40 bg-[#fb923c]/10",
  medium: "text-[#fbbf24] border-[#fbbf24]/40 bg-[#fbbf24]/10",
  low: "text-[#60a5fa] border-[#60a5fa]/40 bg-[#60a5fa]/10",
};

const ACTION_STYLE: Record<string, string> = {
  blocked: "text-[#fb4d6d] border-[#fb4d6d]/40 bg-[#fb4d6d]/10",
  detected: "text-[#fbbf24] border-[#fbbf24]/40 bg-[#fbbf24]/10",
  passed: "text-[#2dd4bf] border-[#2dd4bf]/40 bg-[#2dd4bf]/10",
};

const CATEGORY_LABEL: Record<string, string> = {
  sqli: "SQL 注入",
  xss: "XSS 跨站脚本",
  lfi: "路径穿越",
  rce: "命令执行",
  rfi: "远程文件包含",
  scanner: "扫描器探测",
  protocol: "协议违规",
  encoding: "编码异常",
  custom: "自定义",
};

export function SeverityBadge({ value }: { value: string | null | undefined }) {
  const key = (value ?? "medium").toLowerCase();
  return (
    <span
      className={cn(
        "inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wider",
        SEVERITY_STYLE[key] ?? SEVERITY_STYLE.medium
      )}
    >
      {key}
    </span>
  );
}

export function ActionBadge({ value }: { value: string | null | undefined }) {
  const key = (value ?? "passed").toLowerCase();
  const label = key === "blocked" ? "已拦截" : key === "detected" ? "仅检测" : "已放行";
  return (
    <span
      className={cn(
        "inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wider",
        ACTION_STYLE[key] ?? ACTION_STYLE.passed
      )}
    >
      {label}
    </span>
  );
}

export function CategoryLabel({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="text-muted-foreground">-</span>;
  return <span className="text-[12.5px]">{CATEGORY_LABEL[value] ?? value}</span>;
}

export function StatusDot({ on, label }: { on: boolean; label?: string }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span
        className={cn(
          "inline-block h-1.5 w-1.5 rounded-full",
          on ? "bg-phosphor pulse-dot" : "bg-[#5c6b7e]"
        )}
      />
      {label && <span className="text-[12px] text-muted-foreground">{label}</span>}
    </span>
  );
}

export function categoryLabel(value: string | null | undefined): string {
  if (!value) return "-";
  return CATEGORY_LABEL[value] ?? value;
}
