"use client";

import { cn } from "@/lib/utils";
import { useI18n } from "@/lib/i18n";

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

type CategoryMap = Record<string, string>;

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
  const { t } = useI18n();
  const key = (value ?? "passed").toLowerCase();
  const label =
    key === "blocked" ? t.action.blocked : key === "detected" ? t.action.detected : t.action.passed;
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
  const { t } = useI18n();
  if (!value) return <span className="text-muted-foreground">-</span>;
  return <span className="text-[12.5px]">{(t.category as CategoryMap)[value] ?? value}</span>;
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

/** 纯函数版本：由调用方传入语言包中的分类映射（t.category） */
export function categoryLabel(
  value: string | null | undefined,
  labels?: CategoryMap
): string {
  if (!value) return "-";
  return labels?.[value] ?? value;
}
