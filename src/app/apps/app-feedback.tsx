"use client";

import { useEffect, useId, useRef, useState } from "react";
import { useI18n } from "@/lib/i18n";
import { describeAppIssue, type AppField, type AppIssue } from "@/lib/waf/app-issues";

/** 输入框中的序号按用户实际填写的非空项计数，文本域的行号保留空行。 */
function selectEntry(el: HTMLInputElement | HTMLTextAreaElement, row: number, byLine: boolean) {
  let count = 0;
  let start = 0;
  for (const part of el.value.split(byLine ? /\n/ : /[,\n]/)) {
    if (byLine || part.trim()) count++;
    if (count === row) {
      el.setSelectionRange(start, start + part.length);
      return;
    }
    start += part.length + 1;
  }
}

export function useAppFeedback() {
  const { t, fmt } = useI18n();
  const [tab, setTab] = useState("tabBasic");
  const [issue, setIssue] = useState<AppIssue | null>(null);
  const alert = useRef<HTMLDivElement>(null);
  const id = useId();
  const detail = issue && describeAppIssue(t.apps, issue);

  function showIssue(next: AppIssue) {
    setTab(describeAppIssue(t.apps, next).tab);
    setIssue(next);
  }

  function reset() {
    setIssue(null);
    setTab("tabBasic");
  }

  function field(name: AppField, index?: number) {
    const invalid = detail?.field === name && detail.index === index;
    const prefix = index ? fmt(tab === "tabRoutes" ? t.apps.routeNumber : t.apps.userNumber, { row: index }) : "";
    return {
      "aria-label": prefix ? `${prefix} · ${t.apps[name]}` : t.apps[name],
      "aria-invalid": invalid || undefined,
      "aria-describedby": invalid ? id : undefined,
    };
  }

  useEffect(() => {
    if (!issue || !alert.current) return;
    // 等待 Radix 挂载目标标签页并完成焦点切换。
    const timer = window.setTimeout(() => {
      const banner = alert.current;
      if (!banner) return;
      const target = banner.closest('[role="dialog"]')?.querySelector<HTMLElement>('[aria-invalid="true"]') ?? banner;
      target.focus({ preventScroll: true });
      target.scrollIntoView({ block: "center", inline: "nearest" });
      if (issue.row && (detail?.position === "lineNumber" || detail?.position === "itemNumber")
        && (target instanceof HTMLTextAreaElement || target instanceof HTMLInputElement)) {
        selectEntry(target, issue.row, detail.position === "lineNumber");
      }
    });
    return () => window.clearTimeout(timer);
  }, [issue, detail?.position, tab]);

  const banner = detail && detail.tab === tab ? (
    <div id={id} ref={alert} role="alert" tabIndex={-1}
      className="sticky top-0 z-10 mt-2 rounded-md border border-destructive/60 bg-card p-3 text-[13px] shadow-sm">
      <p className="font-medium text-destructive">{detail.path}</p>
      <p className="mt-1 break-words text-foreground">{detail.message}</p>
    </div>
  ) : null;

  return { tab, setTab, banner, field, showIssue, reset, clearIssue: () => setIssue(null) };
}

export type AppFieldProps = ReturnType<typeof useAppFeedback>["field"];
