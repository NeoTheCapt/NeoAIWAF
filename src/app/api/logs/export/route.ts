// 日志导出：CSV（最多 5000 行）

import { readPages } from "@/storage/database/pages";
import { NextRequest } from "next/server";
import { buildLogQuery, LogFilterError } from "../query";
import { fail } from "@/lib/api";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function csvEscape(value: unknown): string {
  let s = value === null || value === undefined ? "" : String(value);
  // 防止 CSV 公式注入：以 = + - @ 开头的值前加单引号
  if (/^[=+\-@]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export async function GET(request: NextRequest) {
  const guard = await requireAdmin(request);
  if (isGuardFail(guard)) return guard.response;
  try {
    const sp = new URLSearchParams(request.nextUrl.searchParams);
    if (!sp.get("to")) sp.set("to", new Date().toISOString());
    const data = await readPages("导出日志", (from, to) =>
      buildLogQuery(sp, "csv").range(from, to), 5000);

    const headers = [
      "时间",
      "动作",
      "客户端IP",
      "方法",
      "URI",
      "命中规则ID",
      "命中规则",
      "分类",
      "严重级别",
      "状态码",
      "耗时ms",
      "User-Agent",
      "请求ID",
    ];
    const lines = [headers.join(",")];
    for (const row of data) {
      lines.push(
        [
          row.created_at,
          row.action,
          row.client_ip,
          row.method,
          row.uri,
          row.matched_rule_id,
          row.matched_rule_name,
          row.category,
          row.severity,
          row.status_code,
          row.latency_ms,
          row.user_agent,
          row.request_id,
        ]
          .map(csvEscape)
          .join(",")
      );
    }
    const csv = "﻿" + lines.join("\r\n");
    const filename = `waf-logs-${new Date().toISOString().slice(0, 10)}.csv`;
    return new Response(csv, {
      status: 200,
      headers: {
        "content-type": "text/csv; charset=utf-8",
        "content-disposition": `attachment; filename="${filename}"`,
      },
    });
  } catch (err) {
    if (err instanceof LogFilterError) return fail(err.message);
    return fail(err instanceof Error ? err.message : "导出失败", 500);
  }
}
