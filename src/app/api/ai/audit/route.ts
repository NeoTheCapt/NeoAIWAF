// AI 审计：分析安全事件，流式生成审计报告并入库
// 模型配置优先，未配置时沿用平台生成参数。

import { maskMatchedData } from "@/lib/waf/log-privacy";
import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { auditCounts, auditWindow } from "@/lib/ai/audit-counts";
import { fail } from "@/lib/api";
import { sseResponse } from "@/lib/llm";
import { chatStream } from "@/lib/llm/provider";
import { loadWafSettings } from "@/lib/waf/store";
import { generationDisabled } from "@/lib/ai/features";
import { isGuardFail, requireAdmin } from "@/lib/auth/guard";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 120;

type RangeKey = "24h" | "7d" | "30d";

const RANGE_MS: Record<RangeKey, number> = {
  "24h": 24 * 3600 * 1000,
  "7d": 7 * 24 * 3600 * 1000,
  "30d": 30 * 24 * 3600 * 1000,
};

export async function POST(request: NextRequest) {
  // 旧接口会直接归档报告，与助手的归档写操作保持相同权限。
  const auth = await requireAdmin(request);
  if (isGuardFail(auth)) return auth.response;
  let settings: Awaited<ReturnType<typeof loadWafSettings>>;
  try {
    settings = await loadWafSettings();
    if (!settings.aiAuditEnabled) return fail(generationDisabled, 403);
  } catch {
    return fail("无法读取 AI 功能配置，请稍后重试", 503);
  }
  let body: { range?: RangeKey };
  try {
    body = (await request.json()) as { range?: RangeKey };
  } catch {
    body = {};
  }
  const range = body?.range && Object.hasOwn(RANGE_MS, body.range) ? body.range : "7d";
  const rangeHours = RANGE_MS[range] / 3_600_000;
  const window = auditWindow(rangeHours);

  const client = getSupabaseClient();
  const { data: events, error } = await client
    .from("waf_logs")
    .select("client_ip, method, uri, action, matched_rule_name, category, severity, matched_data, created_at")
    .in("action", ["blocked", "detected"])
    .gte("created_at", window.since)
    .lt("created_at", window.until)
    .order("created_at", { ascending: false })
    .order("id", { ascending: false })
    .limit(200);
  if (error) return fail(`读取安全事件失败: ${error.message}`, 500);
  if (!events?.length) return fail("所选时间范围内没有安全事件，无法生成审计报告");
  let totals;
  try {
    totals = await auditCounts(client, window);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "审计统计失败", 500);
  }

  // 聚合统计供 AI 分析
  const catMap = new Map<string, number>();
  const ipMap = new Map<string, number>();
  const uriMap = new Map<string, number>();
  for (const e of events) {
    if (e.category) catMap.set(e.category, (catMap.get(e.category) ?? 0) + 1);
    if (e.client_ip) ipMap.set(e.client_ip, (ipMap.get(e.client_ip) ?? 0) + 1);
    if (e.uri) uriMap.set(e.uri, (uriMap.get(e.uri) ?? 0) + 1);
  }
  const sortTop = (m: Map<string, number>, n: number) =>
    Array.from(m.entries()).sort((a, b) => b[1] - a[1]).slice(0, n);

  const summary = {
    range,
    ...totals,
    total_events: totals.event_count,
    sample_size: events.length,
    top_categories: sortTop(catMap, 10).map(([k, v]) => ({ category: k, count: v })),
    top_ips: sortTop(ipMap, 10).map(([k, v]) => ({ ip: k, count: v })),
    top_uris: sortTop(uriMap, 10).map(([k, v]) => ({ uri: k, count: v })),
  };
  const samples = events.slice(0, 30).map((e) => ({
    time: e.created_at,
    ip: e.client_ip,
    method: e.method,
    uri: e.uri,
    rule: e.matched_rule_name,
    category: e.category,
    severity: e.severity,
    data: maskMatchedData(e.matched_data),
  }));

  const systemPrompt = [
    "你是一名资深 Web 安全审计专家，负责分析 WAF 安全事件日志并输出中文审计报告。",
    "报告使用 Markdown，包含以下章节：",
    "1. 审计概览（事件总量、拦截/检测分布、时间范围）",
    "2. 攻击类型分析（各类别占比、典型手法解读）",
    "3. 异常行为识别（可疑 IP 行为画像：扫描、爆破、定向攻击等，指出证据）",
    "4. 重点事件复盘（挑选 3-5 个有代表性事件分析攻击意图）",
    "5. 风险评估（总体风险等级与依据）",
    "6. 防护建议（规则调优、策略加固的具体可执行建议，可给出 SecRule 示例）",
    "分析必须基于给定数据。总量使用全量计数，分类、IP、URI 排名仅来自最近 sample_size 条事件，必须注明抽样范围。",
  ].join("\n");
  const userPrompt = [
    `时间范围: ${range}`,
    `聚合统计: ${JSON.stringify(summary)}`,
    `事件样本（最多30条）: ${JSON.stringify(samples)}`,
    "请生成审计报告。",
  ].join("\n\n");

  return sseResponse(async (send) => {
    const { stream } = await chatStream(
      request,
      [
        { role: "system", content: systemPrompt },
        { role: "user", content: userPrompt },
      ],
      { temperature: settings.aiTemperature ?? 0.3, maxTokens: settings.aiMaxTokens }
    );
    let report = "";
    for await (const text of stream) {
      report += text;
      send("delta", { text });
    }

    // 报告入库
    const title = `${rangeHours === 24 ? "24 小时" : rangeHours === 168 ? "7 天" : "30 天"}安全审计报告`;
    // 从报告正文提取首个非标题段落作为摘要
    const excerpt =
      report
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find((l) => l && !l.startsWith("#") && !l.startsWith("-") && !l.startsWith("|"))
        ?.slice(0, 200) ?? "";
    const { data: saved, error: saveError } = await client
      .from("audit_reports")
      .insert({
        title: `${title} · ${new Date().toLocaleString("zh-CN", { hour12: false })}`,
        range_hours: rangeHours,
        summary: excerpt,
        stats: summary,
        report,
      })
      .select("id")
      .single();
    if (saveError) throw new Error(`报告保存失败: ${saveError.message}`);
    send("done", { report_id: saved.id });
  });
}
