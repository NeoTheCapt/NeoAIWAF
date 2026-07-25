// AI 审计：分析安全事件，流式生成审计报告并入库

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { createLLMClient, sseResponse } from "@/lib/llm";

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
  let body: { range?: RangeKey };
  try {
    body = (await request.json()) as { range?: RangeKey };
  } catch {
    body = {};
  }
  const range: RangeKey = body.range && RANGE_MS[body.range] ? body.range : "7d";
  const since = new Date(Date.now() - RANGE_MS[range]).toISOString();

  const client = getSupabaseClient();
  const { data: events, error } = await client
    .from("waf_logs")
    .select("client_ip, method, uri, action, matched_rule_name, category, severity, matched_data, created_at")
    .in("action", ["blocked", "detected"])
    .gte("created_at", since)
    .order("created_at", { ascending: false })
    .limit(200);
  if (error) {
    return new Response(JSON.stringify({ success: false, error: `读取安全事件失败: ${error.message}` }), {
      status: 500,
      headers: { "content-type": "application/json" },
    });
  }
  if (!events || events.length === 0) {
    return new Response(
      JSON.stringify({ success: false, error: "所选时间范围内没有安全事件，无法生成审计报告" }),
      { status: 400, headers: { "content-type": "application/json" } }
    );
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
    total_events: events.length,
    blocked: events.filter((e) => e.action === "blocked").length,
    detected: events.filter((e) => e.action === "detected").length,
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
    data: e.matched_data,
  }));

  const llm = createLLMClient(request);
  const systemPrompt = [
    "你是一名资深 Web 安全审计专家，负责分析 WAF 安全事件日志并输出中文审计报告。",
    "报告使用 Markdown，包含以下章节：",
    "1. 审计概览（事件总量、拦截/检测分布、时间范围）",
    "2. 攻击类型分析（各类别占比、典型手法解读）",
    "3. 异常行为识别（可疑 IP 行为画像：扫描、爆破、定向攻击等，指出证据）",
    "4. 重点事件复盘（挑选 3-5 个有代表性事件分析攻击意图）",
    "5. 风险评估（总体风险等级与依据）",
    "6. 防护建议（规则调优、策略加固的具体可执行建议，可给出 SecRule 示例）",
    "分析必须基于给定数据，不要编造不存在的事件。",
  ].join("\n");
  const userPrompt = [
    `时间范围: ${range}`,
    `聚合统计: ${JSON.stringify(summary)}`,
    `事件样本（最多30条）: ${JSON.stringify(samples)}`,
    "请生成审计报告。",
  ].join("\n\n");

  return sseResponse(async (send) => {
    const stream = llm.stream(
      [
        { role: "system", content: systemPrompt },
        { role: "user", content: userPrompt },
      ],
      { temperature: 0.3 }
    );
    let report = "";
    for await (const chunk of stream) {
      if (chunk.content) {
        const text = chunk.content.toString();
        report += text;
        send("delta", { text });
      }
    }

    // 报告入库
    const rangeHours = range === "24h" ? 24 : range === "7d" ? 168 : 720;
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
        stats: { ...summary, event_count: events.length } as never,
        report,
      })
      .select("id")
      .single();
    if (saveError) throw new Error(`报告保存失败: ${saveError.message}`);
    send("done", { report_id: saved.id });
  });
}
