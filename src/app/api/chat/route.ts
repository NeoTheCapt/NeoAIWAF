// AI Chatbot：WAF 安全顾问（SSE 流式）

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { createLLMClient, sseResponse } from "@/lib/llm";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type ChatMessage = { role: "user" | "assistant"; content: string };

async function buildContextDigest(): Promise<string> {
  const client = getSupabaseClient();
  const since24h = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  const [appsRes, rulesRes, blockedRes, recentRes] = await Promise.all([
    client.from("protected_apps").select("id", { count: "exact", head: true }),
    client.from("waf_rules").select("id", { count: "exact", head: true }).eq("enabled", true),
    client
      .from("waf_logs")
      .select("id", { count: "exact", head: true })
      .eq("action", "blocked")
      .gte("created_at", since24h),
    client
      .from("waf_logs")
      .select("category, uri")
      .in("action", ["blocked", "detected"])
      .order("created_at", { ascending: false })
      .limit(10),
  ]);

  const catCount = new Map<string, number>();
  for (const row of recentRes.data ?? []) {
    const cat = (row.category as string) ?? "unknown";
    catCount.set(cat, (catCount.get(cat) ?? 0) + 1);
  }
  const topCats = Array.from(catCount.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([c, n]) => `${c}(${n})`)
    .join(", ");

  return [
    `接入应用数: ${appsRes.count ?? 0}`,
    `启用规则数: ${rulesRes.count ?? 0}`,
    `24h 拦截数: ${blockedRes.count ?? 0}`,
    `近期攻击类型分布: ${topCats || "暂无攻击事件"}`,
  ].join("\n");
}

export async function POST(request: NextRequest) {
  try {
    const body = (await request.json()) as { messages?: ChatMessage[] };
    const history = (body.messages ?? [])
      .filter((m) => m && typeof m.content === "string" && ["user", "assistant"].includes(m.role))
      .slice(-20);
    if (history.length === 0 || history[history.length - 1].role !== "user") {
      return new Response(JSON.stringify({ success: false, error: "消息列表不能为空" }), {
        status: 400,
        headers: { "content-type": "application/json" },
      });
    }

    let digest = "平台运行数据暂不可用";
    try {
      digest = await buildContextDigest();
    } catch {
      // 上下文构建失败不阻断对话
    }

    const systemPrompt = [
      "你是 Aegis AI WAF 平台的内置安全顾问，精通 ModSecurity、OWASP Core Rule Set、Web 攻击防护与 SecRule 编写调试。",
      "回答要求：使用中文；结构清晰；涉及规则时给出可直接使用的 SecRule 示例（使用代码块）；",
      "支持的操作符包括 @rx、@pm、@pmFromFile、@contains、@streq、@beginsWith、@endsWith、@within、@gt/@ge/@lt/@eq、@detectSQLi、@detectXSS、@validateUrlEncoding、@validateUtf8Encoding、@ipMatch；",
      "支持的变量包括 ARGS、ARGS_NAMES、REQUEST_URI、REQUEST_METHOD、QUERY_STRING、REQUEST_BODY、REQUEST_HEADERS:Name、REQUEST_COOKIES、REMOTE_ADDR、CONTENT_TYPE；",
      "支持的转换函数 t:none、t:lowercase、t:urlDecode、t:urlDecodeUni、t:htmlEntityDecode、t:removeWhitespace、t:compressWhitespace。",
      "",
      "当前平台运行概况：",
      digest,
    ].join("\n");

    const client = createLLMClient(request);
    return sseResponse(async (send) => {
      const stream = client.stream(
        [{ role: "system", content: systemPrompt }, ...history],
        { temperature: 0.5 }
      );
      for await (const chunk of stream) {
        if (chunk.content) {
          send("delta", { text: chunk.content.toString() });
        }
      }
      send("done", {});
    });
  } catch (err) {
    return new Response(
      JSON.stringify({ success: false, error: err instanceof Error ? err.message : "对话失败" }),
      { status: 500, headers: { "content-type": "application/json" } }
    );
  }
}
