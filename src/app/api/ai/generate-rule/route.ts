// AI 规则生成：基于自然语言/威胁情报生成 ModSecurity SecRule 并校验
// 走 provider 层多模型调用：模型配置 temperature/max_tokens 优先，此处 0.4 低温仅作任务级兜底

import { NextRequest } from "next/server";
import { chatInvoke } from "@/lib/llm/provider";
import { ok, fail } from "@/lib/api";
import { parseRuleText } from "@/lib/waf/parser";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 120;

const SUPPORTED_DOC = [
  "支持的变量: ARGS, ARGS_NAMES, REQUEST_URI, REQUEST_METHOD, QUERY_STRING, REQUEST_BODY, REQUEST_HEADERS:Name, REQUEST_COOKIES, REMOTE_ADDR, CONTENT_TYPE",
  "支持的操作符: @rx, @pm, @contains, @streq, @beginsWith, @endsWith, @within, @gt, @ge, @lt, @eq, @detectSQLi, @detectXSS, @validateUrlEncoding, @validateUtf8Encoding, @ipMatch（也支持取反 !@xxx）",
  "支持的动作: id(必须, 9001000-9999999 之间), phase:2, deny 或 block, pass, log, nolog, status:403, msg:'...', severity:'CRITICAL|ERROR|WARNING|NOTICE', tag:'...', t:none|t:lowercase|t:urlDecode|t:urlDecodeUni|t:htmlEntityDecode|t:removeWhitespace|t:compressWhitespace",
].join("\n");

export async function POST(request: NextRequest) {
  try {
    const body = (await request.json()) as {
      description?: string;
      threat_intel?: string;
      count?: number;
    };
    if (!body.description?.trim()) return fail("请描述需要防护的威胁场景");
    const count = Math.min(5, Math.max(1, body.count ?? 2));

    const systemPrompt = [
      "你是 ModSecurity 规则专家，根据用户描述的威胁场景编写可直接部署的 SecRule。",
      SUPPORTED_DOC,
      "输出要求：",
      `1. 严格输出 JSON 数组，包含 ${count} 个对象，不要输出任何其他文字；`,
      '2. 每个对象结构: {"sec_rule": "完整 SecRule 单行文本", "explanation": "中文说明这条规则防什么、匹配逻辑、可能的误报场景"}；',
      "3. sec_rule 必须是单行、可解析、包含唯一 id；",
      "4. 正则尽量精确，避免过宽匹配导致误报。",
    ].join("\n");
    const userPrompt = [
      `威胁场景描述: ${body.description.trim()}`,
      body.threat_intel?.trim() ? `威胁情报/样本数据: ${body.threat_intel.trim()}` : "",
      "请生成规则 JSON 数组。",
    ]
      .filter(Boolean)
      .join("\n\n");

    let raw: string;
    try {
      raw = (await chatInvoke(
        request,
        [
          { role: "system", content: systemPrompt },
          { role: "user", content: userPrompt },
        ],
        { temperature: 0.4 }
      )).trim();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      // 上游网关拒绝（如提示词含敏感攻击载荷）或服务异常时给出可读提示
      if (msg.includes("Access Denied") || msg.includes("<!DOCTYPE")) {
        return fail("AI 服务拒绝了本次请求（描述中可能包含敏感攻击载荷），请换个表述后重试", 502);
      }
      return fail(`AI 服务调用失败: ${msg}`, 502);
    }
    const jsonMatch = raw.match(/\[[\s\S]*\]/);
    if (!jsonMatch) {
      return fail("AI 输出格式异常，请重试");
    }
    let candidates: Array<{ sec_rule?: unknown; explanation?: unknown }>;
    try {
      candidates = JSON.parse(jsonMatch[0]) as Array<{ sec_rule?: unknown; explanation?: unknown }>;
    } catch {
      return fail("AI 输出 JSON 解析失败，请重试");
    }

    // 用引擎解析器逐条校验
    const results = candidates
      .filter((c) => typeof c.sec_rule === "string" && c.sec_rule.trim())
      .map((c) => {
        const secRule = (c.sec_rule as string).replace(/\s+/g, " ").trim();
        const { errors, rules } = parseRuleText(secRule);
        return {
          sec_rule: secRule,
          explanation: typeof c.explanation === "string" ? c.explanation : "",
          valid: errors.length === 0 && rules.length > 0,
          error: errors[0] ?? null,
        };
      });

    if (results.length === 0) return fail("AI 未能生成有效规则，请调整描述后重试");
    return ok({ candidates: results });
  } catch (err) {
    return fail(err instanceof Error ? err.message : "生成失败", 500);
  }
}
