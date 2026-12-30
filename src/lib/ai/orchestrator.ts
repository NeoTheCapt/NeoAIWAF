// AI 助手编排器：tool_call 协议解析、读工具自动执行、写操作确认挂起、结果回注

import { queueConfirmation, type PendingConfirmation } from "./confirmations";
import type { AuthContext } from "@/lib/auth/guard";
import type { NextRequest } from "next/server";
import { streamReply, type ToolCall } from "./model-reply";
import { chatStream, type ChatMessage, type ChatParams } from "@/lib/llm/provider";
import { loadWafSettings } from "@/lib/waf/store";
import {
  TOOL_DEFINITIONS,
  applyWriteTool,
  executeReadTool,
  getToolDefinition,
  prepareWriteTool,
} from "@/lib/ai/tools";
import { sysLog } from "@/lib/system-log";
import type { ChatEvent } from "./chat-events";
import { generationDisabled, requiresAiGeneration } from "./features";

// ---------------- 提示词 ----------------

const SECURITY_CONTEXT = `你是 NeoAIWAF 平台的 AI 安全运营助手。NeoAIWAF 是基于 ModSecurity 规则引擎理念的 Web 应用防火墙：
- 三服务拓扑：管理后台(5000) / WAF 网关(5100，业务流量入口) / 演示下游(5200)
- 规则为 ModSecurity SecRule 语法，已内置 OWASP CRS 4.28 官方原版规则集（异常评分模型：命中计分，达到配置阈值时由 949 判定，默认阈值 5 分）
- engine_mode=on 时按应用模式执行，protection 可拦截，detection 只告警。全局 detection 对所有应用只告警，off 跳过规则检测。维护和访问控制仍然生效。
- 日志 action：blocked 已拦截 / detected 检测放行 / passed 放行；研判 verdict：false_positive 误报 / confirmed 确认攻击 / missed 漏报`;

function buildSystemPrompt(canWrite: boolean, generation: boolean): string {
  const toolDocs = TOOL_DEFINITIONS.filter(t => (canWrite || t.kind === "read") && (generation || !requiresAiGeneration(t.name))).map(
    (t) => `- ${t.name}（${t.kind === "read" ? "读" : "写，需用户确认"}）：${t.description}\n  参数：${t.params}`
  ).join("\n");

  return `${SECURITY_CONTEXT}

【工具调用协议】
当需要查询或修改系统时，在回复中输出且仅输出一个 tool_call 代码块（不要夹杂其他文字）：
\`\`\`tool_call
{"tool": "工具名", "args": { ... }}
\`\`\`
- 每轮只调用一个工具；工具结果会以「工具结果」消息返回，你再决定继续调用还是作答
- 读工具会立即自动执行；写工具会先向用户请求确认，用户批准后才执行——绝不重复发起同一写调用
- 不需要工具时直接用中文作答，不要输出 tool_call 块

【可用工具】
${toolDocs}

【行为准则】
- 修改类操作前先用读工具了解现状（改规则前先 get_rule，改设置前先 get_settings）
- 用户要求回滚时：先 list_changes 找到目标变更，再 rollback_change
- 编写 SecRule 时使用引擎支持的子集：变量 ARGS/ARGS_NAMES/REQUEST_URI/REQUEST_FILENAME/QUERY_STRING/REQUEST_BODY/REQUEST_HEADERS/REQUEST_COOKIES/REQUEST_METHOD/REMOTE_ADDR/TX；操作符 @rx @pm @pmFromFile @contains @streq @beginsWith @endsWith @within @gt @ge @lt @eq @detectSQLi @detectXSS @ipMatch；支持 chain、phase、t: 转换与 setvar 计分；pattern 中含双引号或反斜杠必须正确转义
- 处理误报：分析命中规则后，建议修改规则收窄匹配或补充排除（修改前展示新规则文本）；处理漏报：根据攻击样本编写新覆盖规则
- 新建规则默认不指定 ruleset_id，系统会自动归入「AI Generated Rules」规则集并统一命名为 AI-<rule_id>；规则 id 使用 1000000-1999999 号段避免与内置/CRS 规则冲突
- 回答用中文，数据用 markdown 表格或列表组织，规则文本用代码块`;
}

// ---------------- 编排主流程 ----------------

const TOOL_RESULT_LIMIT = 6000;

function truncateResult(data: unknown): string {
  const text = JSON.stringify(data, null, 1) ?? "null";
  return text.length > TOOL_RESULT_LIMIT ? `${text.slice(0, TOOL_RESULT_LIMIT)}\n…（结果已截断）` : text;
}

/**
 * 编排一轮对话：读工具自动执行并回注，写工具挂起等确认。
 * 返回 SSE 事件流。
 */
export async function* runOrchestration(
  request: NextRequest,
  history: ChatMessage[],
  actor: Pick<AuthContext, "userId" | "role">,
  sessionId?: string,
): AsyncGenerator<ChatEvent> {
  // 从平台设置读取 AI 编排参数
  const aiSettings = await loadWafSettings();
  const maxRounds = aiSettings.aiMaxToolRounds;
  const chatParams: ChatParams = {
    maxTokens: aiSettings.aiMaxTokens,
    temperature: aiSettings.aiTemperature,
  };
  const canWrite = actor.role === "admin";
  const systemPrompt = [
    aiSettings.aiSystemPrompt || buildSystemPrompt(canWrite, aiSettings.aiAuditEnabled),
    canWrite ? "" : "当前用户是分析师，仅可使用读工具。请提供分析或修改建议，不能执行、确认、归档或回滚变更。",
    aiSettings.aiAuditEnabled ? "" : "平台已关闭 AI 审计与规则生成。不要生成审计报告、编写规则或修改规则原文。",
  ].filter(Boolean).join("\n");
  const messages: ChatMessage[] = [{ role: "system", content: systemPrompt }, ...history];

  // 上限只约束工具调用次数。最后一次工具返回后仍要允许模型输出总结。
  for (let round = 0; round <= maxRounds; round++) {
    let call: ToolCall | null;
    try {
      const { stream } = await chatStream(request, messages, chatParams);
      call = yield* streamReply(stream);
    } catch (err) {
      yield { type: "error", message: `模型调用失败：${err instanceof Error ? err.message : "未知错误"}` };
      return;
    }
    if (!call) {
      yield { type: "done" };
      return;
    }
    if (request.signal.aborted) return;
    if (round === maxRounds) break;
    const assistantText = call.text;
    const def = getToolDefinition(call.tool);
    if (!def) {
      messages.push({ role: "assistant", content: assistantText });
      messages.push({ role: "user", content: `工具结果：调用失败——未知工具「${call.tool}」，请从可用工具清单中选择。` });
      continue;
    }

    if (def.kind === "read") {
      yield { type: "tool", name: call.tool, status: "running" };
      const result = await executeReadTool(call.tool, call.args);
      yield { type: "tool", name: call.tool, status: result.ok ? "done" : "error" };
      void sysLog.info("ai", `AI 读工具 ${call.tool} ${result.ok ? "成功" : "失败"}`, {
        tool: call.tool, ok: result.ok, error: result.ok ? undefined : result.error,
      });
      messages.push({ role: "assistant", content: assistantText });
      messages.push({
        role: "user",
        content: `工具 ${call.tool} 执行结果：\n${truncateResult(result.ok ? result.data : { error: result.error })}`,
      });
      continue;
    }

    if (!canWrite) {
      yield { type: "delta", content: "当前账号仅能使用查询工具。请联系管理员确认并执行变更。" };
      yield { type: "done" };
      return;
    }
    if (!aiSettings.aiAuditEnabled && requiresAiGeneration(call.tool, call.args)) {
      yield { type: "error", message: generationDisabled };
      return;
    }

    // 写工具：prepare + 挂起确认
    try {
      const prepared = await prepareWriteTool(call.tool, call.args);
      if (request.signal.aborted) return;
      const pending = queueConfirmation({
        userId: actor.userId,
        sessionId,
        prepared,
        messages: [...messages, { role: "assistant", content: assistantText }],
      });
      yield {
        type: "confirmation_required",
        confirmation_id: pending.id,
        tool: call.tool,
        summary: prepared.summary,
        args: call.args,
      };
      yield { type: "done" };
      return;
    } catch (err) {
      // prepare 失败（参数/校验问题）→ 回注给模型自我修正
      messages.push({ role: "assistant", content: assistantText });
      messages.push({
        role: "user",
        content: `工具 ${call.tool} 校验失败：${err instanceof Error ? err.message : "未知错误"}。请修正参数后重试，或向用户说明原因。`,
      });
      yield { type: "tool", name: call.tool, status: "error" };
      continue;
    }
  }

  yield { type: "error", message: "工具调用轮次过多，已中止。请缩小问题范围后重试。" };
}

/** 总结回合只输出文字，不能触发新的工具调用。 */
async function* summarize(request: NextRequest, messages: ChatMessage[]): AsyncGenerator<ChatEvent> {
  try {
    const settings = await loadWafSettings();
    const { stream } = await chatStream(request, messages, {
      temperature: settings.aiTemperature, maxTokens: settings.aiMaxTokens,
    });
    const call = yield* streamReply(stream);
    if (call) throw new Error("模型返回了额外的工具调用，已忽略");
    yield { type: "done" };
  } catch (err) {
    yield { type: "error", message: `模型总结失败：${err instanceof Error ? err.message : "未知错误"}` };
  }
}

/**
 * 确认/拒绝写操作后的续跑：执行 → 结果回注 → 继续编排生成总结。
 */
export async function* resumeAfterConfirmation(
  request: NextRequest,
  pending: PendingConfirmation,
  approved: boolean,
): AsyncGenerator<ChatEvent> {
  const messages = [...pending.messages];

  if (!approved) {
    messages.push({ role: "user", content: `用户拒绝了写操作「${pending.prepared.summary}」，请不要执行，向用户简要确认已取消。` });
    yield* summarize(request, messages);
    return;
  }

  yield { type: "tool", name: pending.prepared.tool, status: "running" };
  let applyResult: { changeId: string; result: { ok: boolean; data?: unknown; error?: string } };
  try {
    applyResult = await applyWriteTool(pending.prepared);
  } catch (err) {
    yield { type: "tool", name: pending.prepared.tool, status: "error" };
    yield { type: "error", message: `执行失败：${err instanceof Error ? err.message : "未知错误"}` };
    return;
  }
  yield { type: "tool", name: pending.prepared.tool, status: "done" };
  const canRollback = pending.prepared.tool !== "rollback_change";
  yield { type: "change_applied", change_id: applyResult.changeId, summary: pending.prepared.summary, can_rollback: canRollback };
  void sysLog.info("ai", `AI 写工具 ${pending.prepared.tool} 已执行（变更 ${applyResult.changeId}）`, {
    tool: pending.prepared.tool, changeId: applyResult.changeId, userId: pending.userId,
  });

  messages.push({
    role: "user",
    content: `用户已批准，写操作 ${pending.prepared.tool} 执行成功（变更编号 ${applyResult.changeId}${canRollback ? "，可回滚" : "，回滚记录不可再次回滚"}）：\n${truncateResult(applyResult.result.data)}\n请向用户总结本次变更内容及影响。`,
  });

  yield* summarize(request, messages);
}
