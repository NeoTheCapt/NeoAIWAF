// AI 助手编排器：tool_call 协议解析、读工具自动执行、写操作确认挂起、结果回注

import { randomUUID } from "node:crypto";
import type { NextRequest } from "next/server";
import { chatInvoke, type ChatMessage, type ChatParams } from "@/lib/llm/provider";
import { loadWafSettings } from "@/lib/waf/store";
import {
  TOOL_DEFINITIONS,
  applyWriteTool,
  executeReadTool,
  getToolDefinition,
  prepareWriteTool,
  type PreparedWrite,
} from "@/lib/ai/tools";
import { sysLog } from "@/lib/system-log";

// ---------------- SSE 事件 ----------------

export type ChatEvent =
  | { type: "session"; session_id: string }
  | { type: "delta"; content: string }
  | { type: "tool"; name: string; status: "running" | "done" | "error"; summary?: string }
  | { type: "confirmation_required"; confirmation_id: string; tool: string; summary: string; args: Record<string, unknown> }
  | { type: "change_applied"; change_id: string; summary: string }
  | { type: "done" }
  | { type: "error"; message: string };

export function encodeEvent(event: ChatEvent): string {
  return `data: ${JSON.stringify(event)}\n\n`;
}

// ---------------- 提示词 ----------------

const SECURITY_CONTEXT = `你是 NeoAIWAF 平台的 AI 安全运营助手。NeoAIWAF 是基于 ModSecurity 规则引擎理念的 Web 应用防火墙：
- 三服务拓扑：管理后台(5000) / WAF 网关(5100，业务流量入口) / 演示下游(5200)
- 规则为 ModSecurity SecRule 语法，已内置 OWASP CRS 4.28 官方原版规则集（异常评分模型：命中计分，阈值 5 分触发 949 拦截）
- 应用模式：protection=拦截，detection=仅记录；引擎总开关 engine_mode=on/detection/off
- 日志 action：blocked 已拦截 / detected 检测放行 / passed 放行；研判 verdict：false_positive 误报 / confirmed 确认攻击 / missed 漏报`;

function buildSystemPrompt(): string {
  const toolDocs = TOOL_DEFINITIONS.map(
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

// ---------------- tool_call 解析 ----------------

interface ToolCall {
  tool: string;
  args: Record<string, unknown>;
}

function parseToolCall(text: string): ToolCall | null {
  const m = /```tool_call\s*([\s\S]*?)```/.exec(text);
  if (!m) return null;
  try {
    const parsed = JSON.parse(m[1]) as { tool?: unknown; args?: unknown };
    if (typeof parsed.tool !== "string" || !parsed.tool) return null;
    return {
      tool: parsed.tool,
      args: (parsed.args && typeof parsed.args === "object" ? parsed.args : {}) as Record<string, unknown>,
    };
  } catch {
    return null;
  }
}

// ---------------- 待确认写操作（内存挂起，10 分钟 TTL） ----------------

export interface PendingConfirmation {
  id: string;
  userId: string;
  prepared: PreparedWrite;
  messages: ChatMessage[];
  expiresAt: number;
}

const pendingConfirmations = new Map<string, PendingConfirmation>();

// 定期清理过期确认项（每 5 分钟）
const GC_INTERVAL = 5 * 60_000;
let gcTimer: ReturnType<typeof setInterval> | null = null;

function ensureGcTimer(): void {
  if (gcTimer) return;
  gcTimer = setInterval(() => {
    gcPending();
    if (pendingConfirmations.size === 0 && gcTimer) {
      clearInterval(gcTimer);
      gcTimer = null;
    }
  }, GC_INTERVAL);
  // 不阻止进程退出
  if (gcTimer && typeof gcTimer === "object" && "unref" in gcTimer) {
    gcTimer.unref();
  }
}

function gcPending(): void {
  const now = Date.now();
  for (const [k, v] of pendingConfirmations) {
    if (v.expiresAt < now) pendingConfirmations.delete(k);
  }
}

export function getPendingConfirmation(id: string): PendingConfirmation | null {
  gcPending();
  return pendingConfirmations.get(id) ?? null;
}

export function removePendingConfirmation(id: string): void {
  pendingConfirmations.delete(id);
}

// ---------------- 编排主流程 ----------------

const MAX_TOOL_ROUNDS = 8;
const TOOL_RESULT_LIMIT = 6000;

function truncateResult(data: unknown): string {
  const text = JSON.stringify(data, null, 1);
  return text.length > TOOL_RESULT_LIMIT ? `${text.slice(0, TOOL_RESULT_LIMIT)}\n…（结果已截断）` : text;
}

/** 全文切片回放（工具探测采用非流式调用后，保持打字机体验） */
async function* replayText(text: string): AsyncGenerator<string> {
  const step = 24;
  for (let i = 0; i < text.length; i += step) {
    yield text.slice(i, i + step);
    await new Promise((r) => setTimeout(r, 12));
  }
}

/**
 * 编排一轮对话：读工具自动执行并回注，写工具挂起等确认。
 * 返回 SSE 事件流。
 */
export async function* runOrchestration(
  request: NextRequest,
  history: ChatMessage[],
  userId?: string,
): AsyncGenerator<ChatEvent> {
  // 从平台设置读取 AI 编排参数
  const aiSettings = await loadWafSettings();
  const maxRounds = aiSettings.aiMaxToolRounds;
  const chatParams: ChatParams = {
    maxTokens: aiSettings.aiMaxTokens,
    temperature: aiSettings.aiTemperature,
  };
  const systemPrompt = aiSettings.aiSystemPrompt || buildSystemPrompt();
  const messages: ChatMessage[] = [{ role: "system", content: systemPrompt }, ...history];

  for (let round = 0; round < maxRounds; round++) {
    let assistantText: string;
    try {
      assistantText = await chatInvoke(request, messages, chatParams);
    } catch (err) {
      yield { type: "error", message: `模型调用失败：${err instanceof Error ? err.message : "未知错误"}` };
      return;
    }

    const call = parseToolCall(assistantText);
    if (!call) {
      // 纯文本最终回答
      for await (const piece of replayText(assistantText)) {
        yield { type: "delta", content: piece };
      }
      yield { type: "done" };
      return;
    }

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

    // 写工具：prepare + 挂起确认
    try {
      const prepared = await prepareWriteTool(call.tool, call.args);
      const confirmationId = randomUUID();
      const pending: PendingConfirmation = {
        id: confirmationId,
        userId: userId ?? "",
        prepared,
        messages: [...messages, { role: "assistant", content: assistantText }],
        expiresAt: Date.now() + 10 * 60_000,
      };
      pendingConfirmations.set(confirmationId, pending);
      ensureGcTimer();
      yield {
        type: "confirmation_required",
        confirmation_id: confirmationId,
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
    const aiSettings = await loadWafSettings();
    const text = await chatInvoke(request, messages, { temperature: aiSettings.aiTemperature, maxTokens: aiSettings.aiMaxTokens });
    for await (const piece of replayText(text)) yield { type: "delta", content: piece };
    yield { type: "done" };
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
  yield { type: "change_applied", change_id: applyResult.changeId, summary: pending.prepared.summary };
  void sysLog.info("ai", `AI 写工具 ${pending.prepared.tool} 已执行（变更 ${applyResult.changeId}）`, {
    tool: pending.prepared.tool, changeId: applyResult.changeId, userId: pending.userId,
  });

  messages.push({
    role: "user",
    content: `用户已批准，写操作 ${pending.prepared.tool} 执行成功（变更编号 ${applyResult.changeId}，可回滚）：\n${truncateResult(applyResult.result.data)}\n请向用户总结本次变更内容及影响。`,
  });

  try {
    const aiSettings = await loadWafSettings();
    const text = await chatInvoke(request, messages, { temperature: aiSettings.aiTemperature, maxTokens: aiSettings.aiMaxTokens });
    for await (const piece of replayText(text)) yield { type: "delta", content: piece };
  } catch (err) {
    yield { type: "error", message: `模型总结失败：${err instanceof Error ? err.message : "未知错误"}` };
    return;
  }
  yield { type: "done" };
}
