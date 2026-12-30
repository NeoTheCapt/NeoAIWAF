// 多 Provider LLM 调用层：平台默认（内置 SDK）/ OpenAI 兼容接口 / Anthropic Messages
// 所有 provider 统一暴露流式（chatStream）与非流式（chatInvoke）接口

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { createLLMClient } from "@/lib/llm";
import { readModelStream, readModelText } from "./response";
import { logAiCall } from "@/lib/system-log";

export type LLMProvider = "coze-default" | "openai-compatible" | "anthropic";

export interface LLMConfigRow {
  id: string;
  name: string;
  provider: LLMProvider;
  base_url: string | null;
  api_key: string | null;
  model: string | null;
  temperature: number | null;
  max_tokens: number | null;
  reasoning_effort: string | null;
  extra_params: Record<string, unknown> | null;
  is_default: boolean;
  enabled: boolean;
}

/**
 * 推理强度档位（OpenAI reasoning models；各模型支持的子集不同，
 * 如 o 系列支持 low/medium/high，gpt-5 起支持 minimal，更高档位随新模型扩展）。
 * 该参数与模型强绑定，仅作为模型配置字段存在，不进入全局 AI 参数——
 * 非推理模型收到 reasoning_effort 会返回 400。
 */
export const REASONING_EFFORTS = ["none", "minimal", "low", "medium", "high", "xhigh"] as const;
export type ReasoningEffort = (typeof REASONING_EFFORTS)[number];

export interface ChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

/**
 * 生成参数分层语义（优先级从高到低）：
 * 1. 模型配置 extra_params 中显式设置的同名参数（provider 特有逃生舱）
 * 2. 模型配置字段（llm_configs.temperature / max_tokens）——针对该模型单独调优
 * 3. 调用方传入的 ChatParams ——通常是「设置页 → AI 助手参数」中的全局默认值
 * 即：模型配置留空时回落到全局默认；调用方一般不需要关心模型配置是否存在。
 *
 * reasoning_effort 例外：与模型能力强绑定（非推理模型收到会 400），
 * 仅存在于模型配置（含 extra_params），不参与全局兜底。
 */
export interface ChatParams {
  temperature?: number;
  maxTokens?: number;
  signal?: AbortSignal;
}

function modelSignal(signal?: AbortSignal) {
  const timeout = AbortSignal.timeout(120_000);
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}

/** 当前生效配置：null 表示平台默认（内置模型服务） */
export type ActiveLLMConfig = LLMConfigRow | null;

// ---- 生效配置缓存（10s TTL） ----
let activeCache: { at: number; value: ActiveLLMConfig } | null = null;

let configRevision = 0;

export function invalidateLLMConfigCache(): void {
  configRevision++;
  activeCache = null;
}

export async function resolveActiveConfig(): Promise<ActiveLLMConfig> {
  if (activeCache && Date.now() - activeCache.at < 10_000) return activeCache.value;
  const revision = configRevision;
  const client = getSupabaseClient();
  const { data, error } = await client
    .from("llm_configs")
    .select("*")
    .eq("enabled", true)
    .order("is_default", { ascending: false })
    .order("updated_at", { ascending: false })
    .limit(1);
  if (revision !== configRevision) return resolveActiveConfig();
  if (error) throw new Error("读取模型配置失败，请稍后重试");
  const row = (data?.[0] as LLMConfigRow | undefined) ?? null;
  activeCache = { at: Date.now(), value: row };
  return row;
}

function upstreamErrorText(status: number, body: string): string {
  let detail = body.slice(0, 300);
  try {
    const parsed = JSON.parse(body) as { error?: { message?: string } | string };
    if (typeof parsed.error === "string") detail = parsed.error;
    else if (parsed.error?.message) detail = parsed.error.message;
  } catch {
    // 非 JSON 响应，保留原文截断
  }
  return `模型接口返回 ${status}：${detail}`;
}

// ---- OpenAI 兼容协议 ----

function openaiUrl(baseUrl: string, path: string): string {
  const base = baseUrl.replace(/\/+$/, "");
  return `${base}${path}`;
}

/**
 * 判断模型是否要求使用 max_completion_tokens 而非 max_tokens。
 * OpenAI o1/o3/o4 系列推理模型以及部分新模型不接受 max_tokens 参数，
 * 传入会报 400: Unsupported parameter: 'max_tokens'。
 */
export function needsMaxCompletionTokens(model: string | null): boolean {
  if (!model) return false;
  const m = model.split("/").pop()?.trim().toLowerCase() ?? "";
  // OpenAI o1/o3/o4 推理模型以及 GPT-5 系列均要求 max_completion_tokens。
  return /^(?:o[134]|gpt-5)(?:[.\-]|$)/.test(m);
}

/** OpenAI 推理模型与 GPT-5 系列仅接受默认 temperature=1，调用时应省略该参数。 */
export function supportsCustomTemperature(model: string | null): boolean {
  return !needsMaxCompletionTokens(model);
}

/**
 * 判断模型是否支持 reasoning_effort 参数。
 * 与 needsMaxCompletionTokens 同一集合：o1/o3/o4 推理模型 + GPT-5 系列。
 * 非推理模型发送该参数会返回 400 Unsupported parameter。
 */
export function supportsReasoningEffort(model: string | null): boolean {
  return needsMaxCompletionTokens(model);
}

async function openaiRequest(
  row: LLMConfigRow,
  messages: ChatMessage[],
  params: ChatParams,
  stream: boolean
): Promise<Response> {
  const extra = row.extra_params ?? {};
  const body: Record<string, unknown> = {
    model: row.model ?? "",
    messages,
    ...extra,
    stream,
  };
  const model = typeof body.model === "string" ? body.model : row.model;
  if (supportsCustomTemperature(model)) {
    // extra_params 显式设置 temperature 时最高优先，不再覆盖
    if (params.temperature !== undefined && !("temperature" in extra)) {
      body.temperature = params.temperature;
    }
  } else {
    // 同时移除 extra_params 中可能配置的 temperature，避免推理模型返回 400。
    delete body.temperature;
  }
  // 保留自定义上限，但只发送一个与模型兼容的字段。
  const limit = extra.max_completion_tokens ?? extra.max_tokens ?? params.maxTokens;
  delete body.max_tokens;
  delete body.max_completion_tokens;
  if (limit !== undefined) {
    const useCompletion = extra.max_completion_tokens != null || needsMaxCompletionTokens(model);
    body[useCompletion ? "max_completion_tokens" : "max_tokens"] = limit;
  }
  // 推理强度：纯模型配置参数（extra_params 显式设置最高优先）；非推理模型不发送，避免 400
  if (supportsReasoningEffort(model)) {
    const effort = (extra.reasoning_effort as string | undefined) ?? row.reasoning_effort;
    if (effort) body.reasoning_effort = effort;
  } else {
    delete body.reasoning_effort;
  }
  const signal = modelSignal(params.signal);
  const send = () => fetch(openaiUrl(row.base_url ?? "", "/chat/completions"), {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...(row.api_key ? { authorization: `Bearer ${row.api_key}` } : {}),
    },
    body: JSON.stringify(body),
    signal,
  });
  const response = await send();
  if (!response.ok) {
    const message = upstreamErrorText(response.status, await response.text());
    // 自定义部署名无法判断模型系列，仅在上游明确要求替换参数时重试一次。
    const requiresCompletion = /unsupported parameter:\s*['"`]?max_tokens\b[\s\S]*?\buse\s+['"`]?max_completion_tokens\b/i.test(message);
    if (response.status !== 400 || !("max_tokens" in body) || !requiresCompletion) {
      throw new Error(message);
    }
    body.max_completion_tokens = body.max_tokens;
    delete body.max_tokens;
    const retry = await send();
    if (!retry.ok) throw new Error(upstreamErrorText(retry.status, await retry.text()));
    return retry;
  }
  return response;
}

async function* openaiStream(row: LLMConfigRow, messages: ChatMessage[], params: ChatParams): AsyncGenerator<string> {
  const response = await openaiRequest(row, messages, params, true);
  yield* readModelStream(response, "openai");
}

async function openaiInvoke(row: LLMConfigRow, messages: ChatMessage[], params: ChatParams): Promise<string> {
  const response = await openaiRequest(row, messages, params, false);
  return readModelText(await response.json(), "openai");
}

// ---- Anthropic Messages 协议 ----

async function anthropicRequest(
  row: LLMConfigRow,
  messages: ChatMessage[],
  params: ChatParams,
  stream: boolean
): Promise<Response> {
  const system = messages.filter((m) => m.role === "system").map((m) => m.content).join("\n\n");
  const turns = messages.filter((m) => m.role !== "system");
  const extra = row.extra_params ?? {};
  const body: Record<string, unknown> = {
    model: row.model ?? "",
    messages: turns,
    // 分层：模型配置 max_tokens 优先，调用方（全局默认）兜底；extra_params 展开在最后，显式设置最高优先
    max_tokens: row.max_tokens ?? params.maxTokens ?? 4096,
    ...extra,
    stream,
  };
  if (system) body.system = system;
  if (params.temperature !== undefined && !("temperature" in extra)) {
    body.temperature = params.temperature;
  }
  const response = await fetch(openaiUrl(row.base_url ?? "https://api.anthropic.com", "/v1/messages"), {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": row.api_key ?? "",
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify(body),
    signal: modelSignal(params.signal),
  });
  if (!response.ok) {
    throw new Error(upstreamErrorText(response.status, await response.text()));
  }
  return response;
}

async function* anthropicStream(row: LLMConfigRow, messages: ChatMessage[], params: ChatParams): AsyncGenerator<string> {
  const response = await anthropicRequest(row, messages, params, true);
  yield* readModelStream(response, "anthropic");
}

async function anthropicInvoke(row: LLMConfigRow, messages: ChatMessage[], params: ChatParams): Promise<string> {
  const response = await anthropicRequest(row, messages, params, false);
  return readModelText(await response.json(), "anthropic");
}

// ---- 平台默认（内置 SDK） ----

async function* cozeStream(request: NextRequest, messages: ChatMessage[], params: ChatParams): AsyncGenerator<string> {
  const client = createLLMClient(request);
  const stream = client.stream(
    messages.map((m) => ({ role: m.role, content: m.content })),
    { temperature: params.temperature }
  );
  for await (const chunk of stream) {
    request.signal.throwIfAborted();
    if (chunk.content) yield chunk.content.toString();
  }
}

async function cozeInvoke(request: NextRequest, messages: ChatMessage[], params: ChatParams): Promise<string> {
  const client = createLLMClient(request);
  const result = await client.invoke(
    messages.map((m) => ({ role: m.role, content: m.content })),
    { temperature: params.temperature }
  );
  return result.content?.toString() ?? "";
}

// ---- 统一入口 ----

export async function chatStream(
  request: NextRequest,
  messages: ChatMessage[],
  params: ChatParams = {}
): Promise<{ stream: AsyncGenerator<string>; provider: LLMProvider; modelLabel: string }> {
  request.signal.throwIfAborted();
  const active = await resolveActiveConfig();
  const startTime = Date.now();
  if (!active || active.provider === "coze-default") {
    const modelLabel = "平台内置模型";
    const stream = cozeStream(request, messages, params);
    return { stream: wrapStreamWithLogging(stream, "coze-default", modelLabel, messages, startTime), provider: "coze-default", modelLabel };
  }
  // 分层合并：模型配置字段优先，调用方传入（全局默认）兜底
  const merged: ChatParams = {
    temperature: active.temperature ?? params.temperature,
    maxTokens: active.max_tokens ?? params.maxTokens,
    signal: request.signal,
  };
  const modelLabel = `${active.name} (${active.model})`;
  const rawStream = active.provider === "anthropic"
    ? anthropicStream(active, messages, merged)
    : openaiStream(active, messages, merged);
  return { stream: wrapStreamWithLogging(rawStream, active.provider, modelLabel, messages, startTime), provider: active.provider, modelLabel };
}

/** 包装流式输出，在流结束后记录 AI 调用日志 */
async function* wrapStreamWithLogging(
  stream: AsyncGenerator<string>,
  provider: LLMProvider,
  modelLabel: string,
  messages: ChatMessage[],
  startTime: number
): AsyncGenerator<string> {
  let preview = "";
  let error: string | undefined;
  try {
    for await (const chunk of stream) {
      if (preview.length < 2000) preview += chunk.slice(0, 2000 - preview.length);
      yield chunk;
    }
  } catch (err) {
    error = err instanceof Error ? err.message : String(err);
    throw err;
  } finally {
    logAiCall({
      provider,
      model: modelLabel,
      messages,
      response: error ? undefined : preview,
      latencyMs: Date.now() - startTime,
      error,
      stream: true,
    });
  }
}

export async function chatInvoke(
  request: NextRequest,
  messages: ChatMessage[],
  params: ChatParams = {}
): Promise<string> {
  request.signal.throwIfAborted();
  const active = await resolveActiveConfig();
  const startTime = Date.now();
  const modelLabel = active ? `${active.name} (${active.model})` : "平台内置模型";
  const provider: LLMProvider = active?.provider ?? "coze-default";
  try {
    let result: string;
    if (!active || active.provider === "coze-default") {
      result = await cozeInvoke(request, messages, params);
    } else {
      // 分层合并：模型配置字段优先，调用方传入（全局默认）兜底
      const merged: ChatParams = {
        temperature: active.temperature ?? params.temperature,
        maxTokens: active.max_tokens ?? params.maxTokens,
        signal: request.signal,
      };
      result = active.provider === "anthropic"
        ? await anthropicInvoke(active, messages, merged)
        : await openaiInvoke(active, messages, merged);
    }
    logAiCall({
      provider,
      model: modelLabel,
      messages,
      response: result.slice(0, 2000),
      latencyMs: Date.now() - startTime,
      stream: false,
    });
    return result;
  } catch (err) {
    logAiCall({
      provider,
      model: modelLabel,
      messages,
      latencyMs: Date.now() - startTime,
      error: err instanceof Error ? err.message : String(err),
      stream: false,
    });
    throw err;
  }
}

/** 连通性测试：最小化 invoke */
export async function testConnection(row: LLMConfigRow): Promise<{ ok: boolean; latencyMs: number; reply?: string; error?: string }> {
  const started = Date.now();
  try {
    const messages: ChatMessage[] = [{ role: "user", content: "ping，请回复 pong" }];
    const params: ChatParams = {
      maxTokens: row.max_tokens ?? (needsMaxCompletionTokens(row.model) ? 512 : 16),
      temperature: row.temperature ?? 0,
    };
    const reply =
      row.provider === "anthropic" ? await anthropicInvoke(row, messages, params) : await openaiInvoke(row, messages, params);
    return { ok: true, latencyMs: Date.now() - started, reply: reply.slice(0, 100) };
  } catch (err) {
    return { ok: false, latencyMs: Date.now() - started, error: err instanceof Error ? err.message : "连接失败" };
  }
}
