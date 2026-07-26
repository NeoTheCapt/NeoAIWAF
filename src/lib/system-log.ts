/**
 * 系统日志模块 — 写入 system_logs 表
 *
 * 各等级：debug / info / warn / error
 * 分类：ai / gateway / waf / auth / settings / system
 * 异步写入，不阻塞主流程，失败静默（不抛出）
 */
import { getSupabaseClient } from "@/storage/database/supabase-client";

export type LogLevel = "debug" | "info" | "warn" | "error";
export type LogCategory = "ai" | "gateway" | "waf" | "auth" | "settings" | "system";

/** 日志级别排序（用于最小级别过滤） */
const LEVEL_ORDER: Record<LogLevel, number> = { debug: 0, info: 1, warn: 2, error: 3 };

/** 当前最小日志级别（从设置读取，带缓存） */
let minLevel: LogLevel = "info";
let minLevelLoadedAt = 0;
const MIN_LEVEL_TTL_MS = 15_000;

async function resolveMinLevel(): Promise<LogLevel> {
  if (Date.now() - minLevelLoadedAt < MIN_LEVEL_TTL_MS) return minLevel;
  try {
    const client = getSupabaseClient();
    const { data } = await client
      .from("platform_settings")
      .select("value")
      .eq("key", "system_log_level")
      .maybeSingle();
    const val = typeof data?.value === "string" ? data.value : null;
    if (val && val in LEVEL_ORDER) {
      minLevel = val as LogLevel;
    }
  } catch {
    // 读取失败保持当前级别
  }
  minLevelLoadedAt = Date.now();
  return minLevel;
}

/** 截断字符串（用于 metadata 大字段） */
function truncate(value: unknown, maxLen: number): unknown {
  if (typeof value === "string" && value.length > maxLen) {
    return value.slice(0, maxLen) + `... [truncated, total=${value.length}]`;
  }
  return value;
}

/** 递归截断 metadata 中的字符串值 */
function truncateMetadata(meta: Record<string, unknown>, maxLen = 4096): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(meta)) {
    if (typeof value === "string") {
      result[key] = truncate(value, maxLen);
    } else if (value && typeof value === "object" && !Array.isArray(value)) {
      result[key] = truncateMetadata(value as Record<string, unknown>, maxLen);
    } else if (Array.isArray(value)) {
      result[key] = value.map((item) =>
        typeof item === "string" ? truncate(item, maxLen) : item
      );
    } else {
      result[key] = value;
    }
  }
  return result;
}

/**
 * 写入系统日志（异步，不阻塞调用方）
 */
export function writeSystemLog(
  level: LogLevel,
  category: LogCategory,
  message: string,
  metadata?: Record<string, unknown>
): void {
  void (async () => {
    try {
      const currentMin = await resolveMinLevel();
      if (LEVEL_ORDER[level] < LEVEL_ORDER[currentMin]) return;

      const client = getSupabaseClient();
      const { error } = await client.from("system_logs").insert({
        level,
        category,
        message: message.slice(0, 2048),
        metadata: metadata ? truncateMetadata(metadata) : null,
      });
      if (error) {
        console.error(`[system-log] 写入失败: ${error.message}`);
      }
    } catch (err) {
      console.error(`[system-log] 写入异常: ${err instanceof Error ? err.message : String(err)}`);
    }
  })();
}

/** 便捷方法 */
export const sysLog = {
  debug: (cat: LogCategory, msg: string, meta?: Record<string, unknown>) => writeSystemLog("debug", cat, msg, meta),
  info: (cat: LogCategory, msg: string, meta?: Record<string, unknown>) => writeSystemLog("info", cat, msg, meta),
  warn: (cat: LogCategory, msg: string, meta?: Record<string, unknown>) => writeSystemLog("warn", cat, msg, meta),
  error: (cat: LogCategory, msg: string, meta?: Record<string, unknown>) => writeSystemLog("error", cat, msg, meta),
};

/**
 * AI 调用日志 — 记录 LLM 请求与响应
 */
export function logAiCall(params: {
  provider: string;
  model: string;
  messages: Array<{ role: string; content: string }>;
  response?: string;
  error?: string;
  latencyMs: number;
  usage?: { prompt_tokens?: number; completion_tokens?: number; total_tokens?: number };
  stream?: boolean;
}): void {
  const level: LogLevel = params.error ? "error" : "info";
  const message = params.error
    ? `AI 调用失败 [${params.provider}/${params.model}]: ${params.error.slice(0, 200)}`
    : `AI 调用成功 [${params.provider}/${params.model}] ${params.latencyMs}ms${params.stream ? " (stream)" : ""}`;

  sysLog[level === "error" ? "error" : "info"]("ai", message, {
    provider: params.provider,
    model: params.model,
    request_messages: params.messages.map((m) => ({
      role: m.role,
      content: m.content.slice(0, 2048),
    })),
    response: params.response?.slice(0, 4096) ?? null,
    error: params.error ?? null,
    latency_ms: params.latencyMs,
    usage: params.usage ?? null,
    stream: params.stream ?? false,
  });
}
