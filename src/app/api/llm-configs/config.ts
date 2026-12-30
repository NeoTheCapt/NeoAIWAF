import { ok, fail } from "@/lib/api";
import type { getSupabaseClient } from "@/storage/database/supabase-client";
import { invalidateLLMConfigCache, REASONING_EFFORTS } from "@/lib/llm/provider";
import { isUpstreamBase } from "@/lib/waf/app-config";

/** 归一化 reasoning_effort：空值→null，非法档位→报错字符串 */
export function normalizeReasoningEffort(value: unknown): string | null | { error: string } {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") return { error: "reasoning_effort 必须是字符串" };
  const v = value.trim().toLowerCase();
  if (!v) return null;
  if (!(REASONING_EFFORTS as readonly string[]).includes(v)) {
    return { error: `reasoning_effort 仅支持：${REASONING_EFFORTS.join(" / ")}` };
  }
  return v;
}

function maskKey(key: string | null): string | null {
  if (!key) return null;
  if (key.length <= 8) return "****";
  return `${key.slice(0, 4)}…${key.slice(-4)}`;
}

export function serializeConfig(row: Record<string, unknown>) {
  const fields = ["id", "name", "provider", "base_url", "model", "temperature", "max_tokens", "top_p",
    "reasoning_effort", "is_default", "enabled", "created_at", "updated_at"];
  const safe = Object.fromEntries(fields.filter(key => Object.hasOwn(row, key)).map(key => [key, row[key]]));
  const key = typeof row.api_key === "string" ? row.api_key : null;
  return { ...safe, api_key_masked: maskKey(key), has_api_key: Boolean(key) };
}

export function validateModelOptions(body: {
  provider?: unknown;
  extra_params?: unknown;
  max_tokens?: unknown;
  temperature?: unknown;
  base_url?: unknown;
  is_default?: unknown;
  enabled?: unknown;
}): string | null {
  if ("provider" in body && body.provider !== "openai-compatible" && body.provider !== "anthropic") {
    return "provider 必须是 openai-compatible 或 anthropic";
  }
  const extra = body.extra_params;
  if (extra != null && (typeof extra !== "object" || Array.isArray(extra))) {
    return "额外参数必须是 JSON 对象";
  }
  if ("enabled" in body && typeof body.enabled !== "boolean") return "模型启用开关必须为布尔值";
  if ("is_default" in body && typeof body.is_default !== "boolean") return "模型默认开关必须为布尔值";
  if ("base_url" in body) {
    const input = body.base_url;
    if (typeof input !== "string" || !isUpstreamBase(input.trim())) {
      return "接口地址必须为 HTTP(S) 基地址，不能含用户信息、查询参数或片段";
    }
  }
  const options = (extra ?? {}) as Record<string, unknown>;
  for (const limit of [body.max_tokens, options.max_tokens, options.max_completion_tokens]) {
    if (limit != null && (typeof limit !== "number" || !Number.isSafeInteger(limit) || limit <= 0)) {
      return "最大输出 Token 数必须是正整数";
    }
  }
  for (const temperature of [body.temperature, options.temperature]) {
    if (temperature != null && (typeof temperature !== "number" || !Number.isFinite(temperature)
      || temperature < 0 || temperature > 2)) return "温度参数应为 0 到 2 之间的数字";
  }
  return null;
}

// 新配置写入成功后再取消旧默认项，避免写入失败时丢失原选择。
export async function finishConfigSave(
  client: ReturnType<typeof getSupabaseClient>,
  row: Record<string, unknown>,
  makeDefault: boolean
) {
  try {
    if (makeDefault) {
      const { error } = await client.from("llm_configs")
        .update({ is_default: false })
        .eq("is_default", true)
        .neq("id", row.id)
        .lte("updated_at", row.updated_at);
      if (error) return fail("模型配置已保存，但取消旧默认项失败，请刷新后重新设置默认模型", 500);
    }
    return ok(serializeConfig(row));
  } finally {
    invalidateLLMConfigCache();
  }
}
