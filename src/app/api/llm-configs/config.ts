import { ok, fail } from "@/lib/api";
import type { getSupabaseClient } from "@/storage/database/supabase-client";
import { invalidateLLMConfigCache, REASONING_EFFORTS } from "@/lib/llm/provider";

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
  const { api_key: _removed, extra_params: _ep, ...safe } = row;
  return { ...safe, api_key_masked: maskKey((row.api_key as string) ?? null), has_api_key: Boolean(row.api_key) };
}

export function validateModelOptions(body: {
  provider?: unknown;
  extra_params?: unknown;
  max_tokens?: unknown;
}): string | null {
  if ("provider" in body && body.provider !== "openai-compatible" && body.provider !== "anthropic") {
    return "provider 必须是 openai-compatible 或 anthropic";
  }
  const extra = body.extra_params;
  if (extra != null && (typeof extra !== "object" || Array.isArray(extra))) {
    return "额外参数必须是 JSON 对象";
  }
  if (body.max_tokens != null &&
      (typeof body.max_tokens !== "number" || !Number.isSafeInteger(body.max_tokens) || body.max_tokens <= 0)) {
    return "最大输出 Token 数必须是正整数";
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
