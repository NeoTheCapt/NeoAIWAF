// LLM 配置：更新 / 删除 / 设为默认 / 连接测试

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { invalidateLLMConfigCache, testConnection, type LLMConfigRow } from "@/lib/llm/provider";
import { finishConfigSave, normalizeReasoningEffort, validateModelOptions } from "../config";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

export async function PATCH(request: NextRequest, context: Ctx) {
  const guard = await requireAdmin(request);
  if (isGuardFail(guard)) return guard.response;
  const { id } = await context.params;
  const body = (await request.json().catch(() => null)) as Record<string, unknown> | null;
  if (!body || typeof body !== "object" || Array.isArray(body)) return fail("模型配置格式错误");
  const invalid = validateModelOptions(body);
  if (invalid) return fail(invalid);
  const patch: Record<string, unknown> = {};
  if ("provider" in body) patch.provider = body.provider;
  if (typeof body.name === "string" && body.name.trim()) patch.name = body.name.trim();
  if (typeof body.base_url === "string" && body.base_url.trim()) patch.base_url = body.base_url.trim();
  if (typeof body.model === "string" && body.model.trim()) patch.model = body.model.trim();
  if (typeof body.api_key === "string") patch.api_key = body.api_key || null;
  if (typeof body.temperature === "number" || body.temperature === null) patch.temperature = body.temperature;
  if (typeof body.max_tokens === "number" || body.max_tokens === null) patch.max_tokens = body.max_tokens;
  if ("reasoning_effort" in body) {
    const effort = normalizeReasoningEffort(body.reasoning_effort);
    if (effort !== null && typeof effort === "object") return fail(effort.error);
    patch.reasoning_effort = effort;
  }
  if ("extra_params" in body) patch.extra_params = body.extra_params;
  if (typeof body.enabled === "boolean") patch.enabled = body.enabled;
  if (typeof body.is_default === "boolean") patch.is_default = body.is_default;
  if (!Object.keys(patch).length) return fail("没有可更新的模型字段");
  patch.updated_at = new Date().toISOString();
  const client = getSupabaseClient();
  const { data, error } = await client.from("llm_configs").update(patch).eq("id", id).select().maybeSingle();
  if (error) return fail("更新模型配置失败", 500);
  if (!data) return fail("配置不存在", 404);
  return finishConfigSave(client, data, patch.is_default === true);
}

export async function DELETE(request: NextRequest, context: Ctx) {
  const guard = await requireAdmin(request);
  if (isGuardFail(guard)) return guard.response;
  const { id } = await context.params;
  const client = getSupabaseClient();
  const { data, error } = await client.from("llm_configs").delete().eq("id", id).select("id").maybeSingle();
  if (error) return fail("删除模型配置失败", 500);
  if (!data) return fail("配置不存在", 404);
  invalidateLLMConfigCache();
  return ok({ id });
}

export async function POST(request: NextRequest, context: Ctx) {
  const guard = await requireAdmin(request);
  if (isGuardFail(guard)) return guard.response;
  const { id } = await context.params;
  const url = new URL(request.url);
  const action = url.searchParams.get("action");
  const client = getSupabaseClient();

  if (action === "default") {
    const { data, error } = await client
      .from("llm_configs")
      .update({ is_default: true, enabled: true, updated_at: new Date().toISOString() })
      .eq("id", id)
      .select()
      .maybeSingle();
    if (error) return fail("切换默认模型失败", 500);
    if (!data) return fail("配置不存在", 404);
    return finishConfigSave(client, data, true);
  }

  if (action === "test") {
    const { data, error } = await client.from("llm_configs").select("*").eq("id", id).maybeSingle();
    if (error) return fail("读取模型配置失败", 500);
    if (!data) return fail("配置不存在", 404);
    const result = await testConnection(data as LLMConfigRow);
    return ok(result);
  }

  return fail("未知操作");
}
