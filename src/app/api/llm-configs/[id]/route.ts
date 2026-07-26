// LLM 配置：更新 / 删除 / 设为默认 / 连接测试

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { invalidateLLMConfigCache, testConnection, type LLMConfigRow } from "@/lib/llm/provider";
import { serializeConfig, normalizeReasoningEffort } from "@/app/api/llm-configs/route";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

export async function PATCH(request: NextRequest, context: Ctx) {
  const guard = await requireAdmin(request);
  if (isGuardFail(guard)) return guard.response;
  const { id } = await context.params;
  const body = (await request.json()) as Record<string, unknown>;
  const patch: Record<string, unknown> = {};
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
  if (body.extra_params && typeof body.extra_params === "object") patch.extra_params = body.extra_params;
  if (typeof body.enabled === "boolean") patch.enabled = body.enabled;
  patch.updated_at = new Date().toISOString();

  const client = getSupabaseClient();
  if (body.is_default === true) {
    await client.from("llm_configs").update({ is_default: false }).eq("is_default", true);
    patch.is_default = true;
  }
  const { data, error } = await client.from("llm_configs").update(patch).eq("id", id).select().single();
  if (error) return fail(error.message, 500);
  invalidateLLMConfigCache();
  return ok(serializeConfig(data as Record<string, unknown>));
}

export async function DELETE(request: NextRequest, context: Ctx) {
  const guard = await requireAdmin(request);
  if (isGuardFail(guard)) return guard.response;
  const { id } = await context.params;
  const client = getSupabaseClient();
  const { error } = await client.from("llm_configs").delete().eq("id", id);
  if (error) return fail(error.message, 500);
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
    await client.from("llm_configs").update({ is_default: false }).eq("is_default", true);
    const { data, error } = await client
      .from("llm_configs")
      .update({ is_default: true, enabled: true, updated_at: new Date().toISOString() })
      .eq("id", id)
      .select()
      .single();
    if (error) return fail(error.message, 500);
    invalidateLLMConfigCache();
    return ok(serializeConfig(data as Record<string, unknown>));
  }

  if (action === "test") {
    const { data, error } = await client.from("llm_configs").select("*").eq("id", id).single();
    if (error || !data) return fail("配置不存在", 404);
    const result = await testConnection(data as LLMConfigRow);
    return ok(result);
  }

  return fail("未知操作");
}
