// LLM 配置管理：列表 / 新建

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { finishConfigSave, normalizeReasoningEffort, serializeConfig, validateModelOptions } from "./config";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

interface ConfigPayload {
  name?: unknown;
  provider?: unknown;
  base_url?: unknown;
  api_key?: unknown;
  model?: unknown;
  temperature?: unknown;
  max_tokens?: unknown;
  reasoning_effort?: unknown;
  extra_params?: unknown;
  is_default?: unknown;
  enabled?: unknown;
}

export async function GET(request: NextRequest) {
  const guard = await requireAdmin(request);
  if (isGuardFail(guard)) return guard.response;
  const client = getSupabaseClient();
  const { data, error } = await client.from("llm_configs").select("*").order("created_at", { ascending: true });
  if (error) return fail(error.message, 500);
  return ok((data ?? []).map((row) => serializeConfig(row as Record<string, unknown>)));
}

export async function POST(request: NextRequest) {
  const guard = await requireAdmin(request);
  if (isGuardFail(guard)) return guard.response;
  const body = (await request.json().catch(() => null)) as ConfigPayload | null;
  if (!body || typeof body !== "object" || Array.isArray(body)) return fail("模型配置格式错误");
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const provider = typeof body.provider === "string" ? body.provider : "";
  if (!name) return fail("配置名称不能为空");
  const invalid = validateModelOptions({ ...body, provider });
  if (invalid) return fail(invalid);
  const baseUrl = typeof body.base_url === "string" ? body.base_url.trim() : "";
  if (!baseUrl) return fail("接口地址（base_url）不能为空");
  const model = typeof body.model === "string" ? body.model.trim() : "";
  if (!model) return fail("模型名称不能为空");
  const effort = normalizeReasoningEffort(body.reasoning_effort);
  if (effort !== null && typeof effort === "object") return fail(effort.error);

  const client = getSupabaseClient();
  const row: Record<string, unknown> = {
    name,
    provider,
    base_url: baseUrl,
    model,
    api_key: typeof body.api_key === "string" && body.api_key ? body.api_key : null,
    temperature: typeof body.temperature === "number" ? body.temperature : null,
    max_tokens: typeof body.max_tokens === "number" ? body.max_tokens : null,
    reasoning_effort: effort,
    extra_params: body.extra_params ?? null,
    is_default: body.is_default === true,
    enabled: body.enabled !== false,
  };

  const { data, error } = await client.from("llm_configs").insert(row).select().single();
  if (error) return fail(error.message, 500);
  return finishConfigSave(client, data, row.is_default === true);
}
