// LLM 配置管理：列表 / 新建

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { invalidateLLMConfigCache, REASONING_EFFORTS } from "@/lib/llm/provider";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const PROVIDERS = ["openai-compatible", "anthropic"] as const;

type Provider = (typeof PROVIDERS)[number];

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

/** 归一化 reasoning_effort：空值→null，非法档位→报错字符串 */
export function normalizeReasoningEffort(value: unknown): string | null | { error: string } {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") return { error: "reasoning_effort 必须是字符串" };
  const v = value.trim().toLowerCase();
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
  const body = (await request.json()) as ConfigPayload;
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const provider = typeof body.provider === "string" ? body.provider : "";
  if (!name) return fail("配置名称不能为空");
  if (!PROVIDERS.includes(provider as Provider)) return fail("provider 必须是 openai-compatible 或 anthropic");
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
    extra_params: body.extra_params && typeof body.extra_params === "object" ? body.extra_params : null,
    is_default: body.is_default === true,
    enabled: body.enabled !== false,
  };

  if (row.is_default) {
    await client.from("llm_configs").update({ is_default: false }).eq("is_default", true);
  }
  const { data, error } = await client.from("llm_configs").insert(row).select().single();
  if (error) return fail(error.message, 500);
  invalidateLLMConfigCache();
  return ok(serializeConfig(data as Record<string, unknown>));
}
