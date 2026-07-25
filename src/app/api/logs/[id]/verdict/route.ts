// 日志研判标记：误报 / 漏报 / 确认攻击（可清除）

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const VERDICTS = ["false_positive", "missed", "confirmed"] as const;
type Verdict = (typeof VERDICTS)[number];

interface Params {
  params: Promise<{ id: string }>;
}

export async function POST(request: NextRequest, { params }: Params) {
  const { id } = await params;
  let body: { verdict?: Verdict | null; note?: string; by?: string };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return fail("请求体必须是 JSON");
  }

  const verdict = body.verdict ?? null;
  if (verdict !== null && !VERDICTS.includes(verdict)) {
    return fail(`verdict 必须是 ${VERDICTS.join("/")} 或 null`);
  }

  try {
    const client = getSupabaseClient();
    const patch = {
      verdict,
      verdict_note: verdict ? body.note?.trim() || null : null,
      verdict_at: verdict ? new Date().toISOString() : null,
      verdict_by: verdict ? body.by ?? "operator" : null,
    };
    const { data, error } = await client
      .from("waf_logs")
      .update(patch)
      .eq("id", id)
      .select("id, verdict, verdict_note, verdict_at, verdict_by")
      .maybeSingle();
    if (error) throw new Error(`标记失败: ${error.message}`);
    if (!data) return fail("日志不存在", 404);
    return ok(data);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "标记失败", 500);
  }
}
