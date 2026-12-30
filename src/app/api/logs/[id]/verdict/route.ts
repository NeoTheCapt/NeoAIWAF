// 日志研判标记：误报 / 漏报 / 确认攻击（可清除）

import { NextRequest } from "next/server";
import { getSupabaseClient } from "@/storage/database/supabase-client";
import { ok, fail } from "@/lib/api";
import { isGuardFail, requireAuth } from "@/lib/auth/guard";
import { verdictPatch, verdictVersion } from "@/lib/waf/verdict";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

interface Params {
  params: Promise<{ id: string }>;
}

export async function POST(request: NextRequest, { params }: Params) {
  const auth = await requireAuth(request);
  if (isGuardFail(auth)) return auth.response;
  const { id } = await params;
  let patch: ReturnType<typeof verdictPatch>;
  let version: ReturnType<typeof verdictVersion>;
  try {
    const body: unknown = await request.json();
    patch = verdictPatch(body, "operator");
    version = verdictVersion(body);
  } catch (err) {
    return fail(err instanceof Error && !(err instanceof SyntaxError) ? err.message : "请求体必须是 JSON");
  }

  try {
    const client = getSupabaseClient();
    const update = client.from("waf_logs").update(patch).eq("id", id);
    if (version === null) update.is("verdict_at", null);
    else if (version !== undefined) update.eq("verdict_at", version);
    const { data, error } = await update
      .select("id, verdict, verdict_note, verdict_at, verdict_by")
      .maybeSingle();
    if (error) return fail("保存研判失败", 500);
    if (!data && version !== undefined) return fail("日志已变更或删除，请刷新后重试", 409);
    if (!data) return fail("日志不存在", 404);
    return ok(data);
  } catch {
    return fail("保存研判失败", 500);
  }
}
