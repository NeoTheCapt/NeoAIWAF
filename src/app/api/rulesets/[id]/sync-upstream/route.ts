// CRS 官方规则集：从上游 GitHub release 同步更新

import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { isGuardFail, requireAdmin } from "@/lib/auth/guard";
import { fetchLatestCrsVersion, syncCrsRuleSet } from "@/lib/waf/crs-sync";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

/** 查询上游最新版本（不落库，供前端提示）。 */
export async function GET(_request: NextRequest, _ctx: Ctx) {
  try {
    const version = await fetchLatestCrsVersion();
    return ok({ latest_version: version });
  } catch (e) {
    return fail(e instanceof Error ? e.message : "查询上游版本失败", 500);
  }
}

/** 执行同步：body 可选 { version?: string; force?: boolean }。 */
export async function POST(request: NextRequest, ctx: Ctx) {
  try {
    const guard = await requireAdmin(request);
    if (isGuardFail(guard)) return guard.response;
    const { id } = await ctx.params;
    let body: { version?: string; force?: boolean } = {};
    try {
      body = (await request.json()) as typeof body;
    } catch {
      body = {};
    }
    const report = await syncCrsRuleSet(id, { version: body.version, force: body.force === true });
    return ok(report);
  } catch (e) {
    return fail(e instanceof Error ? e.message : "同步失败", 500);
  }
}
