// CRS 官方规则集：从上游 GitHub release 同步更新

import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { isGuardFail, requireAdmin } from "@/lib/auth/guard";
import { crsVersion, fetchLatestCrsVersion, syncCrsRuleSet } from "@/lib/waf/crs-sync";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

type Ctx = { params: Promise<{ id: string }> };

/** 查询上游最新版本（不落库，供前端提示）。 */
export async function GET() {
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
    const body: unknown = request.body ? await request.json().catch(() => null) : {};
    if (!body || typeof body !== "object" || Array.isArray(body)) return fail("同步参数格式错误");
    if ("force" in body && typeof body.force !== "boolean") return fail("强制同步开关必须为布尔值");
    let version: string | undefined;
    try {
      if ("version" in body) version = crsVersion(body.version);
    } catch (err) {
      return fail(err instanceof Error ? err.message : "CRS 版本格式错误");
    }
    const report = await syncCrsRuleSet(id, { version, force: "force" in body && body.force === true });
    return ok(report);
  } catch (e) {
    return fail(e instanceof Error ? e.message : "同步失败", 500);
  }
}
