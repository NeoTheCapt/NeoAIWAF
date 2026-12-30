// GeoIP 数据库管理，上传、下载和重载均仅限管理员。
import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { requireAdmin, isGuardFail } from "@/lib/auth/guard";
import { geoIp, maxGeoIpBytes } from "@/lib/waf/geoip";
import { downloadGeoIpDb, hasDownloadConfig } from "@/lib/waf/geoip-download";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function status() {
  return { ...geoIp.db.status(), downloadConfigured: hasDownloadConfig() };
}

export async function GET(request: NextRequest) {
  const auth = await requireAdmin(request);
  if (isGuardFail(auth)) return auth.response;
  await geoIp.ready;
  return ok(status());
}

export async function POST(request: NextRequest) {
  const auth = await requireAdmin(request);
  if (isGuardFail(auth)) return auth.response;
  const contentType = request.headers.get("content-type")?.toLowerCase() ?? "";
  if (contentType.startsWith("multipart/form-data")) {
    const length = Number(request.headers.get("content-length") ?? 0);
    if (length > maxGeoIpBytes + 1024 * 1024) return fail("上传文件超过 100 MiB 限制", 413);
    const form = await request.formData().catch(() => null);
    const file = form?.get("file");
    if (!(file instanceof File)) return fail("未找到上传文件");
    if (file.size > maxGeoIpBytes) return fail("上传文件超过 100 MiB 限制", 413);
    const result = await geoIp.db.install(Buffer.from(await file.arrayBuffer()), "upload");
    if (!result.loaded) return fail(result.error);
    return ok({ ...status(), message: "数据库上传并加载成功" });
  }

  // 兼容已有客户端的请求头动作，页面与新调用方统一在 JSON 中提交 action。
  const body: unknown = request.body ? await request.json().catch(() => null) : {};
  if (!body || typeof body !== "object" || Array.isArray(body)) return fail("操作参数必须是 JSON 对象");
  const action = "action" in body ? body.action : request.headers.get("x-geoip-action");
  if (action === "reload") {
    const result = await geoIp.db.reload();
    if (!result.loaded) return fail(result.error);
    return ok({ ...status(), message: "数据库重载成功" });
  }
  if (action === "download") {
    const result = await downloadGeoIpDb("account_id" in body ? body.account_id : undefined,
      "license_key" in body ? body.license_key : undefined);
    if (!result.loaded) return fail(result.error ?? "下载失败");
    return ok({ ...status(), message: "数据库下载并加载成功" });
  }
  return fail("未知操作，支持 upload、reload 或 download");
}
