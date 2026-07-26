// GeoIP 数据库管理：状态查询 / 上传 / 下载 / 重载

import { NextRequest } from "next/server";
import { ok, fail } from "@/lib/api";
import { requireAdmin } from "@/lib/auth/guard";
import {
  getGeoIpStatus,
  reloadGeoIpDb,
  saveUploadedDb,
  downloadGeoIpDb,
} from "@/lib/waf/geoip";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** GET /api/settings/geoip — 查询数据库状态 */
export async function GET(request: NextRequest) {
  const authResult = await requireAdmin(request);
  if ("response" in authResult) return authResult.response;
  return ok(getGeoIpStatus());
}

/** POST /api/settings/geoip — 操作：upload(FormData) / download(JSON) / reload */
export async function POST(request: NextRequest) {
  const authResult = await requireAdmin(request);
  if ("response" in authResult) return authResult.response;

  const contentType = request.headers.get("content-type") || "";

  // 文件上传模式
  if (contentType.includes("multipart/form-data")) {
    try {
      const formData = await request.formData();
      const file = formData.get("file");
      if (!file || !(file instanceof File)) {
        return fail("未找到上传文件");
      }
      // 限制文件大小 100MB
      if (file.size > 100 * 1024 * 1024) {
        return fail("文件超过 100MB 限制");
      }
      const buffer = Buffer.from(await file.arrayBuffer());
      const result = await saveUploadedDb(buffer);
      if (result.loaded) {
        return ok({ ...getGeoIpStatus(), message: "数据库上传并加载成功" });
      }
      return fail(result.error || "上传后加载失败");
    } catch (err) {
      return fail(`上传失败: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  // JSON 操作模式
  try {
    const body = await request.json();
    const action = body?.action;

    if (action === "reload") {
      const result = await reloadGeoIpDb();
      if (result.loaded) {
        return ok({ ...getGeoIpStatus(), message: "数据库重载成功" });
      }
      return fail(result.error || `数据库文件不存在: ${result.path}`);
    }

    if (action === "download") {
      const licenseKey = body?.license_key;
      if (!licenseKey || typeof licenseKey !== "string") {
        return fail("缺少 license_key 参数");
      }
      const result = await downloadGeoIpDb(licenseKey);
      if (result.loaded) {
        return ok({ ...getGeoIpStatus(), message: "数据库下载并加载成功" });
      }
      return fail(result.error || "下载后加载失败");
    }

    return fail("未知操作，支持: upload / reload / download");
  } catch (err) {
    return fail(`请求处理失败: ${err instanceof Error ? err.message : String(err)}`);
  }
}
