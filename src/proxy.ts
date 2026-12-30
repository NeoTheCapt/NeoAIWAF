import { NextRequest, NextResponse } from "next/server";
import { requireAuth, isGuardFail } from "@/lib/auth/guard";
import { isPublicApi } from "@/lib/auth/paths";

// Next 16 约定：proxy 恒为 Node.js runtime（无需 route segment config 声明）

export async function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;

  if (isPublicApi(pathname)) {
    return NextResponse.next();
  }

  const auth = await requireAuth(request);
  if (isGuardFail(auth)) return auth.response;
  return NextResponse.next();
}

export const config = {
  // 网关已剥离应用 slug。即使以后重新启用图片优化，入口也必须先校验会话。
  matcher: ["/api/:path*", "/_next/image"],
};
