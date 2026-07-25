import { NextRequest, NextResponse } from "next/server";
import { resolveAuth } from "@/lib/auth/guard";

// 使用 Node.js runtime，以便复用服务端 Supabase 客户端与环境加载逻辑
export const runtime = "nodejs";

// 无需登录即可访问的 API 前缀
const PUBLIC_API_PREFIXES = [
  "/api/supabase-config", // 前端注入 Supabase 配置
  "/api/auth/session", // 登录/注册后的会话同步（内部自行校验 token）
  "/api/auth/event", // 登录失败等安全事件上报
];

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  if (PUBLIC_API_PREFIXES.some((prefix) => pathname.startsWith(prefix))) {
    return NextResponse.next();
  }

  const ctx = await resolveAuth(request);
  if (!ctx) {
    return NextResponse.json({ success: false, error: "未登录或登录已过期，请重新登录" }, { status: 401 });
  }

  return NextResponse.next();
}

export const config = {
  // 仅拦截管理后台 API；页面路由守卫由前端 AuthProvider/AppShell 承担
  matcher: ["/api/:path*"],
};
