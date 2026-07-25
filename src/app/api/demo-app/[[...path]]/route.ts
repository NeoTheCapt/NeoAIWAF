// 内置演示后端：模拟一个真实 Web 应用（含搜索回显与登录表单），作为 WAF 上游

import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function renderPage(opts: {
  method: string;
  path: string;
  query: string;
  reflected: string;
  extra?: string;
}): string {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>DemoShop — 演示应用</title>
<style>
  body{margin:0;background:#f6f7f9;color:#1f2937;font-family:system-ui,-apple-system,"PingFang SC",sans-serif}
  header{background:#111827;color:#fff;padding:14px 28px;display:flex;align-items:center;gap:10px}
  header b{font-size:16px}
  header span{font-size:12px;color:#9ca3af}
  main{max-width:760px;margin:32px auto;padding:0 20px}
  .card{background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:24px;margin-bottom:20px}
  input,button{padding:9px 12px;border:1px solid #d1d5db;border-radius:6px;font-size:14px}
  button{background:#111827;color:#fff;border:none;cursor:pointer}
  .result{background:#fefce8;border:1px solid #fde68a;border-radius:6px;padding:12px;margin-top:14px;font-size:13px;word-break:break-all}
  .meta{font-family:ui-monospace,Menlo,monospace;font-size:12px;color:#6b7280;white-space:pre-wrap}
  h2{font-size:15px;margin:0 0 14px}
</style>
</head>
<body>
<header><b>DemoShop</b><span>内置演示应用（位于 WAF 上游，通过 /gateway/demo/ 访问）</span></header>
<main>
  <div class="card">
    <h2>商品搜索</h2>
    <form method="GET" action="">
      <input name="q" placeholder="输入关键词搜索商品…" style="width:70%" />
      <button type="submit">搜索</button>
    </form>
    ${opts.reflected ? `<div class="result">搜索结果：${opts.reflected}</div>` : ""}
  </div>
  <div class="card">
    <h2>会员登录</h2>
    <form method="POST" action="">
      <input name="username" placeholder="用户名" /> <input name="password" type="password" placeholder="密码" />
      <button type="submit">登录</button>
    </form>
  </div>
  <div class="card">
    <h2>请求回显</h2>
    <div class="meta">Method: ${opts.method}
Path: ${opts.path}
Query: ${opts.query || "(empty)"}
${opts.extra ?? ""}</div>
  </div>
</main>
</body>
</html>`;
}

async function handle(request: NextRequest): Promise<Response> {
  const url = new URL(request.url);
  const q = url.searchParams.get("q") ?? "";
  const headers: string[] = [];
  request.headers.forEach((value, key) => {
    headers.push(`${key}: ${value}`);
  });

  if (request.method === "POST") {
    const text = await request.text();
    return new NextResponse(
      JSON.stringify(
        {
          message: "demo-app received POST",
          path: url.pathname,
          body: text.slice(0, 500),
          note: "登录接口演示：该响应来自上游应用，说明请求通过了 WAF",
        },
        null,
        2
      ),
      { status: 200, headers: { "content-type": "application/json; charset=utf-8" } }
    );
  }

  const html = renderPage({
    method: request.method,
    path: url.pathname,
    query: url.search.slice(1),
    reflected: q, // 故意回显，便于在检测模式下演示 XSS/SQLi 攻击效果
    extra: `X-WAF-Request-ID: ${request.headers.get("x-waf-request-id") ?? "(none)"}`,
  });
  return new NextResponse(html, {
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

export async function GET(request: NextRequest) {
  return handle(request);
}
export async function POST(request: NextRequest) {
  return handle(request);
}
export async function PUT(request: NextRequest) {
  return handle(request);
}
export async function DELETE(request: NextRequest) {
  return NextResponse.json({ message: "demo-app ok" });
}
