// 独立演示业务站点（DemoShop）：作为 WAF 网关的下游上游应用
// 独立进程、独立端口运行，与管理后台完全分离，模拟真实业务部署形态。

import { createServer, type IncomingMessage, type ServerResponse } from "http";

export const DEMO_PORT = Number(process.env.WAF_DEMO_PORT || 5200);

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
<title>DemoShop — 演示商城</title>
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
<header><b>DemoShop</b><span>独立演示业务站点（位于 WAF 网关下游，经网关代理访问）</span></header>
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

const PRODUCTS = [
  { id: 1, name: "NeoAI 机械键盘", price: 499 },
  { id: 2, name: "Sentinel 降噪耳机", price: 1299 },
  { id: 3, name: "Phantom 游戏鼠标", price: 329 },
  { id: 4, name: "Vault 移动固态硬盘", price: 759 },
];

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf-8");
}

function send(res: ServerResponse, status: number, contentType: string, payload: string): void {
  res.writeHead(status, { "content-type": contentType });
  res.end(payload);
}

async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
  const method = (req.method ?? "GET").toUpperCase();
  const path = url.pathname;

  // 商品搜索 API（JSON）
  if (path === "/api/products" && method === "GET") {
    const q = (url.searchParams.get("q") ?? "").toLowerCase();
    const items = q ? PRODUCTS.filter((p) => p.name.toLowerCase().includes(q)) : PRODUCTS;
    send(res, 200, "application/json; charset=utf-8", JSON.stringify({ items, total: items.length }, null, 2));
    return;
  }

  // 登录 API（JSON 回显）
  if (path === "/api/login" && method === "POST") {
    const body = await readBody(req);
    send(
      res,
      200,
      "application/json; charset=utf-8",
      JSON.stringify(
        {
          message: "DemoShop 登录接口收到请求",
          note: "该响应来自下游业务站点，说明请求通过了 WAF 检测",
          body: body.slice(0, 500),
        },
        null,
        2
      )
    );
    return;
  }

  // 首页 / 搜索页（HTML，故意回显 q 参数用于 XSS 演示）
  if (method === "GET" || method === "HEAD") {
    const html = renderPage({
      method,
      path,
      query: url.search.slice(1),
      reflected: url.searchParams.get("q") ?? "",
      extra: `X-WAF-Request-ID: ${req.headers["x-waf-request-id"] ?? "(none)"}
X-Forwarded-For: ${req.headers["x-forwarded-for"] ?? "(none)"}`,
    });
    send(res, 200, "text/html; charset=utf-8", html);
    return;
  }

  // 其余方法统一 JSON 回显
  const body = await readBody(req);
  send(
    res,
    200,
    "application/json; charset=utf-8",
    JSON.stringify({ message: "DemoShop received", method, path, body: body.slice(0, 500) }, null, 2)
  );
}

/** 启动独立演示业务站点 */
export function startDemoShopServer(port: number = DEMO_PORT): void {
  const server = createServer((req, res) => {
    handle(req, res).catch((err) => {
      console.error("[demo-shop] 请求处理异常:", err);
      if (!res.headersSent) {
        send(res, 500, "application/json; charset=utf-8", JSON.stringify({ error: "demo shop error" }));
      } else {
        res.end();
      }
    });
  });
  server.on("error", (err) => {
    console.error("[demo-shop] 服务错误:", err);
  });
  server.listen(port, () => {
    console.log(`[demo-shop] 演示业务站点已启动: http://0.0.0.0:${port}`);
  });
}
