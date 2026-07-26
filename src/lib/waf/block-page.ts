// WAF 拦截页（独立网关与管理后台共用）

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

export function blockPage(requestId: string, ruleName: string, ruleId: number | null): string {
  const safeName = escapeHtml(ruleName);
  const safeId = escapeHtml(requestId);
  const ruleLine = ruleId != null ? `<b>#${ruleId} ${safeName}</b>` : `<b>${safeName}</b>`;
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>403 — Request Blocked</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#070b10;color:#e6edf3;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
  .card{max-width:560px;padding:40px;border:1px solid rgba(251,77,109,.35);background:#0c131b;border-radius:10px}
  .code{font-size:42px;font-weight:700;color:#fb4d6d;letter-spacing:2px}
  h1{font-size:18px;margin:12px 0 8px}
  p{color:#8b98a9;font-size:13px;line-height:1.8;margin:6px 0}
  .meta{margin-top:20px;padding-top:16px;border-top:1px solid rgba(148,163,184,.12);font-size:11px;color:#5c6b7e;word-break:break-all}
  .brand{color:#2dd4bf}
</style>
</head>
<body>
  <div class="card">
    <div class="code">403</div>
    <h1>请求已被 Web 应用防火墙拦截</h1>
    <p>命中防护规则：${ruleLine}</p>
    <p>您的请求被识别为潜在攻击行为。如确认为误判，请联系站点安全管理员并提供请求 ID。</p>
    <div class="meta">Request-ID: ${safeId}<br/>Protected by <span class="brand">NeoAIWAF</span></div>
  </div>
</body>
</html>`;
}
